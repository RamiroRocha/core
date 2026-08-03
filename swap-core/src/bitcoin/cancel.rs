#![allow(non_snake_case)]

use crate::bitcoin::{self, CancelTimelock, PunishTimelock};
use crate::bitcoin::{
    Address, Amount, PublicKey, Transaction, TxLock, build_shared_output_descriptor,
};
use ::bitcoin::Weight;
use ::bitcoin::sighash::SighashCache;
use ::bitcoin::transaction::Version;
use ::bitcoin::{
    EcdsaSighashType, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Txid,
    locktime::absolute::LockTime as PackedLockTime, secp256k1, sighash::SegwitV0Sighash as Sighash,
};
use anyhow::{Context, Result};
use bdk_wallet::miniscript::Descriptor;
use bitcoin_wallet::primitives::Watchable;
use ecdsa_fun::Signature;
use std::collections::HashMap;

#[derive(Debug)]
pub struct TxCancel {
    inner: Transaction,
    digest: Sighash,
    pub(in crate::bitcoin) output_descriptor: Descriptor<::bitcoin::PublicKey>,
    lock_output_descriptor: Descriptor<::bitcoin::PublicKey>,
}

impl TxCancel {
    pub fn new(
        tx_lock: &TxLock,
        cancel_timelock: CancelTimelock,
        A: PublicKey,
        B: PublicKey,
        spending_fee: Amount,
    ) -> Result<Self> {
        let cancel_output_descriptor = build_shared_output_descriptor(A.0, B.0)?;

        let tx_in = TxIn {
            previous_output: tx_lock.as_outpoint(),
            script_sig: Default::default(),
            sequence: Sequence(cancel_timelock.0),
            witness: Default::default(),
        };

        let tx_out = TxOut {
            value: tx_lock
                .lock_amount()
                .checked_sub(spending_fee)
                .context("Cancel fee exceeds the locked amount")?,
            script_pubkey: cancel_output_descriptor.script_pubkey(),
        };

        let transaction = Transaction {
            version: Version(2),
            lock_time: PackedLockTime::from_height(0).expect("0 to be below lock time threshold"),
            input: vec![tx_in],
            output: vec![tx_out],
        };

        let digest = SighashCache::new(&transaction)
            .p2wsh_signature_hash(
                0, // Only one input: lock_input (lock transaction)
                &tx_lock.output_descriptor.script_code().expect("scriptcode"),
                tx_lock.lock_amount(),
                EcdsaSighashType::All,
            )
            .expect("sighash");

        Ok(Self {
            inner: transaction,
            digest,
            output_descriptor: cancel_output_descriptor,
            lock_output_descriptor: tx_lock.output_descriptor.clone(),
        })
    }

    pub fn txid(&self) -> Txid {
        self.inner.compute_txid()
    }

    pub fn digest(&self) -> Sighash {
        self.digest
    }

    pub fn amount(&self) -> Amount {
        self.inner.output[0].value
    }

    pub fn as_outpoint(&self) -> OutPoint {
        OutPoint::new(self.inner.compute_txid(), 0)
    }

    pub fn complete_as_alice(
        self,
        a: bitcoin::SecretKey,
        B: bitcoin::PublicKey,
        tx_cancel_sig_B: bitcoin::Signature,
    ) -> Result<Transaction> {
        let sig_a = a.sign(self.digest());
        let sig_b = tx_cancel_sig_B;

        let tx_cancel = self
            .add_signatures((a.public(), sig_a), (B, sig_b))
            .expect("sig_{a,b} to be valid signatures for tx_cancel");

        Ok(tx_cancel)
    }

    pub fn complete_as_bob(
        self,
        A: bitcoin::PublicKey,
        b: bitcoin::SecretKey,
        tx_cancel_sig_A: bitcoin::Signature,
    ) -> Result<Transaction> {
        let sig_a = tx_cancel_sig_A;
        let sig_b = b.sign(self.digest());

        let tx_cancel = self
            .add_signatures((A, sig_a), (b.public(), sig_b))
            .expect("sig_{a,b} to be valid signatures for tx_cancel");

        Ok(tx_cancel)
    }

    fn add_signatures(
        self,
        (A, sig_a): (PublicKey, Signature),
        (B, sig_b): (PublicKey, Signature),
    ) -> Result<Transaction> {
        let satisfier = {
            let mut satisfier = HashMap::with_capacity(2);

            let A = ::bitcoin::PublicKey {
                compressed: true,
                inner: secp256k1::PublicKey::from_slice(&A.0.to_bytes())?,
            };
            let B = ::bitcoin::PublicKey {
                compressed: true,
                inner: secp256k1::PublicKey::from_slice(&B.0.to_bytes())?,
            };

            // The order in which these are inserted doesn't matter
            let sig_a = secp256k1::ecdsa::Signature::from_compact(&sig_a.to_bytes())?;
            let sig_b = secp256k1::ecdsa::Signature::from_compact(&sig_b.to_bytes())?;
            satisfier.insert(
                A,
                ::bitcoin::ecdsa::Signature {
                    signature: sig_a,
                    sighash_type: EcdsaSighashType::All,
                },
            );
            satisfier.insert(
                B,
                ::bitcoin::ecdsa::Signature {
                    signature: sig_b,
                    sighash_type: EcdsaSighashType::All,
                },
            );

            satisfier
        };

        let mut tx_cancel = self.inner;
        self.lock_output_descriptor
            .satisfy(&mut tx_cancel.input[0], satisfier)?;

        Ok(tx_cancel)
    }

    pub fn build_spend_transaction(
        &self,
        spend_address: &Address,
        sequence: Option<PunishTimelock>,
        spending_fee: Amount,
    ) -> Transaction {
        let previous_output = self.as_outpoint();

        let sequence = Sequence(sequence.map(|seq| seq.0).unwrap_or(0xFFFF_FFFF));
        let tx_in = TxIn {
            previous_output,
            script_sig: Default::default(),
            sequence,
            witness: Default::default(),
        };

        let tx_out = TxOut {
            value: self.amount() - spending_fee,
            script_pubkey: spend_address.script_pubkey(),
        };

        Transaction {
            version: Version(2),
            lock_time: PackedLockTime::from_height(0).expect("0 to be below lock time threshold"),
            input: vec![tx_in],
            output: vec![tx_out],
        }
    }

    pub fn build_refund_with_amnesty_transaction(
        &self,
        refund_address: &Address,
        amnesty_descriptor: &Descriptor<::bitcoin::PublicKey>,
        amnesty_amount: Amount,
        spending_fee: Amount,
    ) -> Result<Transaction> {
        let previous_output = self.as_outpoint();

        let tx_in = TxIn {
            previous_output,
            script_sig: Default::default(),
            sequence: Sequence(0xFFFF_FFFF),
            witness: Default::default(),
        };

        let refund_amount = self
            .amount()
            .checked_sub(amnesty_amount)
            .and_then(|remainder| remainder.checked_sub(spending_fee))
            .with_context(|| {
                format!(
                    "Cancel output ({}) does not cover the anti-spam deposit ({}) plus the partial refund fee ({})",
                    self.amount(),
                    amnesty_amount,
                    spending_fee
                )
            })?;

        let tx_out_refund = TxOut {
            value: refund_amount,
            script_pubkey: refund_address.script_pubkey(),
        };

        let tx_out_amnesty = TxOut {
            value: amnesty_amount,
            script_pubkey: amnesty_descriptor.script_pubkey(),
        };

        Ok(Transaction {
            version: Version(2),
            lock_time: PackedLockTime::from_height(0).expect("0 to be below lock time threshold"),
            input: vec![tx_in],
            output: vec![tx_out_refund, tx_out_amnesty],
        })
    }

    pub fn weight() -> Weight {
        Weight::from_wu(596)
    }
}

impl Watchable for TxCancel {
    fn id(&self) -> Txid {
        self.txid()
    }

    fn script(&self) -> ScriptBuf {
        self.output_descriptor.script_pubkey()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitcoin::TxLock;

    /// Build a lock transaction paying `amount` to the shared output, without
    /// needing a wallet to fund it.
    fn tx_lock(amount: Amount) -> (PublicKey, PublicKey, TxLock) {
        let A = PublicKey::random();
        let B = PublicKey::random();

        let descriptor = build_shared_output_descriptor(A.0, B.0).expect("a shared descriptor");

        let unsigned_tx = Transaction {
            version: Version(2),
            lock_time: PackedLockTime::from_height(0).expect("0 to be below lock time threshold"),
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: amount,
                script_pubkey: descriptor.script_pubkey(),
            }],
        };

        let psbt = ::bitcoin::Psbt::from_unsigned_tx(unsigned_tx).expect("an unsigned transaction");
        let tx_lock = TxLock::from_psbt(psbt, A, B, amount).expect("a valid lock transaction");

        (A, B, tx_lock)
    }

    fn refund_address() -> Address {
        "bcrt1q6rhpng9evdsfnn833a4f4vej0asu6dk5srld6x"
            .parse::<Address<::bitcoin::address::NetworkUnchecked>>()
            .expect("a hardcoded address to parse")
            .assume_checked()
    }

    #[test]
    fn a_cancel_fee_above_the_locked_amount_is_an_error() {
        let locked = Amount::from_sat(10_000);
        let (A, B, tx_lock) = tx_lock(locked);

        // Bob proposes the cancel fee, so this must not abort the process.
        let result = TxCancel::new(
            &tx_lock,
            CancelTimelock::new(1),
            A,
            B,
            locked + Amount::from_sat(1),
        );

        result.expect_err("a cancel fee above the locked amount cannot be paid");
    }

    #[test]
    fn an_anti_spam_deposit_above_the_cancel_output_is_an_error() {
        let (A, B, tx_lock) = tx_lock(Amount::from_sat(10_000));

        let tx_cancel =
            TxCancel::new(&tx_lock, CancelTimelock::new(1), A, B, Amount::from_sat(300))
                .expect("to build a cancel transaction");

        let amnesty_descriptor =
            build_shared_output_descriptor(A.0, B.0).expect("a shared descriptor");

        let result = tx_cancel.build_refund_with_amnesty_transaction(
            &refund_address(),
            &amnesty_descriptor,
            tx_cancel.amount() + Amount::from_sat(1),
            Amount::from_sat(300),
        );

        result.expect_err("an anti-spam deposit above the cancel output cannot be paid");
    }

    #[test]
    fn a_partial_refund_fee_above_what_is_left_after_the_deposit_is_an_error() {
        let (A, B, tx_lock) = tx_lock(Amount::from_sat(10_000));

        let tx_cancel =
            TxCancel::new(&tx_lock, CancelTimelock::new(1), A, B, Amount::from_sat(300))
                .expect("to build a cancel transaction");

        let amnesty_descriptor =
            build_shared_output_descriptor(A.0, B.0).expect("a shared descriptor");
        let amnesty_amount = tx_cancel.amount() - Amount::from_sat(100);

        let result = tx_cancel.build_refund_with_amnesty_transaction(
            &refund_address(),
            &amnesty_descriptor,
            amnesty_amount,
            Amount::from_sat(300),
        );

        result.expect_err("the deposit plus the fee exceed the cancel output");
    }
}
