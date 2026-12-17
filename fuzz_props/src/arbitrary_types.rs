//! Newtype wrappers that implement [`arbitrary::Arbitrary`] for LEZ types.
//!
//! **No changes to `../logos-execution-zone` are required.**
//!
//! The Rust orphan rule forbids `impl Arbitrary for LeeTransaction` when both
//! the trait and the type come from external crates.  Using newtypes (`ArbXxx`)
//! sidesteps the restriction entirely.
//!
//! # Usage in a fuzz target
//!
//! ```rust,ignore
//! #![no_main]
//! use fuzz_props::arbitrary_types::ArbLeeTransaction;
//! use libfuzzer_sys::fuzz_target;
//!
//! fuzz_target!(|wrapped: ArbLeeTransaction| {
//!     let tx = wrapped.0;
//!     let Ok(valid_tx) = tx.transaction_stateless_check() else { return; };
//!     // …
//! });
//! ```

use std::collections::BTreeMap;

use arbitrary::{Arbitrary, Result as ArbResult, Unstructured};
use common::{
    HashType,
    block::{FeeReceipt, HashableBlockData, TransactionReceipt},
    transaction::LeeTransaction,
};
use nssa::{
    AccountId, Actor, Authority, FeeDeclaration, PrivateKey, PublicAccountEvidence, PublicKey,
    Signature,
    public_transaction::{Message, PublicTransaction, WitnessEntry, WitnessSet},
    signature::PublicAccountSecret,
    test_utils::{TestSigner, signed_by, witness_for},
};
use nssa_core::{
    account::Nonce,
    signing_key::{KeyType, SigningKeyState},
};

// ── AccountId ─────────────────────────────────────────────────────────────────
// `AccountId::new([u8; 32])` accepts any byte array — no validity constraint.

/// Newtype wrapper providing [`Arbitrary`] for [`AccountId`].
#[derive(Debug)]
pub struct ArbAccountId(pub AccountId);

impl<'a> Arbitrary<'a> for ArbAccountId {
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbResult<Self> {
        Ok(Self(AccountId::new(<[u8; 32]>::arbitrary(u)?)))
    }
}

// ── Nonce ─────────────────────────────────────────────────────────────────────
// `Nonce` wraps `u128` and exposes `From<u128>`.

/// Newtype wrapper providing [`Arbitrary`] for [`Nonce`].
#[derive(Debug)]
pub struct ArbNonce(pub Nonce);

impl<'a> Arbitrary<'a> for ArbNonce {
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbResult<Self> {
        Ok(Self(Nonce::from(u128::arbitrary(u)?)))
    }
}

// ── Signature ─────────────────────────────────────────────────────────────────
// `Signature.value` is `pub [u8; 64]`, so we can construct a value directly.
// Cryptographic validity is only checked at verification time, meaning invalid
// byte patterns are legal at the struct level and will exercise the rejection
// path of `Signature::is_valid_for`.

/// Newtype wrapper providing [`Arbitrary`] for [`Signature`].
#[derive(Debug)]
pub struct ArbSignature(pub Signature);

impl<'a> Arbitrary<'a> for ArbSignature {
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbResult<Self> {
        Ok(Self(Signature {
            value: <[u8; 64]>::arbitrary(u)?,
        }))
    }
}

// ── PrivateKey ────────────────────────────────────────────────────────────────
// `PrivateKey::try_new` succeeds for almost all non-zero 32-byte values: only
// the zero scalar and values ≥ the secp256k1 group order (< 2⁻¹²⁸ of the
// input space) are rejected.  A known-good fallback handles the rare failure.

/// Newtype wrapper providing [`Arbitrary`] for [`PrivateKey`].
#[derive(Debug)]
pub struct ArbPrivateKey(pub PrivateKey);

impl<'a> Arbitrary<'a> for ArbPrivateKey {
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbResult<Self> {
        let bytes = <[u8; 32]>::arbitrary(u)?;
        let key = PrivateKey::try_new(bytes)
            .unwrap_or_else(|_| PrivateKey::try_new([1_u8; 32]).expect("known-good seed"));
        Ok(Self(key))
    }
}

// ── PublicKey ─────────────────────────────────────────────────────────────────
// `PublicKey::try_new` validates that the bytes form a valid secp256k1
// x-coordinate (roughly 50% of random inputs succeed).  Two modes:
// 1. Derive from a valid `PrivateKey` → exercises the happy-path verification.
// 2. Use raw bytes → exercises the rejection path in `is_valid_for`; on
//    construction failure falls back to a derived key so upstream callers
//    (ArbWitnessSet, ArbPublicTransaction) are not silently discarded.

/// Newtype wrapper providing [`Arbitrary`] for [`PublicKey`].
#[derive(Debug)]
pub struct ArbPublicKey(pub PublicKey);

impl<'a> Arbitrary<'a> for ArbPublicKey {
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbResult<Self> {
        if bool::arbitrary(u)? {
            // Valid key pair — exercises happy-path signature verification.
            let pk = PublicKey::new_from_private_key(&ArbPrivateKey::arbitrary(u)?.0);
            Ok(Self(pk))
        } else {
            // Raw bytes — may be an invalid x-coordinate, exercises the rejection
            // path in `is_valid_for`.  On failure we fall back to a key derived
            // from a valid private key so that upstream callers (ArbWitnessSet,
            // ArbPublicTransaction) are not silently discarded ~25% of the time.
            // The ArbSignature type (random bytes) already exercises the full
            // rejection path in `is_valid_for` independently.
            let bytes = <[u8; 32]>::arbitrary(u)?;
            let pk = PublicKey::try_new(bytes).unwrap_or_else(|_| {
                PublicKey::new_from_private_key(&ArbPrivateKey::arbitrary(u).map_or_else(
                    |_| PrivateKey::try_new([1_u8; 32]).expect("known-good seed"),
                    |w| w.0,
                ))
            });
            Ok(Self(pk))
        }
    }
}

// ── PublicAccountSecret ───────────────────────────────────────────────────────
// Any 32 bytes are a valid secret: the account's signing keys are derived from it.

/// Newtype wrapper providing [`Arbitrary`] for [`PublicAccountSecret`].
pub struct ArbPublicAccountSecret(pub PublicAccountSecret);

impl<'a> Arbitrary<'a> for ArbPublicAccountSecret {
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbResult<Self> {
        Ok(Self(PublicAccountSecret::new(<[u8; 32]>::arbitrary(u)?)))
    }
}

// ── SigningKeyState ───────────────────────────────────────────────────────────

/// Newtype wrapper providing [`Arbitrary`] for [`SigningKeyState`].
#[derive(Debug)]
pub struct ArbSigningKeyState(pub SigningKeyState);

impl<'a> Arbitrary<'a> for ArbSigningKeyState {
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbResult<Self> {
        Ok(Self(SigningKeyState {
            key_type: KeyType::Schnorr,
            key_commitment: <[u8; 32]>::arbitrary(u)?,
        }))
    }
}

// ── Actor ─────────────────────────────────────────────────────────────────────

/// Newtype wrapper providing [`Arbitrary`] for [`Actor`].
#[derive(Debug)]
pub struct ArbActor(pub Actor);

impl<'a> Arbitrary<'a> for ArbActor {
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbResult<Self> {
        Ok(Self(Actor::new(
            ArbAccountId::arbitrary(u)?.0,
            ArbAccountId::arbitrary(u)?.0,
        )))
    }
}

// ── Message (public transaction) ──────────────────────────────────────────────
// `Message::new` takes all fields directly without any validity constraint — any
// combination of root actor, declared actors, nonces, message bytes, fee declaration and
// admission evidence is accepted. `PublicTransaction::check_stateless` later rejects those
// whose declared actors, nonces and witness entries disagree.

/// `None` is a fee-exempt (system) message; `Some` carries arbitrary fee fields.
fn arb_fee(u: &mut Unstructured<'_>) -> ArbResult<Option<FeeDeclaration>> {
    if !bool::arbitrary(u)? {
        return Ok(None);
    }
    Ok(Some(FeeDeclaration::new(
        ArbAccountId::arbitrary(u)?.0,
        u64::arbitrary(u)?,
        u64::arbitrary(u)?,
        u128::arbitrary(u)?,
    )))
}

/// Newtype wrapper providing [`Arbitrary`] for the public-transaction [`Message`].
#[derive(Debug)]
pub struct ArbPubTxMessage(pub Message);

impl<'a> Arbitrary<'a> for ArbPubTxMessage {
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbResult<Self> {
        let root = ArbActor::arbitrary(u)?.0;
        // Generate 0–7 declared actors and as many nonces.
        let len = (u8::arbitrary(u)? as usize) % 8;
        let actors = std::iter::repeat_with(|| {
            let authority = if bool::arbitrary(u)? {
                Authority::Signer
            } else {
                Authority::None
            };
            Ok((ArbActor::arbitrary(u)?.0, authority))
        })
        .take(len)
        .collect::<ArbResult<Vec<_>>>()?;
        let nonces = std::iter::repeat_with(|| {
            Ok((ArbAccountId::arbitrary(u)?.0, ArbNonce::arbitrary(u)?.0))
        })
        .take(len)
        .collect::<ArbResult<BTreeMap<_, _>>>()?;
        let message = Vec::<u8>::arbitrary(u)?;
        let fee = arb_fee(u)?;
        let admission_evidence = if bool::arbitrary(u)? {
            vec![PublicAccountEvidence::Key(
                ArbSigningKeyState::arbitrary(u)?.0,
            )]
        } else {
            Vec::new()
        };
        Ok(Self(Message::new(
            root,
            message,
            actors,
            nonces,
            fee,
            admission_evidence,
        )))
    }
}

// ── WitnessSet ────────────────────────────────────────────────────────────────
// `WitnessSet::from_raw_parts` accepts any `Vec<WitnessEntry>`. We deliberately mix
// arbitrary authentication data with data of the right shape (a signature followed by a
// public key) so the fuzzer exercises both the well-formedness check and the signature
// check behind it.

/// Newtype wrapper providing [`Arbitrary`] for [`WitnessSet`].
#[derive(Debug)]
pub struct ArbWitnessSet(pub WitnessSet);

impl<'a> Arbitrary<'a> for ArbWitnessSet {
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbResult<Self> {
        // 0–3 witness entries
        let n = (u8::arbitrary(u)? as usize) % 4;
        let entries = std::iter::repeat_with(|| {
            let auth_data = if bool::arbitrary(u)? {
                let mut auth_data = ArbSignature::arbitrary(u)?.0.value.to_vec();
                auth_data.extend_from_slice(ArbPublicKey::arbitrary(u)?.0.value());
                auth_data
            } else {
                Vec::<u8>::arbitrary(u)?
            };
            Ok(WitnessEntry {
                auth_data,
                next: ArbSigningKeyState::arbitrary(u)?.0,
            })
        })
        .take(n)
        .collect::<ArbResult<Vec<_>>>()?;
        Ok(Self(WitnessSet::from_raw_parts(entries)))
    }
}

// ── Signed message ────────────────────────────────────────────────────────────

/// A random message whose signers agree with its declared actors, together with them.
///
/// `PublicTransaction::check_stateless` rejects a message whose nonces, authorized accounts
/// and signer authorities disagree, which independent draws practically always do. This
/// message passes it once signed with [`Self::sign`].
#[derive(Debug)]
pub struct ArbSignableMessage {
    pub message: Message,
    pub signers: Vec<TestSigner>,
}

impl ArbSignableMessage {
    /// The witness set of every signer for the message, in the default zone.
    #[must_use]
    pub fn sign(&self) -> WitnessSet {
        witness_for(&self.message, &self.signers.iter().collect::<Vec<_>>())
    }
}

impl<'a> Arbitrary<'a> for ArbSignableMessage {
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbResult<Self> {
        // 0–3 distinct signers
        let n = (u8::arbitrary(u)? as usize) % 4;
        let mut signers: Vec<TestSigner> = Vec::with_capacity(n);
        let mut nonces = BTreeMap::new();
        for _ in 0..n {
            let signer = TestSigner::from(&ArbPublicAccountSecret::arbitrary(u)?.0);
            // Zero most often: every account starts there. The cap leaves room to derive the
            // key at the following nonce.
            let nonce = if bool::arbitrary(u)? {
                Nonce(0)
            } else {
                Nonce(ArbNonce::arbitrary(u)?.0.0 / 2)
            };
            // For a repeated secret the map keeps the later nonce, which is the one the signer
            // already drawn then signs at.
            if nonces.insert(signer.account_id(), nonce).is_none() {
                signers.push(signer);
            }
        }

        // The root actor, an actor per signer and 0–3 further ones.
        let root = ArbActor::arbitrary(u)?.0;
        let program = ArbAccountId::arbitrary(u)?.0;
        let n_extra = (u8::arbitrary(u)? as usize) % 4;
        let mut actors = vec![root];
        actors.extend(nonces.keys().map(|&signer| Actor::new(signer, program)));
        for _ in 0..n_extra {
            actors.push(ArbActor::arbitrary(u)?.0);
        }

        let message = Vec::<u8>::arbitrary(u)?;
        let fee = arb_fee(u)?;
        let actors = signed_by(actors, nonces.keys().copied());
        Ok(Self {
            message: Message::new(root, message, actors, nonces, fee, Vec::new()),
            signers,
        })
    }
}

// ── PublicTransaction ─────────────────────────────────────────────────────────

/// Newtype wrapper providing [`Arbitrary`] for [`PublicTransaction`].
///
/// Half the draws are correctly signed (see [`ArbSignableMessage`]) so that they get past the
/// stateless checks; the rest pair an arbitrary message with an arbitrary witness set.
#[derive(Debug)]
pub struct ArbPublicTransaction(pub PublicTransaction);

impl<'a> Arbitrary<'a> for ArbPublicTransaction {
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbResult<Self> {
        Ok(Self(if bool::arbitrary(u)? {
            let signable = ArbSignableMessage::arbitrary(u)?;
            let witness_set = signable.sign();
            PublicTransaction::new(signable.message, witness_set)
        } else {
            PublicTransaction::new(
                ArbPubTxMessage::arbitrary(u)?.0,
                ArbWitnessSet::arbitrary(u)?.0,
            )
        }))
    }
}

// ── LeeTransaction ───────────────────────────────────────────────────────────
// `PrivacyPreservingTransaction` is intentionally excluded *here*: one that gets past
// validation names nonces and a commitment root of the live chain state, so it cannot be
// produced by a state-independent `Arbitrary` impl.  Privacy-preserving state-transition coverage (Path B) lives in
// [`crate::privacy`], which synthesises a per-message dev-mode fake receipt against the
// current state and is driven by the `fuzz_privacy_preserving_state_transition` target.

/// Newtype wrapper providing [`Arbitrary`] for [`LeeTransaction`].
///
/// Generates the `Public` variant only (LEZ removed the dedicated program-deployment
/// transaction; deployment now goes through the `program_loader` program).
#[derive(Debug)]
pub struct ArbLeeTransaction(pub LeeTransaction);

impl<'a> Arbitrary<'a> for ArbLeeTransaction {
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbResult<Self> {
        Ok(Self(LeeTransaction::Public(
            ArbPublicTransaction::arbitrary(u)?.0,
        )))
    }
}

// ── TransactionReceipt ────────────────────────────────────────────────────────

/// Newtype wrapper providing [`Arbitrary`] for [`TransactionReceipt`].
#[derive(Debug)]
pub struct ArbTransactionReceipt(pub TransactionReceipt);

impl<'a> Arbitrary<'a> for ArbTransactionReceipt {
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbResult<Self> {
        Ok(Self(TransactionReceipt {
            success: bool::arbitrary(u)?,
            fee: FeeReceipt {
                gas_exec: u64::arbitrary(u)?,
                gas_stor: u64::arbitrary(u)?,
                fee_base: u128::arbitrary(u)?,
                tip: u128::arbitrary(u)?,
                refund: u128::arbitrary(u)?,
            },
        }))
    }
}

// ── HashableBlockData ─────────────────────────────────────────────────────────
// All fields of `HashableBlockData` are `pub`, so we can construct it with a
// struct literal after generating each field independently.

/// Newtype wrapper providing [`Arbitrary`] for [`HashableBlockData`].
#[derive(Debug)]
pub struct ArbHashableBlockData(pub HashableBlockData);

impl<'a> Arbitrary<'a> for ArbHashableBlockData {
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbResult<Self> {
        // 0–7 transactions per block
        let n = (u8::arbitrary(u)? as usize) % 8;
        let transactions = std::iter::repeat_with(|| ArbLeeTransaction::arbitrary(u).map(|t| t.0))
            .take(n)
            .collect::<ArbResult<Vec<_>>>()?;
        Ok(Self(HashableBlockData {
            block_id: u64::arbitrary(u)?,
            prev_block_hash: HashType(<[u8; 32]>::arbitrary(u)?),
            timestamp: u64::arbitrary(u)?,
            transactions,
            // One receipt per user transaction.
            receipts: std::iter::repeat_with(|| ArbTransactionReceipt::arbitrary(u).map(|r| r.0))
                .take(n)
                .collect::<ArbResult<Vec<_>>>()?,
        }))
    }
}
