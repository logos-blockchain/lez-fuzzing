#![cfg_attr(feature = "fuzzer-libfuzzer", no_main)]
//! Fuzz target: `privacy_preserving_transaction::WitnessSet` invariants.
//!
//! Mirrors `fuzz_witness_set_verification` but for the privacy-preserving
//! witness set, which additionally holds a ZK `Proof` alongside the
//! signatures.
//!
//! # Invariants
//!
//! 1. **CorrectVerification** — a `WitnessSet` signed for message A by the signers it names
//!    must authenticate A (through `authenticate_transaction_at_head`).
//!
//! 2. **MessageIsolation** — the same `WitnessSet` must NOT authenticate a message B naming
//!    the same signers when B borsh-encodes differently from A.
//!
//! 3. **EntriesMatchSigners** — after signing with N signers, `entries()` must return N
//!    entries, and `into_raw_parts()` those entries and the proof.
//!
//! 4. **SignerIdsInAffected** — `PrivacyPreservingTransaction::affected_public_account_ids`
//!    must contain every signer, also one the message declares no actor of.

use std::{collections::BTreeMap, sync::Once};

use arbitrary::{Arbitrary, Unstructured};
use fuzz_props::arbitrary_types::ArbPublicAccountSecret;
use nssa::{
    AccountId, Actor, HeadAuthError, PrivacyPreservingTransaction, PublicExecutionContext,
    V03State, authenticate_transaction_at_head,
    privacy_preserving_transaction::{
        Message as PPMessage, WitnessSet as PPWitnessSet, circuit::Proof,
    },
    test_utils::{TestSigner, privacy_witness_for, signed_by, signer_nonces},
};
use nssa_core::account::Nonce;

/// Build a minimal `Message` for testing, declaring the native-token actors of `account_ids` —
/// no private actions, nothing crossing to the public side.  Sufficient to test signature
/// binding.
fn minimal_message(account_ids: &[AccountId], nonces: BTreeMap<AccountId, Nonce>) -> PPMessage {
    let actors = account_ids.iter().copied().map(Actor::native_balance);
    PPMessage {
        public_context: PublicExecutionContext::new(
            signed_by(actors, nonces.keys().copied()),
            nonces.keys().copied(),
        ),
        nonces,
        ..PPMessage::default()
    }
}

/// Build a minimal (fake) `Proof` — bytes don't form a real ZK receipt but
/// are valid for struct construction and serialisation.
fn fake_proof() -> Proof {
    Proof::from_inner(vec![0xAB_u8; 32])
}

/// Authenticates `message` with `witness_set`, every signer's earlier transactions being pending.
fn authenticate(
    message: &PPMessage,
    witness_set: &PPWitnessSet,
    signers: &[&TestSigner],
) -> Result<(), HeadAuthError> {
    let tx = PrivacyPreservingTransaction::new(message.clone(), witness_set.clone());
    authenticate_transaction_at_head(&tx, &V03State::default(), |account_id, nonce| {
        signers
            .iter()
            .find(|signer| signer.account_id() == account_id)
            .map(|signer| signer.key_state(nonce))
    })
}

/// Checks every invariant for a message signed by `signers` at `nonces`.
fn check_witness_set(signers: &[&TestSigner], nonces: Vec<Nonce>) {
    let signer_ids: Vec<AccountId> = signers.iter().map(|signer| signer.account_id()).collect();
    let nonces = signer_nonces(signers, nonces);
    let msg = minimal_message(&signer_ids, nonces.clone());
    let ws = privacy_witness_for(&msg, fake_proof(), signers);

    // ── INVARIANT [EntriesMatchSigners] ───────────────────────────────────────
    assert_eq!(
        ws.entries().len(),
        signers.len(),
        "INVARIANT VIOLATION [EntriesMatchSigners]: \
         entries must return one entry per signer",
    );
    let (entries, proof) = ws.clone().into_raw_parts();
    assert_eq!(
        (entries.as_slice(), &proof),
        (ws.entries(), &fake_proof()),
        "INVARIANT VIOLATION [EntriesMatchSigners]: \
         into_raw_parts must return the entries and the proof",
    );

    // ── INVARIANT [CorrectVerification] ───────────────────────────────────────
    let result = authenticate(&msg, &ws, signers);
    assert!(
        result.is_ok(),
        "INVARIANT VIOLATION [CorrectVerification]: \
         a PP WitnessSet signed by exactly the message's signers fails to authenticate it: \
         {result:?}",
    );

    // ── INVARIANT [MessageIsolation] ──────────────────────────────────────────
    // Same signers at the same nonces but other declared actors: only the signatures can
    // tell the two messages apart.  This message also declares no actor of the signers, so
    // they reach `affected_public_account_ids` only as signers.
    let placeholders = [AccountId::new([0xB1_u8; 32]), AccountId::new([0xB2_u8; 32])];
    let msg_b = minimal_message(&placeholders, nonces);
    assert!(
        authenticate(&msg_b, &ws, signers).is_err(),
        "INVARIANT VIOLATION [MessageIsolation]: \
         PP WitnessSet for msg accepted for a different msg_b — \
         possible signature-binding bypass",
    );

    // ── INVARIANT [SignerIdsInAffected] ───────────────────────────────────────
    for message in [msg, msg_b] {
        let ws = privacy_witness_for(&message, fake_proof(), signers);
        let declared = message.public_account_ids();
        let tx = PrivacyPreservingTransaction::new(message, ws);
        let affected = tx.affected_public_account_ids();
        for id in signer_ids.iter().chain(&declared) {
            assert!(
                affected.contains(id),
                "INVARIANT VIOLATION [SignerIdsInAffected]: \
                 PP affected_public_account_ids must include signer or declared account {id:?}",
            );
        }
    }
}

fuzz_props::fuzz_entry!(|data: &[u8]| {
    let mut u = Unstructured::new(data);

    // ── Fixed-key deterministic part ──────────────────────────────────────────
    // Runs regardless of input length, ensuring a mutation is caught even on an empty corpus,
    // but only once: it does not depend on the input.
    static FIXED_KEYS: Once = Once::new();
    FIXED_KEYS.call_once(|| {
        let (signer1, signer2) = (TestSigner::new(1), TestSigner::new(2));
        check_witness_set(&[&signer1, &signer2], vec![Nonce(0), Nonce(1)]);
        check_witness_set(&[&signer1], vec![Nonce(0)]);
    });

    // ── Fuzz-driven part ──────────────────────────────────────────────────────
    // Generate 1–3 random signers and check a witness set of them all.
    {
        let n_signers = (u8::arbitrary(&mut u).unwrap_or(0) % 4) as usize;
        let mut signers: Vec<TestSigner> = Vec::with_capacity(n_signers);
        for _ in 0..n_signers {
            let Ok(secret) = ArbPublicAccountSecret::arbitrary(&mut u) else {
                break;
            };
            let signer = TestSigner::from(&secret.0);
            // A message names each signer once.
            if signers
                .iter()
                .all(|other| other.account_id() != signer.account_id())
            {
                signers.push(signer);
            }
        }
        if signers.is_empty() {
            return;
        }
        let nonces = (0_u128..).take(signers.len()).map(Nonce).collect();
        check_witness_set(&signers.iter().collect::<Vec<_>>(), nonces);
    }
});
