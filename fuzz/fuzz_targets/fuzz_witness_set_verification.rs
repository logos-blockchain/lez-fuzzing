#![cfg_attr(feature = "fuzzer-libfuzzer", no_main)]
//! Fuzz target: `WitnessSet` authentication isolation for public transactions.
//!
//! The most security-critical property of `WitnessSet` is **message isolation**:
//! a witness set produced for message A must be rejected when presented against
//! message B (when their Borsh encodings differ).  A broken implementation that
//! ignores the message hash or re-uses an inner signature cache across messages
//! would pass every per-signature unit test while being catastrophically insecure.
//!
//! Signatures are checked through `authenticate_transaction_at_head`, the admission check
//! of a sequencer's mempool.  Against a state that holds none of the signers it
//! authenticates a signer at nonce 0 by the initial key its account id commits to, and a
//! signer at a later nonce by the key that the caller reports as pending.
//!
//! # Invariants
//!
//! 1. **NoPanic** — authentication never panics on any combination of adversarial witness
//!    entries and message.
//!
//! 2. **CorrectVerification** — a `WitnessSet` signed by exactly the signers a message
//!    names always authenticates it.
//!    This is the canonical happy-path invariant for the aggregated auth layer.
//!
//! 3. **MessageIsolation** — when two messages name the same signers but have different
//!    Borsh-encoded representations, a `WitnessSet` built for message A must NOT
//!    authenticate message B. A false-positive here means arbitrary
//!    transactions could be authorised with stolen witness sets.
//!
//! 4. **ZoneIsolation** — a `WitnessSet` signed for another zone must NOT authenticate the
//!    same message here: a transaction could otherwise be replayed across zones.
//!
//! 5. **NextKeyBinding** — replacing the key a signer rotates to must invalidate the
//!    `WitnessSet`: whoever relays a transaction could otherwise take over the account.

use arbitrary::{Arbitrary, Unstructured};
use fuzz_props::arbitrary_types::{
    ArbPubTxMessage, ArbSignableMessage, ArbSigningKeyState, ArbWitnessSet,
};
use nssa::{
    HeadAuthError, PublicTransaction, V03State, authenticate_transaction_at_head,
    public_transaction::{Message, WitnessSet},
    test_utils::{TestSigner, witness_for_zone},
};

/// Authenticates `message` with `witness_set`, every signer's earlier transactions being pending.
fn authenticate(
    message: &Message,
    witness_set: &WitnessSet,
    signers: &[TestSigner],
) -> Result<(), HeadAuthError> {
    let tx = PublicTransaction::new(message.clone(), witness_set.clone());
    authenticate_transaction_at_head(&tx, &V03State::default(), |account_id, nonce| {
        signers
            .iter()
            .find(|signer| signer.account_id() == account_id)
            .map(|signer| signer.key_state(nonce))
    })
}

fuzz_props::fuzz_entry!(|data: &[u8]| {
    let mut u = Unstructured::new(data);

    // ── Invariant 1: NoPanic on adversarial WitnessSet ────────────────────────
    // Authenticate a random message with random witness entries.  The result is not
    // asserted — we only check there is no panic.  The entries are also tried on a message
    // naming real signers, which they reach whenever their count matches.
    if let (Ok(ws_wrap), Ok(msg_wrap), Ok(signable)) = (
        ArbWitnessSet::arbitrary(&mut u),
        ArbPubTxMessage::arbitrary(&mut u),
        ArbSignableMessage::arbitrary(&mut u),
    ) {
        let _ = authenticate(&msg_wrap.0, &ws_wrap.0, &[]);
        let _ = authenticate(&signable.message, &ws_wrap.0, &signable.signers);
    }

    // ── Invariant 2: CorrectVerification ──────────────────────────────────────
    // Generate a random message naming 0–3 signers, sign it with all of them, and assert
    // that it authenticates.
    let Ok(signable) = ArbSignableMessage::arbitrary(&mut u) else {
        return;
    };
    let ws = signable.sign();
    let result = authenticate(&signable.message, &ws, &signable.signers);
    assert!(
        result.is_ok(),
        "INVARIANT VIOLATION [CorrectVerification]: \
         a witness set signed by exactly the message's signers fails to authenticate it: \
         {result:?}"
    );

    // A message without signers has no signature to bind anything.
    if signable.signers.is_empty() {
        return;
    }

    // ── Invariant 3: MessageIsolation ─────────────────────────────────────────
    // Message B keeps A's signers, so that only the signatures can tell the two apart, and
    // takes its call and fee from another random message.
    if let Ok(other) = ArbPubTxMessage::arbitrary(&mut u) {
        let mut msg_b = signable.message.clone();
        msg_b.execution = other.0.execution;
        msg_b.fee = other.0.fee;

        // Only assert isolation when the messages are provably distinct.
        let bytes_a = borsh::to_vec(&signable.message).expect("a message serialises");
        let bytes_b = borsh::to_vec(&msg_b).expect("a message serialises");
        if bytes_a != bytes_b {
            assert!(
                authenticate(&msg_b, &ws, &signable.signers).is_err(),
                "INVARIANT VIOLATION [MessageIsolation]: \
                 a WitnessSet built for message_a authenticated message_b even though the \
                 two messages have different Borsh encodings — possible signature-binding \
                 bypass"
            );
        }
    }

    // ── Invariant 4: ZoneIsolation ────────────────────────────────────────────
    if let Ok(zone) = <[u8; 32]>::arbitrary(&mut u)
        && zone != V03State::default().zone()
    {
        let signers: Vec<&TestSigner> = signable.signers.iter().collect();
        let foreign = witness_for_zone(&signable.message, &zone, &signers);
        assert!(
            authenticate(&signable.message, &foreign, &signable.signers).is_err(),
            "INVARIANT VIOLATION [ZoneIsolation]: \
             a WitnessSet signed for zone {zone:?} authenticated the message in another zone"
        );
    }

    // ── Invariant 5: NextKeyBinding ───────────────────────────────────────────
    if let (Ok(index), Ok(next)) = (
        u8::arbitrary(&mut u),
        ArbSigningKeyState::arbitrary(&mut u),
    ) {
        let mut entries = ws.into_raw_parts();
        let index = usize::from(index) % entries.len();
        if entries[index].next != next.0 {
            entries[index].next = next.0;
            let tampered = WitnessSet::from_raw_parts(entries);
            assert!(
                authenticate(&signable.message, &tampered, &signable.signers).is_err(),
                "INVARIANT VIOLATION [NextKeyBinding]: \
                 a witness set still authenticates after a signer's next key was replaced — \
                 an account could be taken over by whoever relays its transaction"
            );
        }
    }
});
