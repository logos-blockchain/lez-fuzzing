#![cfg_attr(feature = "fuzzer-libfuzzer", no_main)]
//! Fuzz target: privacy-preserving encoding invariants.
//!
//! Tests that the Borsh encoding of the privacy-preserving `Message` type round-trips, and
//! that `from_circuit_output` maps each circuit-output field onto the resulting `Message`
//! unchanged.
//!
//! `PrivacyPreservingTransaction` is also tested for serialisation stability
//! (non-empty, deterministic bytes) without requiring a real ZK receipt.

use std::collections::{BTreeMap, BTreeSet};

use nssa::{
    AccountId, Actor, BoundaryStep, Delivery, PrivacyPreservingTransaction,
    PublicExecutionContext,
    native_token::Message as NativeMessage,
    privacy_preserving_transaction::{Message as PPMessage, circuit::Proof},
    test_utils::{TestSigner, privacy_witness_for, signed_by},
};
use nssa_core::{
    Commitment, EncryptedNote, Nullifier, PrivacyPreservingCircuitOutput, PrivateAction,
    ProvenExecution,
    account::{Account, Nonce},
    program::{MessageEnvelope, ValidityWindow, ValidityWindows},
};

/// Build a `Message` with no private state, signed by `signers` at nonces 0, 1, ….
fn minimal_message(signers: &[&TestSigner]) -> PPMessage {
    let nonces: BTreeMap<AccountId, Nonce> = signers
        .iter()
        .map(|signer| signer.account_id())
        .zip((0_u128..).map(Nonce))
        .collect();
    PPMessage {
        public_context: signer_context(&nonces),
        nonces,
        ..PPMessage::default()
    }
}

/// Every signer, and its native-token actor under its authority.
fn signer_context(nonces: &BTreeMap<AccountId, Nonce>) -> PublicExecutionContext {
    let actors = nonces.keys().copied().map(Actor::native_balance);
    PublicExecutionContext::new(
        signed_by(actors, nonces.keys().copied()),
        nonces.keys().copied(),
    )
}

fuzz_props::fuzz_entry!(|data: &[u8]| {
    // ── INVARIANT [MessageEncodingRoundtrip] ──────────────────────────────────
    // Encoding a `Message` and decoding it again must reproduce
    // the original message.
    // Several numbers of signers, hence of declared actors and nonces.
    for n_signers in 0_u8..4 {
        let signers: Vec<TestSigner> = (1..=n_signers).map(TestSigner::new).collect();
        let msg = minimal_message(&signers.iter().collect::<Vec<_>>());
        let encoded = borsh::to_vec(&msg).expect("a message serialises");
        let decoded: PPMessage = borsh::from_slice(&encoded).expect(
            "INVARIANT VIOLATION [MessageEncodingRoundtrip]: \
             decode(encode(msg)) must succeed",
        );
        assert_eq!(
            decoded, msg,
            "INVARIANT VIOLATION [MessageEncodingRoundtrip]: \
             decode(encode(msg)) != msg for a {n_signers}-signer message",
        );
    }

    // ── INVARIANT [TxEncodingNonEmpty] / [TxEncodingDeterministic] ────────────
    // `PrivacyPreservingTransaction::to_bytes()` must return a non-empty byte
    // slice and be deterministic.  Catches mutations that return `vec![]` etc.
    {
        let signer = TestSigner::new(1);
        let msg = minimal_message(&[&signer]);
        let proof = Proof::from_inner(vec![0xDE_u8, 0xAD, 0xBE, 0xEF]);
        let ws = privacy_witness_for(&msg, proof, &[&signer]);
        let tx = PrivacyPreservingTransaction::new(msg, ws);

        let bytes1 = tx.to_bytes();
        assert!(
            !bytes1.is_empty(),
            "INVARIANT VIOLATION [TxEncodingNonEmpty]: \
             PrivacyPreservingTransaction::to_bytes must not be empty",
        );

        let bytes2 = tx.to_bytes();
        assert_eq!(
            bytes1,
            bytes2,
            "INVARIANT VIOLATION [TxEncodingDeterministic]: \
             to_bytes must be deterministic — called twice, got different results",
        );

        // Verify round-trip for the full transaction:
        let decoded = PrivacyPreservingTransaction::from_bytes(&bytes1)
            .expect("INVARIANT VIOLATION: round-trip decode must succeed");
        assert_eq!(
            bytes1,
            decoded.to_bytes(),
            "INVARIANT VIOLATION [TxEncodingDeterministic]: \
             encode(decode(encode(tx))) != encode(tx)",
        );
    }

    // ── INVARIANT [CircuitOutputMapping] ──────────────────────────────────────
    // `from_circuit_output` carries the circuit output's public context and execution onto
    // the resulting `Message` unchanged and threads through the caller-supplied nonces.  The
    // function performs no validation of its own, so assert the field mapping, which catches
    // a mutation that drops, swaps, or defaults any carried field.
    {
        let addr = TestSigner::new(1).account_id();
        let nonces = BTreeMap::from([(addr, Nonce(7))]);
        let public_context = signer_context(&nonces);
        let execution = ProvenExecution {
            boundary: vec![
                BoundaryStep::PrivateToPublic(Delivery {
                    envelope: MessageEnvelope {
                        from: Actor::native_balance(AccountId::new([2; 32])),
                        to: Actor::native_balance(addr),
                        message: borsh::to_vec(&NativeMessage::Credit(42))
                            .expect("a native message serialises"),
                    },
                    grants: BTreeSet::new(),
                    pda_seeds: BTreeSet::new(),
                }),
                BoundaryStep::EndPublicSubtree,
            ],
            private_actions: vec![PrivateAction {
                nullifier: Nullifier::for_dummy(&[3; 32]),
                root: [4; 32],
                commitment: Commitment::new(&AccountId::new([5; 32]), &Account::default()),
                encrypted_post_state: EncryptedNote::default(),
            }],
            validity: ValidityWindows {
                blocks: ValidityWindow::from(..6),
                timestamps: ValidityWindow::from(..8),
            },
            ..ProvenExecution::default()
        };

        let msg = PPMessage::from_circuit_output(
            nonces.clone(),
            PrivacyPreservingCircuitOutput {
                public_context: public_context.clone(),
                execution: execution.clone(),
            },
        );

        assert_eq!(
            msg.public_account_ids(),
            vec![addr],
            "INVARIANT VIOLATION [CircuitOutputMapping]: \
             declared public accounts not carried from the circuit output",
        );
        assert_eq!(
            msg,
            PPMessage {
                public_context,
                execution,
                nonces,
                ..PPMessage::default()
            },
            "INVARIANT VIOLATION [CircuitOutputMapping]: \
             circuit output or nonces not carried onto the message unchanged",
        );
    }

    // ── Raw fuzz decode tests ─────────────────────────────────────────────────
    // Fuzz the Message decoder for no-panic and canonical round-trip: if fuzz bytes decode,
    // re-encoding must reproduce them.
    if let Ok(msg) = borsh::from_slice::<PPMessage>(data) {
        let re_encoded = borsh::to_vec(&msg).expect("a message serialises");
        assert_eq!(
            data,
            re_encoded.as_slice(),
            "INVARIANT VIOLATION: PP Message decoded from raw bytes but \
             re-encoding differs (non-canonical encoding accepted)",
        );
    }
});
