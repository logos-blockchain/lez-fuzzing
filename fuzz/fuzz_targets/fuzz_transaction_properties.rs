#![cfg_attr(feature = "fuzzer-libfuzzer", no_main)]
//! Fuzz target: transaction property invariants.
//!
//! Tests that key accessor methods on `LeeTransaction`, `PublicTransaction`, and
//! `ValidatedStateDiff` return correct, non-stub values.

use arbitrary::{Arbitrary, Unstructured};
use common::transaction::LeeTransaction;
use fuzz_props::arbitrary_types::ArbPublicAccountSecret;
use fuzz_props::generators::{arb_fuzz_native_transfer, arbitrary_fuzz_state, signer_account_ids};
use fuzz_props::invariants::native_balance;
use nssa::{
    AccountId, Actor, PublicTransaction, ValidatedStateDiff,
    native_token::{Message as NativeMessage, NATIVE_TOKEN_PROGRAM_ID, decode_balance},
    public_transaction::Message,
    test_utils::{TestSigner, signed_by, signer_nonces, witness_for},
};
use nssa_core::account::Nonce;

/// A native transfer `from` → `to` signed by `signers`, each at nonce 0.
fn transfer(
    from: AccountId,
    to: AccountId,
    amount: u128,
    signers: &[&TestSigner],
) -> PublicTransaction {
    let nonces = signer_nonces(signers, vec![Nonce(0); signers.len()]);
    let actors = signed_by(
        [from, to].map(Actor::native_balance),
        nonces.keys().copied(),
    );
    let message = Message::try_new(
        Actor::native_balance(from),
        actors,
        nonces,
        NativeMessage::Transfer { to, amount },
    )
    .expect("a native message serialises");
    let witness_set = witness_for(&message, signers);
    PublicTransaction::new(message, witness_set)
}

fuzz_props::fuzz_entry!(|data: &[u8]| {
    let mut u = Unstructured::new(data);

    // ── Part 1: Known-good witness set / transaction using fixed keys ──────────
    // Uses deterministic keys so we always have at least one valid transaction.
    // This ensures hash, signer_account_ids, into_raw_parts, and affected_accounts
    // are always tested, even when the fuzzer input is insufficient for arb generators.
    {
        let (signer1, signer2) = (TestSigner::new(1), TestSigner::new(2));
        let (addr1, addr2) = (signer1.account_id(), signer2.account_id());
        let pub_tx = transfer(addr1, addr2, 1337, &[&signer1, &signer2]);

        // ── INVARIANT [WitnessEntryPerSigner] ─────────────────────────────────
        // A transaction signed by 2 accounts must expose 2 witness entries.
        let entries = pub_tx.witness_set().entries();
        assert_eq!(
            entries.len(),
            2,
            "INVARIANT VIOLATION [WitnessEntryPerSigner]: \
             witness_set entries must have 2 entries",
        );

        // ── INVARIANT [IntoRawPartsCount] ─────────────────────────────────────
        // `into_raw_parts` must return the witness set's entries.
        // Catches the mutation that returns `vec![]`.
        assert_eq!(
            pub_tx.witness_set().clone().into_raw_parts(),
            entries,
            "INVARIANT VIOLATION [IntoRawPartsCount]: \
             WitnessSet::into_raw_parts must return the witness set's entries",
        );

        // ── INVARIANT [AffectedAccountsContainSigners] ───────────────────────
        // `affected_public_account_ids` must include the signer accounts.
        // Catches the mutation that returns `vec![]` or `vec![Default::default()]`.
        let affected = pub_tx.affected_public_account_ids();
        assert!(
            !affected.is_empty(),
            "INVARIANT VIOLATION [AffectedAccountsContainSigners]: \
             affected_public_account_ids must be non-empty for a 2-signer tx",
        );
        assert!(
            affected.contains(&addr1),
            "INVARIANT VIOLATION [AffectedAccountsContainSigners]: \
             affected_public_account_ids must include addr1 (signer)",
        );
        assert!(
            affected.contains(&addr2),
            "INVARIANT VIOLATION [AffectedAccountsContainSigners]: \
             affected_public_account_ids must include addr2 (signer)",
        );

        // ── INVARIANT [HashNonDefault] ────────────────────────────────────────
        // The transaction hash must not be the all-zero default.
        // Catches the mutation that returns `Default::default()`.
        let lee_tx = LeeTransaction::Public(pub_tx);
        let hash = lee_tx.hash();
        assert_ne!(
            hash.0,
            [0_u8; 32],
            "INVARIANT VIOLATION [HashNonDefault]: \
             LeeTransaction::hash must not return all-zero bytes",
        );

        // Also verify it's deterministic (same tx → same hash):
        let hash2 = lee_tx.hash();
        assert_eq!(
            hash,
            hash2,
            "INVARIANT VIOLATION [HashDeterministic]: \
             LeeTransaction::hash must be deterministic",
        );

        // LeeTransaction::affected_public_account_ids must also be non-empty:
        let lee_affected = lee_tx.affected_public_account_ids();
        assert!(
            lee_affected.contains(&addr1),
            "INVARIANT VIOLATION [AffectedAccountsContainSigners]: \
             LeeTransaction::affected_public_account_ids must include addr1",
        );
    }

    // ── INVARIANT [SignerOnlyAccountInAffected] ───────────────────────────────
    // Build a transaction signed by an account with NO declared actor.  Then
    // `affected_public_account_ids` can only contain the signer's AccountId via
    // `signer_account_ids()`.  This directly catches the `signer_account_ids`
    // mutations (`→ vec![]` / `→ vec![Default::default()]`) on PublicTransaction,
    // which the earlier checks miss because there the signer is also a declared account.
    {
        let signer = TestSigner::new(9);
        // Two unrelated account IDs (deterministic, not derived from the signer's secret).
        let other1 = AccountId::new([0xA1_u8; 32]);
        let other2 = AccountId::new([0xA2_u8; 32]);

        let affected = transfer(other1, other2, 7, &[&signer]).affected_public_account_ids();
        assert!(
            affected.contains(&signer.account_id()),
            "INVARIANT VIOLATION [SignerOnlyAccountInAffected]: \
             affected_public_account_ids must include the signer {:?} even when the message \
             declares no actor of it — signer_account_ids() must not return an empty (or \
             defaulted) vec",
            signer.account_id(),
        );
    }

    // ── Part 2: Fuzz-driven state + valid native transfer ─────────────────────
    // Generates a random state and a correctly-signed transfer.  When the transfer
    // succeeds, verifies that `public_diff` contains the expected balance changes.
    {
        let fuzz_accs = match arbitrary_fuzz_state(&mut u) {
            Ok(accs) => accs,
            Err(_) => return,
        };
        let init_accs: Vec<(AccountId, u128)> = fuzz_accs
            .iter()
            .map(|a| (a.account_id, a.balance))
            .collect();
        let state = fuzz_props::genesis::genesis_state(&init_accs, vec![]);

        let Ok(tx) = arb_fuzz_native_transfer(&mut u, &fuzz_accs) else {
            return;
        };
        let Ok(checked) = tx.transaction_stateless_check() else {
            return;
        };

        let pub_tx = match &checked {
            LeeTransaction::Public(pt) => pt,
            _ => return,
        };

        // For a public transaction with signers, affected_public_account_ids must
        // include all signer account IDs.
        let affected = pub_tx.affected_public_account_ids();
        for signer in signer_account_ids(&checked) {
            assert!(
                affected.contains(&signer),
                "INVARIANT VIOLATION [AffectedAccountsContainSigners]: \
                 affected_public_account_ids must include signer {signer:?}",
            );
        }

        // When from_public_transaction succeeds, public_diff must move exactly the
        // transferred amount from sender to recipient.  (The signer's nonce and key are not
        // part of it: applying the diff updates those.)
        // Catches the mutation that returns `HashMap::new()`.
        if let Ok(diff) = ValidatedStateDiff::from_public_transaction(pub_tx, &state, 1, 0) {
            let root = &pub_tx.message().execution.root;
            let from = root.to.account_id;
            let Ok(NativeMessage::Transfer { to, amount }) = borsh::from_slice(&root.message)
            else {
                panic!("arb_fuzz_native_transfer generates native transfers");
            };
            if from != to && amount != 0 {
                for (id, expected) in [
                    (from, native_balance(&state, from).checked_sub(amount)),
                    (to, native_balance(&state, to).checked_add(amount)),
                ] {
                    let actual = diff.public_diff().get(&id).map(|account| {
                        decode_balance(account.data.actor_state(NATIVE_TOKEN_PROGRAM_ID))
                            .expect("a validated balance decodes")
                    });
                    assert!(
                        expected.is_some() && actual == expected,
                        "INVARIANT VIOLATION [PublicDiffReflectsTransfer]: \
                         public_diff holds balance {actual:?} for account {id:?} after a \
                         successful transfer of {amount}, expected {expected:?}",
                    );
                }
            }
        }
    }

    // ── Part 3: Fuzz-driven arbitrary keys for additional coverage ─────────────
    if let Ok(secret) = ArbPublicAccountSecret::arbitrary(&mut u) {
        let signer = TestSigner::from(&secret.0);
        let addr = signer.account_id();
        let pt = transfer(addr, addr, 42, &[&signer]);

        assert_eq!(
            pt.witness_set().entries().len(),
            1,
            "INVARIANT VIOLATION [WitnessEntryPerSigner]: 1-signer witness set must have 1 entry",
        );
        assert_eq!(
            pt.affected_public_account_ids(),
            vec![addr],
            "INVARIANT VIOLATION [AffectedAccountsContainSigners]: \
             a self-transfer affects exactly its signer",
        );
    }
});
