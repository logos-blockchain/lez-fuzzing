#![cfg_attr(feature = "fuzzer-libfuzzer", no_main)]
//! Path B — full state-transition coverage for the privacy-preserving executor.
//!
//! This is the main target that drives `LeeTransaction::PrivacyPreserving` through
//! `execute_check_on_state` with a proof that *passes* `Proof::is_valid_for`, reaching the
//! transaction's public part and the `apply_state_diff` state mutation. The passing
//! proof is a dev-mode fake receipt synthesised per message by
//! [`fuzz_props::privacy::synthesize_passing_proof`] — see that module for the binding
//! caveat. Requires `RISC0_DEV_MODE=1` (set by every `just fuzz` recipe).
//!
//! # Invariants asserted
//!
//! Because the proof is *forced* to pass, balance conservation is intentionally **not**
//! asserted (under a real proof the circuit enforces it, and forcing a pass bypasses exactly
//! that). The properties below all hold regardless of the proof being synthesised:
//!
//! * **No panic** — the executor never crashes on any generated transaction.
//! * **StateIsolationOnFailure / FailedTxNonceStability** — a rejected transaction leaves
//!   public balances and nonces untouched (shared, mutation-tested invariants).
//! * **PrivateStateIsolationOnFailure** — a rejected transaction inserts no commitments.
//! * **CommitmentInsertion** — every commitment in an accepted transaction is a member of
//!   the commitment set afterwards.
//! * **NonceIncrementCorrectness** — an accepted transaction increments each signer's public
//!   account nonce by exactly one (bug class #5: nonce-increment asymmetry).
//! * **PublicEffectsApplied** — each public account of an accepted transaction equals its
//!   pre-state with the native `Transfer`/`Credit` messages crossing the proven boundary
//!   folded in order (and the signer's nonce increment and key rotation, if it signed);
//!   nothing else about the account changes. An accepted transaction whose messages would
//!   underflow or overflow a balance is itself a violation.
//! * **ReplayRejection** — re-applying an accepted transaction is rejected.

use std::collections::BTreeMap;

use arbitrary::{Arbitrary, Unstructured};
use common::transaction::LeeTransaction;
use fuzz_props::generators::{arbitrary_fuzz_state, signer_account_ids};
use fuzz_props::invariants::{
    BalanceSnapshot, FailedTxNonceStability, InvariantCtx, NonceSnapshot, ProtocolInvariant,
    StateIsolationOnFailure, assert_nonce_increment_correctness, assert_replay_rejection,
    native_balance, signer_next_keys, with_signer_update,
};
use fuzz_props::privacy::arb_privacy_preserving_tx;
use nssa::native_token::{Message as NativeMessage, NATIVE_TOKEN_PROGRAM_ID, encode_balance};
use nssa::{AccountId, BoundaryStep, V03State};

/// The balances the native messages crossing `boundary` leave in each account they reach.
///
/// `None` if some crossing reaches another program: its effect is not modelled here (it needs
/// a deployed guest to apply).
fn expected_balances(
    boundary: &[BoundaryStep],
    state_before: &V03State,
) -> Option<BTreeMap<AccountId, u128>> {
    let mut balances: BTreeMap<AccountId, u128> = BTreeMap::new();
    for step in boundary {
        let BoundaryStep::PrivateToPublic(delivery) = step else {
            continue;
        };
        let to = delivery.envelope.to;
        if to.program_account_id != NATIVE_TOKEN_PROGRAM_ID {
            return None;
        }
        let message: NativeMessage = borsh::from_slice(&delivery.envelope.message).expect(
            "INVARIANT VIOLATION [PublicEffectsApplied]: transaction accepted with an \
             undecodable native message",
        );
        let credited = match message {
            NativeMessage::Transfer { to: recipient, amount } => {
                assert!(
                    delivery.grants.contains(&to),
                    "INVARIANT VIOLATION [PublicEffectsApplied]: transaction accepted although \
                     a native transfer carries no grant over the account it debits",
                );
                let balance = balances
                    .entry(to.account_id)
                    .or_insert_with(|| native_balance(state_before, to.account_id));
                *balance = balance.checked_sub(amount).expect(
                    "INVARIANT VIOLATION [PublicEffectsApplied]: transaction accepted although \
                     a native transfer underflows the sender's balance",
                );
                Some((recipient, amount))
            }
            NativeMessage::Credit(amount) => Some((to.account_id, amount)),
            NativeMessage::ReadState => None,
        };
        if let Some((recipient, amount)) = credited {
            let balance = balances
                .entry(recipient)
                .or_insert_with(|| native_balance(state_before, recipient));
            *balance = balance.checked_add(amount).expect(
                "INVARIANT VIOLATION [PublicEffectsApplied]: transaction accepted although a \
                 native credit overflows the recipient's balance",
            );
        }
    }
    Some(balances)
}

fuzz_props::fuzz_entry!(|data: &[u8]| {
    let mut u = Unstructured::new(data);

    // Fuzz-driven genesis accounts (with keys) — same approach as fuzz_state_transition.
    let fuzz_accs = match arbitrary_fuzz_state(&mut u) {
        Ok(accs) => accs,
        Err(_) => return,
    };
    let init_accs: Vec<(AccountId, u128)> = fuzz_accs
        .iter()
        .map(|a| (a.account_id, a.balance))
        .collect();
    let mut state = fuzz_props::genesis::genesis_state(&init_accs, vec![]);

    // Apply a short sequence so multi-transaction state evolution (commitment growth,
    // signer-nonce advance) is exercised. Each transaction's proof is synthesised against
    // the *current* (already-mutated) state.
    let n_txs: u8 = u8::arbitrary(&mut u).unwrap_or(0) % 6;
    for i in 0..n_txs {
        let Ok(tx) = arb_privacy_preserving_tx(&mut u, &state, &fuzz_accs) else {
            break;
        };

        // Capture everything needed for the success-path invariants *before* the
        // transaction is consumed by execution.
        let public_account_ids = tx.message().public_account_ids();
        let boundary = tx.message().execution.boundary.clone();
        let new_commitments = tx.message().execution.commitments();

        let lee_tx = LeeTransaction::PrivacyPreserving(tx);
        let signer_ids = signer_account_ids(&lee_tx);
        let next_keys = signer_next_keys(&lee_tx);

        // Stateless gate — the generator signs correctly so this passes, but we
        // keep the same gate the production path applies before state transitions.
        let Ok(lee_tx) = lee_tx.transaction_stateless_check() else {
            continue;
        };

        // Track the genesis accounts plus this transaction's signers and public accounts so
        // the isolation snapshots cover every account the transaction could touch.
        let mut tracked: Vec<AccountId> = init_accs.iter().map(|&(id, _)| id).collect();
        for &id in signer_ids.iter().chain(public_account_ids.iter()) {
            if !tracked.contains(&id) {
                tracked.push(id);
            }
        }
        let balances_before = BalanceSnapshot(
            tracked
                .iter()
                .map(|&id| (id, fuzz_props::invariants::native_balance(&state, id)))
                .collect(),
        );
        let nonces_before = NonceSnapshot(
            tracked
                .iter()
                .map(|&id| (id, state.get_account_by_id(id).nonce))
                .collect(),
        );
        let digest_before = state.commitment_set_digest();

        let block_id: u64 = 1 + u64::from(i);
        let timestamp: u64 = u64::from(i);
        let state_before = state.clone();

        let result = lee_tx.execute_check_on_state(&mut state, block_id, timestamp);
        let succeeded = result.is_ok();

        // ── Failure-path isolation (shared, mutation-tested invariants) ──────────────
        let ctx = InvariantCtx {
            state_before: &state_before,
            state_after: &state,
            execution_succeeded: succeeded,
            balances_before: balances_before.clone(),
            nonces_before: nonces_before.clone(),
        };
        if let Some(v) = StateIsolationOnFailure.check(&ctx) {
            panic!("INVARIANT VIOLATION [{}]: {}", v.invariant, v.message);
        }
        if let Some(v) = FailedTxNonceStability.check(&ctx) {
            panic!("INVARIANT VIOLATION [{}]: {}", v.invariant, v.message);
        }
        if !succeeded {
            // A rejected privacy-preserving transaction must not touch private state.
            assert_eq!(
                state.commitment_set_digest(),
                digest_before,
                "INVARIANT VIOLATION [PrivateStateIsolationOnFailure]: commitment set changed \
                 despite privacy-preserving transaction rejection",
            );
        }

        if let Ok(applied_tx) = result {
            // Every accepted commitment is now a member.
            for commitment in &new_commitments {
                assert!(
                    state.get_proof_for_commitment(commitment).is_some(),
                    "INVARIANT VIOLATION [CommitmentInsertion]: accepted commitment was not \
                     inserted into the commitment set",
                );
            }

            // Bug class #5 — the privacy path increments the nonce on the signer's *public*
            // account. Execution only touches actor states, never the nonce, so this holds for
            // every signer.
            assert_nonce_increment_correctness(&signer_ids, &nonces_before, &state);

            // Each tracked account is its pre-state with the crossing native messages folded
            // in, plus the signer's update.
            if let Some(balances) = expected_balances(&boundary, &state_before) {
                for &id in &tracked {
                    let mut expected = state_before.get_account_by_id(id);
                    if let Some(&balance) = balances.get(&id) {
                        expected
                            .data
                            .set_actor_state(NATIVE_TOKEN_PROGRAM_ID, encode_balance(balance));
                    }
                    assert_eq!(
                        state.get_account_by_id(id),
                        with_signer_update(expected, id, &next_keys),
                        "INVARIANT VIOLATION [PublicEffectsApplied]: public account is not its \
                         pre-state with the crossing native messages folded in",
                    );
                }
            }

            // An accepted transaction must be rejected on replay (spent nullifier / reused
            // commitment / advanced nonce / diverged proof journal).
            assert_replay_rejection(applied_tx, &mut state, block_id + 1, timestamp + 1);
        }
    }
});
