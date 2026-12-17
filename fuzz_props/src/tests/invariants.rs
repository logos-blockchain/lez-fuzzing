use crate::generators::test_accounts;
use crate::invariants::{
    BalanceConservation, BalanceSnapshot, FailedTxNonceStability, InvariantCtx, NonceSnapshot,
    ProtocolInvariant, StateIsolationOnFailure, assert_invariants,
    assert_nonce_increment_correctness, assert_replay_rejection, assert_tx_execution_invariants,
    native_balance, signer_next_keys, with_signer_update,
};
use common::transaction::LeeTransaction;
use nssa::V03State;
use nssa_core::account::Nonce;

fn make_empty_state() -> V03State {
    crate::genesis::genesis_state(&[], vec![])
}

fn make_empty_snapshot() -> BalanceSnapshot {
    BalanceSnapshot(std::collections::HashMap::new())
}

fn make_empty_nonce_snapshot() -> NonceSnapshot {
    NonceSnapshot(std::collections::HashMap::new())
}

#[test]
fn invariant_state_isolation_on_failure_does_not_panic_on_error() {
    let state = make_empty_state();
    let ctx = InvariantCtx {
        state_before: &state,
        state_after: &state,
        execution_succeeded: false,
        balances_before: make_empty_snapshot(),
        nonces_before: make_empty_nonce_snapshot(),
    };
    assert_invariants(&ctx);
}

#[test]
fn assert_invariants_does_not_panic_on_success_with_empty_state() {
    let state = make_empty_state();
    let ctx = InvariantCtx {
        state_before: &state,
        state_after: &state,
        execution_succeeded: true,
        balances_before: make_empty_snapshot(),
        nonces_before: make_empty_nonce_snapshot(),
    };
    assert_invariants(&ctx);
}

#[test]
fn balance_conservation_catches_inflation_on_success() {
    let acc_id = nssa::AccountId::new([1_u8; 32]);
    let state_before = crate::genesis::genesis_state(&[(acc_id, 100)], vec![]);
    let state_after = crate::genesis::genesis_state(&[(acc_id, 200)], vec![]);

    let mut balances = std::collections::HashMap::new();
    balances.insert(acc_id, 100_u128);

    let ctx = InvariantCtx {
        state_before: &state_before,
        state_after: &state_after,
        execution_succeeded: true,
        balances_before: BalanceSnapshot(balances),
        nonces_before: make_empty_nonce_snapshot(),
    };

    let result = std::panic::catch_unwind(|| assert_invariants(&ctx));
    assert!(result.is_err(), "expected panic for balance inflation");
}

#[test]
fn nonce_increment_correctness_passes_with_no_signers() {
    let state = make_empty_state();
    assert_nonce_increment_correctness(&[], &make_empty_nonce_snapshot(), &state);
}

#[test]
fn nonce_increment_correctness_passes_when_signer_not_in_snapshot() {
    let acc_id = nssa::AccountId::new([9_u8; 32]);
    let state = make_empty_state();
    assert_nonce_increment_correctness(&[acc_id], &make_empty_nonce_snapshot(), &state);
}

#[test]
fn nonce_increment_correctness_catches_unchanged_nonce() {
    let acc_id = nssa::AccountId::new([3_u8; 32]);
    let state = crate::genesis::genesis_state(&[], vec![]);

    let mut nonces = std::collections::HashMap::new();
    nonces.insert(acc_id, Nonce(5));

    let result = std::panic::catch_unwind(|| {
        assert_nonce_increment_correctness(&[acc_id], &NonceSnapshot(nonces), &state);
    });
    assert!(result.is_err(), "expected panic for unchanged nonce");
}

#[test]
fn failed_tx_nonce_stability_catches_nonce_mutation() {
    let acc_id = nssa::AccountId::new([2_u8; 32]);
    let state_before = crate::genesis::genesis_state(&[(acc_id, 100)], vec![]);
    let state_after = crate::genesis::genesis_state(&[(acc_id, 100)], vec![]);

    let mut nonces = std::collections::HashMap::new();
    nonces.insert(acc_id, Nonce(1));

    let mut balances = std::collections::HashMap::new();
    balances.insert(acc_id, 100_u128);

    let ctx = InvariantCtx {
        state_before: &state_before,
        state_after: &state_after,
        execution_succeeded: false,
        balances_before: BalanceSnapshot(balances),
        nonces_before: NonceSnapshot(nonces),
    };

    let result = std::panic::catch_unwind(|| assert_invariants(&ctx));
    assert!(
        result.is_err(),
        "expected panic for nonce mutation on failure"
    );
}

/// Verifies that `BalanceSnapshot::total` returns the correct arithmetical sum.
#[test]
fn balance_snapshot_total_is_correct_sum() {
    let mut map = std::collections::HashMap::new();
    map.insert(nssa::AccountId::new([1_u8; 32]), 100_u128);
    map.insert(nssa::AccountId::new([2_u8; 32]), 200_u128);
    map.insert(nssa::AccountId::new([3_u8; 32]), 700_u128);
    let snap = BalanceSnapshot(map);
    assert_eq!(
        snap.total(),
        1000,
        "BalanceSnapshot::total must sum all balances"
    );
}

/// Ensures `total()` is non-zero when accounts have positive balances.
///
/// Together with `balance_snapshot_total_is_correct_sum`, this forms a pair that
/// catches the `replace total with 0` mutation even when the expected sum is zero
/// in other tests.
#[test]
fn balance_snapshot_total_nonzero_for_positive_balances() {
    let mut map = std::collections::HashMap::new();
    map.insert(nssa::AccountId::new([42_u8; 32]), 1_u128);
    let snap = BalanceSnapshot(map);
    assert_ne!(
        snap.total(),
        0,
        "BalanceSnapshot::total must not return 0 when accounts have positive balances \
         (mutation: replaced with literal 0)"
    );
}

/// Verifies that `StateIsolationOnFailure::name` returns a non-empty, non-"xyzzy" string.
#[test]
fn state_isolation_name_is_nonempty_and_not_placeholder() {
    let inv = StateIsolationOnFailure;
    let name = inv.name();
    assert!(
        !name.is_empty(),
        "StateIsolationOnFailure::name must not be empty"
    );
    assert_ne!(
        name, "xyzzy",
        "StateIsolationOnFailure::name must not be 'xyzzy'"
    );
    assert_eq!(name, "StateIsolationOnFailure");
}

/// Verifies that `BalanceConservation::name` returns a non-empty, non-"xyzzy" string.
#[test]
fn balance_conservation_name_is_nonempty_and_not_placeholder() {
    let inv = BalanceConservation;
    let name = inv.name();
    assert!(
        !name.is_empty(),
        "BalanceConservation::name must not be empty"
    );
    assert_ne!(
        name, "xyzzy",
        "BalanceConservation::name must not be 'xyzzy'"
    );
    assert_eq!(name, "BalanceConservation");
}

/// Verifies that `FailedTxNonceStability::name` returns a non-empty, non-"xyzzy" string.
#[test]
fn failed_tx_nonce_stability_name_is_nonempty_and_not_placeholder() {
    let inv = FailedTxNonceStability;
    let name = inv.name();
    assert!(
        !name.is_empty(),
        "FailedTxNonceStability::name must not be empty"
    );
    assert_ne!(
        name, "xyzzy",
        "FailedTxNonceStability::name must not be 'xyzzy'"
    );
    assert_eq!(name, "FailedTxNonceStability");
}

/// Verifies that `StateIsolationOnFailure::check` returns `Some` when execution failed and
/// the balance in `state_after` differs from `balances_before`.
#[test]
fn state_isolation_check_detects_balance_change_on_failure() {
    let acc_id = nssa::AccountId::new([1_u8; 32]);
    // State has balance 100 for acc_id.
    let state = crate::genesis::genesis_state(&[(acc_id, 100)], vec![]);

    // balances_before claims balance was 50, but state_after (== state) has 100.
    let mut balances = std::collections::HashMap::new();
    balances.insert(acc_id, 50_u128);

    let ctx = InvariantCtx {
        state_before: &state,
        state_after: &state,
        execution_succeeded: false, // failure → isolation invariant is active
        balances_before: BalanceSnapshot(balances),
        nonces_before: make_empty_nonce_snapshot(),
    };

    let inv = StateIsolationOnFailure;
    let result = inv.check(&ctx);
    assert!(
        result.is_some(),
        "StateIsolationOnFailure::check must return Some violation when \
         state_after balance (100) differs from balances_before (50) on a failed tx \
         (mutations: replace with None; delete !; replace != with ==)"
    );
}

/// Verifies that `assert_replay_rejection` panics when the replayed transaction is
/// accepted (i.e. NOT rejected — a genuine invariant violation).
#[test]
fn assert_replay_rejection_panics_when_replay_not_rejected() {
    let accounts = test_accounts();
    let (from_id, signer) = &accounts[0];
    let (to_id, _) = &accounts[1];

    let genesis: Vec<(nssa::AccountId, u128)> = accounts
        .iter()
        .map(|(id, _)| (*id, 10_000_000_u128))
        .collect();

    let tx = common::test_utils::create_transaction_native_token_transfer(
        *from_id, 0, *to_id, 100, signer,
    );
    let validated = tx
        .transaction_stateless_check()
        .expect("test setup: transaction must pass stateless validation");
    let mut scratch_state = crate::genesis::genesis_state(&genesis, vec![]);
    let applied_tx = validated
        .execute_check_on_state(&mut scratch_state, 1, 1)
        .expect("test setup: first execution must succeed (block_id=1, timestamp=1)");

    // Replay `applied_tx` (nonce 0) against a FRESH state still at nonce 0.
    // The nonce matches → execute_check_on_state ACCEPTS the replay — a protocol
    // violation that assert_replay_rejection must detect and panic on.
    let mut fresh_state = crate::genesis::genesis_state(&genesis, vec![]);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert_replay_rejection(applied_tx, &mut fresh_state, 1, 1);
    }));

    assert!(
        result.is_err(),
        "assert_replay_rejection must panic when the replayed tx is accepted \
         (mutation: replace function body with () \u{2014} no-op skips the check)"
    );
}

/// Verifies that `assert_tx_execution_invariants` is NOT a no-op by providing a
/// context that violates `StateIsolationOnFailure` and expecting a panic.
#[test]
fn assert_tx_execution_invariants_is_not_noop() {
    let acc_id = nssa::AccountId::new([5_u8; 32]);
    // Both state_before and state_after have the account at balance 100.
    let state_before = crate::genesis::genesis_state(&[(acc_id, 100)], vec![]);
    let mut state_after = crate::genesis::genesis_state(&[(acc_id, 100)], vec![]);

    // Lie: claim balance was 50 before.  State_after shows 100.
    // With execution_succeeded=false, StateIsolationOnFailure detects the discrepancy.
    let mut balances = std::collections::HashMap::new();
    balances.insert(acc_id, 50_u128);

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert_tx_execution_invariants(
            &state_before,
            &mut state_after,
            BalanceSnapshot(balances),
            make_empty_nonce_snapshot(),
            Err::<LeeTransaction, &str>("simulated failure"),
            (1, 1),
        );
    }));

    assert!(
        result.is_err(),
        "assert_tx_execution_invariants must panic on a StateIsolationOnFailure violation \
         (mutation: replace entire function body with () \u{2014} no-op skips all invariant checks)"
    );
}

/// `native_balance` must read the balance genesis stored in the state of the account's
/// native-token actor, and report zero for an account that holds none. A stubbed constant would make
/// every balance snapshot (and so every conservation / isolation check) vacuous.
#[test]
fn native_balance_reads_the_native_token_actor_state() {
    let funded = nssa::AccountId::new([0x51_u8; 32]);
    let also_funded = nssa::AccountId::new([0x52_u8; 32]);
    let absent = nssa::AccountId::new([0x53_u8; 32]);
    let state = crate::genesis::genesis_state(&[(funded, 12_345), (also_funded, 7)], vec![]);

    assert_eq!(native_balance(&state, funded), 12_345);
    assert_eq!(native_balance(&state, also_funded), 7);
    assert_eq!(
        native_balance(&state, absent),
        0,
        "an account with no native-token actor state has a zero balance"
    );
}

/// A signer's account after an accepted transaction is the diff's account plus exactly the
/// update `with_signer_update` models; every other account is the diff's account as is.
#[test]
fn with_signer_update_completes_the_validated_diff() {
    let accounts = test_accounts();
    let (from_id, signer) = &accounts[0];
    let (to_id, _) = &accounts[1];
    let state = crate::genesis::genesis_state(&[(*from_id, 1_000), (*to_id, 0)], vec![]);
    let tx = common::test_utils::create_transaction_native_token_transfer(
        *from_id, 0, *to_id, 100, signer,
    );
    let next_keys = signer_next_keys(&tx);
    assert_eq!(
        next_keys,
        std::collections::BTreeMap::from([(*from_id, signer.key_state(Nonce(1)))])
    );

    let diff = tx
        .validate_on_state(&state, 1, 0)
        .expect("test setup: the transfer must validate");
    let public_diff = diff.public_diff().clone();
    let mut after = state;
    after
        .apply_state_diff(diff)
        .expect("test setup: the diff must apply");

    for id in [*from_id, *to_id] {
        assert_eq!(
            with_signer_update(public_diff[&id].clone(), id, &next_keys),
            after.get_account_by_id(id)
        );
    }
    assert_ne!(
        public_diff[from_id],
        after.get_account_by_id(*from_id),
        "the diff alone must lack the signer's update"
    );
}
