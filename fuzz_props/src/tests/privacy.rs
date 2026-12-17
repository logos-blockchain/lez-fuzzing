use std::collections::{BTreeMap, HashSet};

use arbitrary::Unstructured;

use crate::generators::{FuzzAccount, signer_account_ids};
use crate::privacy::{
    arb_account, arb_boundary, arb_conflicting_nullifier_pair, arb_crossing,
    arb_privacy_preserving_tx, arb_validity_window, build_pure_private_tx,
    push_private_action_if_unique, synthesize_passing_proof,
};
use common::transaction::LeeTransaction;
use nssa::native_token::{Message as NativeMessage, NATIVE_TOKEN_PROGRAM_ID};
use nssa::signature::PublicAccountSecret;
use nssa::{AccountId, Actor, BoundaryStep, PrivacyPreservingTransaction, V03State};
use nssa_core::account::Account;
use nssa_core::{Commitment, Nullifier, PrivateAction};

/// A structurally-valid [`PrivateAction`] whose nullifier digest is the live commitment-set
/// root of `state` (a member of `root_history` from genesis onwards, since the protocol seeds
/// the history with its dummy commitment) — so checks 4 and 5 both pass on a fresh state.
fn valid_private_action(state: &V03State, seed: u8) -> PrivateAction {
    let aid = AccountId::new([seed; 32]);
    PrivateAction {
        nullifier: Nullifier::for_account_initialization(&aid, &[seed; 32]),
        root: state.commitment_set_digest(),
        commitment: Commitment::new(&aid, &Account::default()),
        encrypted_post_state: nssa::EncryptedNote::default(),
    }
}

/// `synthesize_passing_proof` must drive the executor *past* proof verification (check 6)
/// into the public part and `apply_state_diff`. If the reconstructed journal were even one
/// byte off, `is_valid_for` would return `false` and the executor would stop at check 6 —
/// silently degrading Path B back to Path A.5. This test fails loudly in that case.
///
/// Fake-receipt verification is a pass-through only under `RISC0_DEV_MODE`; the test is a
/// no-op when the variable is unset (e.g. a bare `cargo test`). `just fuzz-props` exports
/// it, as does running with `RISC0_DEV_MODE=1 cargo test`.
#[test]
fn synthesized_proof_passes_verification_and_applies() {
    let dev_mode = std::env::var("RISC0_DEV_MODE").is_ok_and(|v| v == "1" || v == "true");
    if !dev_mode {
        return;
    }

    let mut state = crate::genesis::genesis_state(&[], vec![]);

    // No signers and a single valid private action (fresh commitment, nullifier bound to the
    // live root): checks 1–5 are trivially met, so the only way to reach the successful apply is
    // for the synthesised proof to pass check 6.
    let action = valid_private_action(&state, 7);
    let commitment = action.commitment;
    let tx = build_pure_private_tx(&state, None, vec![action]);

    state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .expect("a synthesised passing proof must drive the executor to success (check 6 + apply)");

    // Check 4 passed and applied: the commitment is now a member of the set.
    assert!(
        state.get_proof_for_commitment(&commitment).is_some(),
        "accepted commitment must be inserted into the commitment set",
    );

    // Replaying the same transaction must now be rejected (commitment already seen).
    assert!(
        state
            .transition_from_privacy_preserving_transaction(&tx, 2, 1)
            .is_err(),
        "replayed transaction must be rejected after its commitment was inserted",
    );
}

/// A pure-private transaction must name its signer in the public context too. Otherwise the
/// stateless check rejects it, and `fuzz_transaction_ordering_independence` would compare
/// transactions that are never accepted in either order.
#[test]
fn pure_private_tx_declares_its_signer() {
    let state = crate::genesis::genesis_state(&[], vec![]);
    let signer = nssa::test_utils::TestSigner::new(1);
    let tx = build_pure_private_tx(&state, Some(&signer), vec![valid_private_action(&state, 7)]);
    assert_eq!(signer_ids(&tx), [signer.account_id()]);
    LeeTransaction::PrivacyPreserving(tx)
        .transaction_stateless_check()
        .expect("a signed pure-private transaction must pass the stateless check");
}

/// Negative counterpart to `synthesized_proof_passes_verification_and_applies`: the synthesised `FakeReceipt` is a forgery that
/// must pass **only** under `RISC0_DEV_MODE`. With dev mode off, `Receipt::verify` runs the
/// real integrity check, the fake fails it, and the executor must reject the transaction at
/// check 6 — never reaching the public part or `apply_state_diff`.
///
/// This locks the dev-mode boundary in CI: it asserts the forgery is genuinely inert in a
/// production-mode verifier, so `synthesize_passing_proof` can never be mistaken for a
/// real-proof generator. It is the mirror of `synthesized_proof_passes_verification_and_applies`
/// — exactly one of the two runs in any given environment (a bare `cargo test` runs this one;
/// `RISC0_DEV_MODE=1 cargo test` runs the other), so both directions are covered across CI.
#[test]
fn synthesized_proof_is_rejected_without_dev_mode() {
    let dev_mode = std::env::var("RISC0_DEV_MODE").is_ok_and(|v| v == "1" || v == "true");
    if dev_mode {
        return;
    }

    let mut state = crate::genesis::genesis_state(&[], vec![]);

    // Same well-formed message as the positive test: checks 1–5 pass, so a rejection can only
    // come from check 6 (proof verification) failing on the fake receipt.
    let action = valid_private_action(&state, 7);
    let commitment = action.commitment;
    let tx = build_pure_private_tx(&state, None, vec![action]);

    assert!(
        state
            .transition_from_privacy_preserving_transaction(&tx, 1, 0)
            .is_err(),
        "a synthesised fake receipt must be rejected at check 6 when RISC0_DEV_MODE is off - \
         the forgery must never verify in a production-mode verifier",
    );

    // The rejection must also leave private state untouched (no commitment inserted).
    assert!(
        state.get_proof_for_commitment(&commitment).is_none(),
        "a rejected transaction must not insert its commitment into the set",
    );
}

// ─────────────────────────────────────────────────────────────────────────────
//  Generator contract tests
//
//  The `arb_*` helpers in `privacy.rs` shape the fuzz input. Their bounding
//  arithmetic, dedup guards, and branch conditions decide the *shape* of every
//  generated transaction — how many signers/commitments/nullifiers it carries,
//  which accounts it touches, whether its proof is a passing one or garbage — but
//  none of that is visible in the encoded bytes, so the encoding/executor tests
//  cannot observe it. The tests below assert those shape guarantees directly.
// ─────────────────────────────────────────────────────────────────────────────

/// Tiny deterministic xorshift64 PRNG so the distributional generator test below
/// is reproducible (no `rand`, no clock seeding) yet samples a wide spread of inputs.
struct Rng(u64);

impl Rng {
    const fn new() -> Self {
        Self(0x9E37_79B9_7F4A_7C15)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13_u32;
        x ^= x >> 7_u32;
        x ^= x << 17_u32;
        self.0 = x;
        x
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            for (dst, src) in chunk.iter_mut().zip(bytes.iter()) {
                *dst = *src;
            }
        }
    }
}

/// `arb_account` caps the nonce at `u128 % 1024` to keep a forced-pass post-state
/// from driving a signer's nonce to `u128::MAX` (and tripping the protocol's
/// overflow panic on the subsequent increment). The cap must hold for every
/// generated account regardless of the fuzz bytes.
#[test]
fn arb_account_nonce_capped_below_1024() {
    let buf = vec![0xAB_u8; 1024];
    let mut u = Unstructured::new(&buf);
    for _ in 0_u32..8 {
        let acc = arb_account(&mut u).expect("arb_account never errors on fill_buffer primitives");
        assert!(
            acc.nonce.0 < 1024,
            "nonce {} must stay within the [0, 1024) cap for any input",
            acc.nonce.0
        );
    }
}

/// Both of `arb_account`'s explicit fields must be sourced from the fuzz
/// bytes, not left at `Account::default()` — deleting either assignment leaves
/// the corresponding field at its (zero) default.
#[test]
fn arb_account_fields_are_populated_from_fuzz_bytes() {
    let buf = vec![0xAB_u8; 256];
    let mut u = Unstructured::new(&buf);
    let acc = arb_account(&mut u).expect("arb_account never errors on fill_buffer primitives");
    let default = Account::default();

    assert_ne!(
        acc.data.native_balance(),
        default.data.native_balance(),
        "balance must be drawn from the fuzz bytes, not left at its default"
    );
    assert_ne!(
        acc.nonce, default.nonce,
        "nonce must be drawn from the fuzz bytes, not left at its default"
    );
}

/// `arb_validity_window` leaves the window unbounded for ~3 of every 4 selector
/// bytes (`u8 % 4 != 0`) so the success path stays frequently reachable. A selector
/// of `1` satisfies `1 % 4 != 0`, so the window must come back fully unbounded —
/// the function returns before it ever reads the follow-on bound bytes.
#[test]
fn arb_validity_window_selector_nonzero_is_unbounded() {
    // [selector=1, from_bool=1, from_val=2, to_bool=1, to_val=5]
    let buf = vec![1_u8, 1, 2, 1, 5];
    let mut u = Unstructured::new(&buf);
    let w = arb_validity_window(&mut u).expect("arb_validity_window never errors");
    assert_eq!(
        w.start(),
        None,
        "selector 1 (1 % 4 != 0) must yield an unbounded window"
    );
    assert_eq!(w.end(), None, "selector 1 must yield an unbounded window");
}

/// The remaining ~1 in 4 selectors (`u8 % 4 == 0`) take the bounded path, where the
/// follow-on bytes set actual `[from, to)` bounds. A selector of `0` must therefore
/// produce a window with at least one finite bound.
#[test]
fn arb_validity_window_selector_zero_is_bounded() {
    // [selector=0, from_bool=1, from_val=2, to_bool=1, to_val=5]
    let buf = vec![0_u8, 1, 2, 1, 5];
    let mut u = Unstructured::new(&buf);
    let w = arb_validity_window(&mut u).expect("arb_validity_window never errors");
    assert!(
        w.start().is_some() || w.end().is_some(),
        "selector 0 (0 % 4 == 0) must yield a bounded window"
    );
}

/// On the bounded path both bounds are kept in `0..8` via `u8 % 8` so they straddle
/// the harness's block/timestamp range. With `from_val = 8` (→ `8 % 8 = 0`) and
/// `to_val = 5` (→ `5`) the resulting window must be exactly `[0, 5)`.
#[test]
fn arb_validity_window_bounds_use_modulo_8() {
    // [selector=0, from_bool=1, from_val=8, to_bool=1, to_val=5] → window [0, 5)
    let buf = vec![0_u8, 1, 8, 1, 5];
    let mut u = Unstructured::new(&buf);
    let w = arb_validity_window(&mut u).expect("arb_validity_window never errors");
    assert_eq!(w.start(), Some(0_u64), "from must be 8 % 8 = 0");
    assert_eq!(w.end(), Some(5_u64), "to must be 5 % 8 = 5");
}

/// Drive `arb_privacy_preserving_tx` over many pseudo-random inputs and assert the
/// structural guarantees of the transactions it builds: the bounded counts, the
/// in-range account indexing, the deduplicated/non-empty field sets, and the
/// passing-vs-garbage proof mix. Six distinct keyed accounts give the signer count
/// headroom above its cap of 3 (so any over-counting shows up) and provide several
/// valid indices (so off-by-one indexing would read past the slice and panic).
///
/// Two flavours of check run here: per-iteration upper bounds that must hold for
/// *every* generated transaction, and end-of-run reachability checks that confirm
/// the interesting shapes actually occur across the sampled inputs.
/// Which branches of the extra-id `if !accounts.is_empty() && bool::arbitrary(u)?` were
/// observable across a transaction's non-signer "extra" public-account ids.
#[derive(Default)]
struct ExtraKinds {
    /// At least one extra (non-signer id) was appended at all.
    any: bool,
    /// An extra equal to a *known* fuzz-account id (the `&&`-true branch).
    known: bool,
    /// An extra that is a *random* id (the `else` branch).
    random: bool,
}

/// Classify a message's extras. Any non-signer id among the declared accounts was appended by the
/// extra-id `if`; a *known* id can only come from its `&&`-true branch.
fn classify_extras(
    public_account_ids: &[AccountId],
    signer_ids: &[AccountId],
    known_ids: &HashSet<AccountId>,
) -> ExtraKinds {
    let mut kinds = ExtraKinds::default();
    for id in public_account_ids {
        if signer_ids.contains(id) {
            continue;
        }
        kinds.any = true;
        if known_ids.contains(id) {
            kinds.known = true;
        } else {
            kinds.random = true;
        }
    }
    kinds
}

#[test]
fn arb_privacy_preserving_tx_generator_invariants() {
    let accounts = keyed_accounts(6);
    let genesis: Vec<(AccountId, u128)> =
        accounts.iter().map(|a| (a.account_id, a.balance)).collect();
    let state = crate::genesis::genesis_state(&genesis, vec![]);

    let known_ids: HashSet<AccountId> = accounts.iter().map(|a| a.account_id).collect();

    let mut rng = Rng::new();
    let mut buf = vec![0_u8; 8192];

    let mut oks = 0_usize;
    let mut max_signers = 0_usize;
    let mut saw_signer = false;
    let mut saw_extra = false;
    let mut saw_known_extra = false;
    let mut saw_random_extra = false;
    let mut max_private_actions = 0_usize;
    let mut garbage = 0_usize;
    let mut saw_garbage = false;
    let mut max_crossings = 0_usize;
    let mut saw_evidence = false;
    let mut saw_block_window = false;
    let mut saw_timestamp_window = false;

    for _ in 0..2000_usize {
        rng.fill(&mut buf);
        let mut u = Unstructured::new(&buf);
        // Never returns Err: every leaf is a `fill_buffer`-backed primitive that
        // zero-pads rather than failing. (Indexing an account slice out of range
        // would instead panic — also a failure this test would surface.)
        let tx = arb_privacy_preserving_tx(&mut u, &state, &accounts)
            .expect("generator never returns Err for fill_buffer-backed primitives");
        oks += 1;
        let msg = tx.message();

        let signer_ids = signer_ids(&tx);
        // Signing must pair one entry with each nonce, or the stateless gate drops the input.
        assert!(
            LeeTransaction::PrivacyPreserving(tx.clone())
                .transaction_stateless_check()
                .is_ok(),
            "a generated transaction must pass the stateless check"
        );
        let n_signers = signer_ids.len();
        max_signers = max_signers.max(n_signers);
        saw_signer |= n_signers >= 1;

        // ── per-transaction upper bounds ──
        // The signer count is drawn modulo `max_signers + 1`, so it can never exceed
        // the cap of 3 distinct signers.
        assert!(n_signers <= 3, "n_signers {n_signers} exceeds the cap of 3");
        // At most 3 signers plus at most 3 extra ids (both deduplicated).
        assert!(
            msg.public_context.actors.len() <= 6,
            "declared actors {} exceed signers (<=3) + extras (<=3)",
            msg.public_context.actors.len()
        );
        let public_account_ids = msg.public_account_ids();
        max_crossings = max_crossings.max(msg.execution.boundary.len() / 2);
        saw_evidence |= !msg.admission_evidence.is_empty();
        let validity = &msg.execution.validity;
        saw_block_window |= validity.blocks.start().or(validity.blocks.end()).is_some();
        saw_timestamp_window |= validity
            .timestamps
            .start()
            .or(validity.timestamps.end())
            .is_some();
        // `private_actions` count is drawn modulo 4 (0..=3), with a non-empty fallback.
        assert!(
            (1..=3).contains(&msg.execution.private_actions.len()),
            "private_actions {} outside the expected 1..=3 range",
            msg.execution.private_actions.len()
        );
        // Nullifiers and commitments across private actions must be unique (validator
        // check 2).
        let nullifiers = msg.execution.nullifiers();
        let unique_nullifiers: HashSet<_> = nullifiers.iter().map(|(n, _)| *n).collect();
        assert_eq!(
            unique_nullifiers.len(),
            nullifiers.len(),
            "private-action nullifiers must be deduplicated"
        );
        let commitments = msg.execution.commitments();
        let unique_commitments: HashSet<_> = commitments.iter().collect();
        assert_eq!(
            unique_commitments.len(),
            commitments.len(),
            "private-action commitments must be deduplicated"
        );

        // Classify the non-signer "extras" by which branch of the extra-id `if` produced
        // them — a *known* fuzz-account id, a *random* id, or both.
        let extras = classify_extras(&public_account_ids, &signer_ids, &known_ids);
        saw_extra |= extras.any;
        saw_known_extra |= extras.known;
        saw_random_extra |= extras.random;

        max_private_actions = max_private_actions.max(msg.execution.private_actions.len());

        // Which proof branch ran? A synthesized passing proof is a deterministic
        // function of the message; re-synthesizing reproduces it byte-for-byte, so
        // anything else is the garbage-bytes branch.
        let synth = synthesize_passing_proof(msg);
        if tx.witness_set().proof() == &synth {
            // synthesized passing proof
        } else {
            garbage += 1;
            saw_garbage = true;
        }
    }

    assert!(
        oks > 1000,
        "expected many successful generations, got {oks}"
    );

    // ── reachability across the sampled inputs ──
    // With accounts present, transactions must sometimes carry signers.
    assert!(saw_signer, "no transaction ever carried a signer");
    // The full signer range up to the cap of 3 distinct signers must be reachable.
    assert_eq!(
        max_signers, 3,
        "the generator never reached 3 distinct signers"
    );
    // Extra public account ids must actually get appended.
    assert!(
        saw_extra,
        "the generator never appended an extra public account id"
    );
    // Both branches `if !accounts.is_empty() && bool::arbitrary(u)?` must be
    // reachable. The known-account branch must fire (else `delete !` — which short-circuits to
    // the random branch when accounts are present — would be indistinguishable)
    assert!(
        saw_known_extra,
        "the generator never appended a *known* fuzz-account id as an extra"
    );
    // …and the random branch must fire (else `&&`→`||` — which short-circuits to the known
    // branch when accounts are present — would be indistinguishable).
    assert!(
        saw_random_extra,
        "the generator never appended a *random* id as an extra"
    );
    // Multiple distinct private actions must be reachable (the dedup must keep, not drop).
    assert!(
        max_private_actions >= 2,
        "the generator never produced >= 2 private actions"
    );
    assert_eq!(
        max_crossings, 3,
        "the generator must reach 3 crossings and never exceed them"
    );
    assert!(
        saw_evidence,
        "the generator never proved a new account to be public"
    );
    assert!(
        saw_block_window && saw_timestamp_window,
        "the generator never bounded a block or timestamp validity window"
    );
    // The garbage-proof branch (~1 in 8) must be reachable at all.
    assert!(saw_garbage, "the generator never produced a garbage proof");
    // The garbage-proof rate must sit near the intended 1/8. Integer bands avoid float
    // arithmetic: it must fall within [1/16, 1/4].
    assert!(
        garbage * 4 <= oks,
        "garbage-proof rate {garbage}/{oks} is above 1/4 (expected ~1/8)"
    );
    assert!(
        garbage * 16 >= oks,
        "garbage-proof rate {garbage}/{oks} is below 1/16 (expected ~1/8)"
    );
}

/// The private-action dedup guard must reject a *partial* collision — a candidate sharing
/// only the nullifier, or only the commitment, with an already-kept action — because
/// validator check 2 requires nullifiers and commitments to *each* be unique across the
/// message. Random fuzz draws never produce partial collisions (both fields derive from
/// independent 32-byte draws), so this pins the guard's `||` directly: mutated to `&&`,
/// both partial-collision cases below would be accepted and the assertions fail.
#[test]
fn push_private_action_if_unique_rejects_partial_collisions() {
    let state = crate::genesis::genesis_state(&[], vec![]);
    let kept = valid_private_action(&state, 1);
    let fresh = valid_private_action(&state, 2);

    let mut actions = Vec::new();
    push_private_action_if_unique(&mut actions, kept.clone());
    assert_eq!(actions.len(), 1, "first action must always be accepted");

    // Same nullifier, different commitment → rejected (duplicate-nullifier check 2).
    let mut nullifier_clash = fresh.clone();
    nullifier_clash.nullifier = kept.nullifier;
    push_private_action_if_unique(&mut actions, nullifier_clash);
    assert_eq!(
        actions.len(),
        1,
        "an action sharing only the nullifier must be rejected"
    );

    // Different nullifier, same commitment → rejected (duplicate-commitment check 2).
    let mut commitment_clash = fresh.clone();
    commitment_clash.commitment = kept.commitment;
    push_private_action_if_unique(&mut actions, commitment_clash);
    assert_eq!(
        actions.len(),
        1,
        "an action sharing only the commitment must be rejected"
    );

    // Fully distinct → accepted.
    push_private_action_if_unique(&mut actions, fresh.clone());
    assert_eq!(actions.len(), 2, "a fully distinct action must be kept");

    // Exact duplicate → rejected.
    push_private_action_if_unique(&mut actions, fresh);
    assert_eq!(actions.len(), 2, "an exact duplicate must be rejected");
}

// ── arb_conflicting_nullifier_pair ──────────────────────────────────────────────────────
// The pair builder underpins `fuzz_transaction_ordering_independence`: it must always yield
// two transactions that use *distinct* signers (so a rejection of the second application is
// attributable to the shared nullifier, not a nonce clash) and index only within the account
// set. These tests pin the account-count guard, the collision-repair branch, and the modular
// index arithmetic.

/// `n` distinct fuzz accounts, held by the secrets `[1; 32]`, `[2; 32]`, ….
fn keyed_accounts(n: u8) -> Vec<FuzzAccount> {
    (1..=n)
        .map(|i| FuzzAccount::new(&PublicAccountSecret::new([i; 32]), 1_000_000))
        .collect()
}

/// The signer ids a transaction's message names.
fn signer_ids(tx: &PrivacyPreservingTransaction) -> Vec<AccountId> {
    signer_account_ids(&LeeTransaction::PrivacyPreserving(tx.clone()))
}

/// The builder needs two distinct accounts: fewer than two is always rejected (before any
/// index arithmetic runs), exactly two always succeeds. This pins the `accounts.len() < 2`
/// guard against `==` / `>` / `<=` mutations.
#[test]
fn arb_conflicting_nullifier_pair_requires_two_accounts() {
    let accounts = keyed_accounts(2);
    let genesis: Vec<(AccountId, u128)> =
        accounts.iter().map(|a| (a.account_id, a.balance)).collect();
    let state = crate::genesis::genesis_state(&genesis, vec![]);

    let mut rng = Rng::new();
    let mut buf = vec![0_u8; 512];
    rng.fill(&mut buf);

    // Zero accounts: rejected by the guard. A guard mutated to `== 2` / `> 2` would fall
    // through and divide by `accounts.len() == 0`, panicking — also a failure this catches.
    let mut u0 = Unstructured::new(&buf);
    assert!(
        arb_conflicting_nullifier_pair(&mut u0, &state, &[]).is_err(),
        "an empty account set must be rejected"
    );
    // One account: still rejected — there is no room for two distinct signers.
    let mut u1 = Unstructured::new(&buf);
    assert!(
        arb_conflicting_nullifier_pair(&mut u1, &state, &accounts[..1]).is_err(),
        "a single-account set must be rejected"
    );
    // Two accounts: must succeed. A guard mutated to `== 2` / `<= 2` would reject this.
    let mut u2 = Unstructured::new(&buf);
    assert!(
        arb_conflicting_nullifier_pair(&mut u2, &state, &accounts).is_ok(),
        "two distinct accounts must yield a pair"
    );
}

/// When both index bytes select the same account (`i == j`), the repair branch
/// `j = (i + 1) % len` must pick the *other* account so the pair keeps distinct signers.
/// Forcing `i == j == 0` over two accounts exercises that branch: the only correct outcome is
/// signers `{account 0, account 1}`. This pins the `j == i` test, the `(i + 1) % len` repair,
/// and the two distinctness guards (`== 2` mutations of them all reject this otherwise-valid
/// input, and the arithmetic mutations either repair to `j == i` again or index out of range).
#[test]
fn arb_conflicting_nullifier_pair_repairs_colliding_indices() {
    let accounts = keyed_accounts(2);
    let genesis: Vec<(AccountId, u128)> =
        accounts.iter().map(|a| (a.account_id, a.balance)).collect();
    let state = crate::genesis::genesis_state(&genesis, vec![]);

    let mut rng = Rng::new();
    let mut buf = vec![0_u8; 512];
    rng.fill(&mut buf);
    // The first two bytes are the `i` and `j` index draws; zero both so `i == j == 0`.
    buf[0] = 0;
    buf[1] = 0;

    let mut u = Unstructured::new(&buf);
    let (tx_b, tx_c) = arb_conflicting_nullifier_pair(&mut u, &state, &accounts)
        .expect("colliding indices must be repaired into two distinct signers, not rejected");

    let sb = signer_ids(&tx_b);
    let sc = signer_ids(&tx_c);
    assert_eq!(sb.len(), 1, "tx_b must carry exactly one signer");
    assert_eq!(sc.len(), 1, "tx_c must carry exactly one signer");
    assert_ne!(
        sb[0], sc[0],
        "a conflicting pair must use two distinct signers"
    );

    let known: HashSet<AccountId> = accounts.iter().map(|a| a.account_id).collect();
    assert!(
        known.contains(&sb[0]) && known.contains(&sc[0]),
        "both signers must be drawn from the account set"
    );
}

/// Over many random inputs the index arithmetic must stay within the account slice. A `% len`
/// mutated to `/ len` or `+ len` computes an out-of-range index and panics on `accounts[i]`;
/// the modulo keeps every draw in range and the two signers distinct.
#[test]
fn arb_conflicting_nullifier_pair_indexes_in_range() {
    let accounts = keyed_accounts(2);
    let genesis: Vec<(AccountId, u128)> =
        accounts.iter().map(|a| (a.account_id, a.balance)).collect();
    let state = crate::genesis::genesis_state(&genesis, vec![]);
    let known: HashSet<AccountId> = accounts.iter().map(|a| a.account_id).collect();

    let mut rng = Rng::new();
    let mut buf = vec![0_u8; 512];
    for _ in 0..500_usize {
        rng.fill(&mut buf);
        let mut u = Unstructured::new(&buf);
        let (tx_b, tx_c) = arb_conflicting_nullifier_pair(&mut u, &state, &accounts)
            .expect("two distinct accounts always yield a pair");
        let sb = signer_ids(&tx_b);
        let sc = signer_ids(&tx_c);
        assert_ne!(sb[0], sc[0], "conflicting-pair signers must be distinct");
        assert!(
            known.contains(&sb[0]) && known.contains(&sc[0]),
            "signers must be drawn from the account set"
        );
    }
}

/// The crossing count is the first byte reduced `% 4`, each crossing being a call and the end
/// of its subtree. With a count byte of `7` that is `7 % 4 = 3` (a `/` would give 1); with
/// `252` it is `0` (a `/` would give 63).
#[test]
fn arb_boundary_count_uses_modulo_4() {
    let targets = [AccountId::new([9; 32])];
    let mut buf = vec![1_u8; 1024];
    buf[0] = 7;
    let boundary = arb_boundary(&mut Unstructured::new(&buf), &targets).expect("never errors");
    assert_eq!(boundary.len(), 6, "7 % 4 = 3 crossings of two steps each");
    for crossing in boundary.chunks(2) {
        assert!(matches!(
            crossing,
            [
                BoundaryStep::PrivateToPublic(_),
                BoundaryStep::EndPublicSubtree
            ]
        ));
    }

    let none = arb_boundary(&mut Unstructured::new(&buf), &[]).expect("never errors");
    assert!(none.is_empty(), "no declared account, no crossing");

    buf[0] = 252;
    let empty = arb_boundary(&mut Unstructured::new(&buf), &targets).expect("never errors");
    assert!(empty.is_empty(), "252 % 4 = 0 crossings");
}

/// `[target index, sender (32 x 0x07), selector, use_u64, amount (16 x 0x07), transfer, to]`.
fn crossing_bytes(selector: u8, transfer: u8) -> Vec<u8> {
    let mut buf = vec![1_u8];
    buf.extend([0x07_u8; 32]);
    buf.extend([selector, 0]);
    buf.extend([0x07_u8; 16]);
    buf.extend([transfer, 0]);
    buf
}

/// A selector byte with `selector % 4 != 0` takes the native-token path. A selector of `1`
/// distinguishes `%` from `/` (`1 / 4 == 0` would take the other path).
#[test]
fn arb_crossing_nonzero_selector_is_a_native_message() {
    let targets = [AccountId::new([8; 32]), AccountId::new([9; 32])];
    let to = Actor::native_balance(targets[1]);
    let amount = u128::from_le_bytes([0x07; 16]);

    let credit =
        arb_crossing(&mut Unstructured::new(&crossing_bytes(1, 0)), &targets).expect("no error");
    assert_eq!(credit.envelope.to, to);
    assert_eq!(
        credit.envelope.from.program_account_id,
        NATIVE_TOKEN_PROGRAM_ID
    );
    assert_eq!(
        borsh::from_slice::<NativeMessage>(&credit.envelope.message).expect("decodes"),
        NativeMessage::Credit(amount)
    );
    assert!(credit.grants.is_empty(), "a credit needs no authorization");

    let transfer =
        arb_crossing(&mut Unstructured::new(&crossing_bytes(1, 1)), &targets).expect("no error");
    assert_eq!(transfer.envelope.to, to);
    assert_eq!(
        borsh::from_slice::<NativeMessage>(&transfer.envelope.message).expect("decodes"),
        NativeMessage::Transfer {
            to: targets[0],
            amount
        }
    );
    assert!(
        transfer.grants.contains(&to),
        "a transfer carries the grant over the account it debits"
    );
}

/// A selector byte with `selector % 4 == 0` takes the arbitrary-program path. A selector of `4`
/// distinguishes `%` from `/` (`4 / 4 == 1` would take the native path).
#[test]
fn arb_crossing_zero_selector_is_an_arbitrary_program_message() {
    let mut buf = vec![0_u8];
    buf.extend([0x07_u8; 32]);
    buf.push(4);
    buf.extend([0xAA_u8; 32]);
    buf.extend([0_u8; 8]);
    let target = AccountId::new([9; 32]);
    let crossing = arb_crossing(&mut Unstructured::new(&buf), &[target]).expect("no error");
    assert_eq!(
        crossing.envelope.to,
        Actor::new(target, AccountId::new([0xAA; 32]))
    );
}

/// Generated transactions must actually be *accepted*, with crossings that move balances and
/// with accounts they create — otherwise the success-path invariants of
/// `fuzz_privacy_preserving_state_transition` are never exercised.
///
/// Needs the dev-mode verifier, like the positive proof test above.
#[test]
fn generated_transactions_reach_the_public_part_and_apply() {
    let dev_mode = std::env::var("RISC0_DEV_MODE").is_ok_and(|v| v == "1" || v == "true");
    if !dev_mode {
        return;
    }
    let accounts: Vec<FuzzAccount> = (1..=4_u8)
        .map(|i| FuzzAccount::new(&PublicAccountSecret::new([i; 32]), u128::MAX / 8))
        .collect();
    let genesis: BTreeMap<AccountId, u128> =
        accounts.iter().map(|a| (a.account_id, a.balance)).collect();
    let state = crate::genesis::genesis_state(
        &genesis.iter().map(|(k, v)| (*k, *v)).collect::<Vec<_>>(),
        vec![],
    );

    let mut rng = Rng::new();
    let mut buf = vec![0_u8; 8192];
    let (mut debited, mut credited, mut created) = (false, false, false);
    for _ in 0..1000_usize {
        rng.fill(&mut buf);
        let tx = arb_privacy_preserving_tx(&mut Unstructured::new(&buf), &state, &accounts)
            .expect("generator never returns Err");
        let mut after = state.clone();
        if after
            .transition_from_privacy_preserving_transaction(&tx, 1, 0)
            .is_err()
        {
            continue;
        }
        for id in tx.message().public_account_ids() {
            let balance = crate::invariants::native_balance(&after, id);
            match genesis.get(&id) {
                Some(before) => {
                    debited |= balance < *before;
                    credited |= balance > *before;
                }
                None => created |= balance > 0,
            }
        }
    }
    assert!(debited, "no accepted transaction debited a public account");
    assert!(
        credited,
        "no accepted transaction credited a public account"
    );
    assert!(created, "no accepted transaction funded a new account");
}

/// Private genesis accounts go in through a synthesised transaction; both their commitments and
/// their nullifiers must be in the resulting state.
#[test]
fn genesis_state_inserts_private_accounts() {
    let dev_mode = std::env::var("RISC0_DEV_MODE").is_ok_and(|v| v == "1" || v == "true");
    if !dev_mode {
        return;
    }
    let pairs: Vec<(Commitment, Nullifier)> = (1..=40_u8)
        .map(|i| {
            (
                Commitment::new(&AccountId::new([i; 32]), &Account::default()),
                Nullifier::for_dummy(&[i; 32]),
            )
        })
        .collect();
    let state = crate::genesis::genesis_state(&[], pairs.clone());
    for (commitment, nullifier) in &pairs {
        assert!(state.get_proof_for_commitment(commitment).is_some());
        assert!(state.is_spent(nullifier));
    }
}
