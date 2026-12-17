use arbitrary::{Arbitrary, Unstructured};
use common::{
    block::{HashableBlockData, TransactionReceipt},
    transaction::LeeTransaction,
};
use nssa::{AccountId, signature::PublicAccountSecret, test_utils::TestSigner};

use crate::arbitrary_types::{ArbLeeTransaction, ArbPublicAccountSecret};
use proptest::prelude::*;
use testnet_initial_state::initial_pub_accounts_private_keys;

// ── Signer account ID extraction ─────────────────────────────────────────────

/// Extract the [`AccountId`]s of all signers of a transaction.  Used by fuzz targets that
/// need to verify nonce increments after `execute_check_on_state`.
///
/// A message names its signers as the keys of its nonce map; the witness entries only pair
/// with them by position.
#[must_use]
pub fn signer_account_ids(tx: &LeeTransaction) -> Vec<AccountId> {
    match tx {
        LeeTransaction::Public(tx) => tx.message().nonces.keys().copied().collect(),
        LeeTransaction::PrivacyPreserving(tx) => tx.message().nonces.keys().copied().collect(),
    }
}

// ── Fuzz-driven state generation ─────────────────────────────────────────────

/// An account with a fuzz-driven balance and secret, plus the [`AccountId`]
/// **derived from that secret**.
///
/// Deriving `account_id` from the secret (rather than drawing it independently) is what makes
/// the funded account and its signer the *same* account: a transfer signed by `signer` is
/// then authorized to spend `account_id`, so downstream generators like
/// [`arb_fuzz_native_transfer`] can actually reach the **successful** state-transition path
/// instead of always being rejected as unauthorized.
///
/// An account signs with a different key at every nonce. `signer` derives them all from the
/// one secret, so it keeps signing validly as the account's nonce advances.
pub struct FuzzAccount {
    pub account_id: AccountId,
    pub balance: u128,
    pub signer: TestSigner,
}

impl FuzzAccount {
    /// The account held by `secret`, with the given genesis balance.
    #[must_use]
    pub fn new(secret: &PublicAccountSecret, balance: u128) -> Self {
        let signer = TestSigner::from(secret);
        Self {
            account_id: signer.account_id(),
            balance,
            signer,
        }
    }
}

/// Generate 1–8 fuzz-driven accounts with arbitrary secrets (hence IDs) and balances.
///
/// Call this before generating transactions so the constructed [`nssa::V03State`]
/// has a shape controlled by the fuzzer rather than fixed at compile time.
///
/// # Balance cap
///
/// Each account's balance is capped at `u128::MAX / 8`.  With at most 8 accounts, this
/// guarantees the sum of all balances fits in a `u128` without overflow.  Balance-
/// conservation checks can therefore use `checked_add` instead of `saturating_add` to
/// turn silent overflow into a detected violation, ruling out false-positive panics on
/// legitimate fuzz inputs.
///
/// # Reserved-ID and duplicate exclusion
///
/// The cap above is only sound if every generated balance survives genesis construction
/// unchanged.  Two failure modes break that:
///
/// * **Reserved system accounts.** [`crate::genesis::genesis_state`] keeps its own bridge
///   account (`balance = u128::MAX`), clock, sequencer-stake, fee and upgrade-registry
///   accounts, ignoring any generated account whose ID collides.  A fuzzer that lands on the
///   bridge ID would make a caller read back `u128::MAX` instead of the capped balance it
///   generated, overflowing the conservation sum — a harness false positive, not a protocol
///   bug.  See [`crate::genesis::reserved_account_ids`].
/// * **Duplicate IDs.** Genesis stores accounts in a map keyed by ID, so duplicate
///   IDs collapse to a single (last-write-wins) account, while a caller's per-ID balance sum
///   double-counts that account's balance.
///
/// Both are excluded here: generated IDs equal to a reserved system account, or already
/// seen in this state, are skipped.  The result therefore contains only distinct,
/// non-reserved IDs whose generated balances match what genesis stores — so `0..=8`
/// accounts are returned (an empty state is a valid degenerate case).
pub fn arbitrary_fuzz_state(u: &mut Unstructured<'_>) -> arbitrary::Result<Vec<FuzzAccount>> {
    let reserved = crate::genesis::reserved_account_ids();
    let n = ((u8::arbitrary(u)? as usize) % 8) + 1; // 1..=8

    let mut seen = std::collections::HashSet::with_capacity(n);
    let mut accounts = Vec::with_capacity(n);
    for _ in 0..n {
        let secret = ArbPublicAccountSecret::arbitrary(u)?.0;
        // Divide by 8 so the sum of 8 accounts is at most u128::MAX, preventing
        // false-positive checked_add panics that would mask real inflation bugs.
        let balance = u128::arbitrary(u)? / 8;

        // Skip IDs that genesis would overwrite (reserved system accounts) or that would
        // collapse on insertion (duplicates); see the doc comment above.
        let account = FuzzAccount::new(&secret, balance);
        if reserved.contains(&account.account_id) || !seen.insert(account.account_id) {
            continue;
        }
        accounts.push(account);
    }
    Ok(accounts)
}

/// Reduce raw fuzzer draws into a *biased-valid* `(nonce, amount)` pair.
///
/// The nonce is mapped into `0..=3` (near the genesis value) and the amount into
/// `0..=balance`, so the success path is actually reached. Extracted as a pure
/// function so the reduction arithmetic is unit-testable.
pub(crate) fn biased_valid_nonce_amount(
    nonce_byte: u8,
    amount_raw: u128,
    balance: u128,
) -> (u128, u128) {
    let nonce = u128::from(nonce_byte) % 4; // 0..=3
    let amount = amount_raw % balance.saturating_add(1); // 0..=balance
    (nonce, amount)
}

/// Clamp a raw nonce draw to one a [`TestSigner`] can sign at.
///
/// Signing at a nonce also derives the key for the next one, so there is no signature at
/// [`u128::MAX`]: the helper would panic before the protocol sees the transaction.
#[must_use]
pub const fn signable_nonce(raw: u128) -> u128 {
    if raw == u128::MAX { raw - 1 } else { raw }
}

/// Generate a native-transfer [`LeeTransaction`] between two accounts chosen
/// from `accounts`.
///
/// Because every account in the slice has a known secret, the resulting
/// transaction is correctly signed and references account IDs that actually
/// exist in the fuzz-generated state — giving the fuzzer a direct path to
/// exercise **successful** state transitions rather than only rejection paths.
///
/// Self-transfers (`from_idx == to_idx`) are allowed since they are a useful
/// edge case: the one declared actor is debited and then credited, so an accepted
/// self-transfer must leave the balance as it was.
///
/// The `nonce`/`amount` draw is biased toward valid inputs so the success path
/// is actually reached, with a minority branch for the rejection paths.
pub fn arb_fuzz_native_transfer(
    u: &mut Unstructured<'_>,
    accounts: &[FuzzAccount],
) -> arbitrary::Result<LeeTransaction> {
    if accounts.is_empty() {
        return Err(arbitrary::Error::IncorrectFormat);
    }
    let from_idx = (u8::arbitrary(u)? as usize) % accounts.len();
    let to_idx = (u8::arbitrary(u)? as usize) % accounts.len();

    let from = &accounts[from_idx];
    let to = &accounts[to_idx];

    let (nonce, amount) = if bool::arbitrary(u)? {
        // Biased valid: nonce near the genesis value, amount within balance.
        biased_valid_nonce_amount(u8::arbitrary(u)?, u128::arbitrary(u)?, from.balance)
    } else {
        // Adversarial: full range drives the rejection paths.
        (signable_nonce(u128::arbitrary(u)?), u128::arbitrary(u)?)
    };

    Ok(
        common::test_utils::create_transaction_native_token_transfer(
            from.account_id,
            nonce,
            to.account_id,
            amount,
            &from.signer,
        ),
    )
}

// ── Arbitrary (for libFuzzer targets) ────────────────────────────────────────

/// Generate a structurally plausible `LeeTransaction` from unstructured bytes.
pub fn arbitrary_transaction(u: &mut Unstructured<'_>) -> arbitrary::Result<LeeTransaction> {
    ArbLeeTransaction::arbitrary(u).map(|w| w.0)
}

/// Generate either a correctly-signed transfer between `accounts` or a structurally
/// plausible random transaction, with even odds.
///
/// For targets that assert properties of *accepted* transactions: a random transaction is
/// practically never accepted, so on its own it would leave those assertions unexercised.
pub fn arb_transfer_or_random_transaction(
    u: &mut Unstructured<'_>,
    accounts: &[FuzzAccount],
) -> arbitrary::Result<LeeTransaction> {
    if bool::arbitrary(u)? {
        arb_fuzz_native_transfer(u, accounts)
    } else {
        arbitrary_transaction(u)
    }
}

// ── proptest strategies ───────────────────────────────────────────────────────

prop_compose! {
    /// Strategy: a valid native-transfer public transaction between two known accounts.
    pub fn arb_native_transfer_tx(
        accounts: Vec<(AccountId, TestSigner)>,
    )(
        from_idx in 0..accounts.len(),
        to_idx   in 0..accounts.len(),
        nonce    in 0_u128..1_000_u128,
        amount   in 0_u128..10_000_u128,
    ) -> LeeTransaction {
        let (from_id, signer) = &accounts[from_idx];
        let (to_id, _)          = &accounts[to_idx];
        common::test_utils::create_transaction_native_token_transfer(
            *from_id, nonce, *to_id, amount, signer,
        )
    }
}

/// Return the test accounts from `testnet_initial_state` as `(AccountId, TestSigner)` pairs.
#[must_use]
pub fn test_accounts() -> Vec<(AccountId, TestSigner)> {
    initial_pub_accounts_private_keys()
        .into_iter()
        .map(|k| (k.account_id, TestSigner::from(&k.secret)))
        .collect()
}

/// Strategy: raw bytes that are valid borsh encodings of `LeeTransaction`.
pub fn arb_borsh_transaction_bytes() -> impl Strategy<Value = Vec<u8>> {
    any::<Vec<u8>>().prop_map(|bytes| {
        // Either pass through raw bytes OR encode a known dummy transaction
        if borsh::from_slice::<LeeTransaction>(&bytes).is_ok() {
            bytes
        } else {
            borsh::to_vec(&common::test_utils::produce_dummy_empty_transaction()).unwrap()
        }
    })
}

/// Strategy: a `HashableBlockData` with 0–8 transactions.
pub fn arb_hashable_block_data() -> impl Strategy<Value = HashableBlockData> {
    let accounts = test_accounts();
    proptest::collection::vec(arb_native_transfer_tx(accounts), 0..8).prop_map(|txs| {
        HashableBlockData {
            receipts: vec![TransactionReceipt::EXEMPT; txs.len()],
            block_id: 1,
            prev_block_hash: common::HashType([0; 32]),
            timestamp: 0,
            transactions: txs,
        }
    })
}

// ── IS-3: Invalid account / state combinations ────────────────────────────────

prop_compose! {
    /// Strategy: a transfer from an account that does not exist in the genesis state,
    /// or a transfer whose amount exceeds the sender's balance (invalid state combo).
    /// These inputs are expected to be rejected; the invariant being tested is that
    /// the state is left unchanged on rejection (StateIsolationOnFailure).
    pub fn arb_invalid_account_state_tx()(
        // A random secret whose account is, with overwhelming probability, not in genesis
        phantom_secret in proptest::array::uniform32(0_u8..),
        amount in (u128::MAX / 2)..u128::MAX,   // overflow-inducing amount
        nonce  in 0_u128..10_u128,
    ) -> LeeTransaction {
        let phantom = TestSigner::from(&PublicAccountSecret::new(phantom_secret));
        let (valid_to_id, _) = test_accounts()
            .into_iter()
            .next()
            .expect("at least one account");
        common::test_utils::create_transaction_native_token_transfer(
            phantom.account_id(), nonce, valid_to_id, amount, &phantom,
        )
    }
}

// ── IS-4: Re-ordered / duplicated inputs ─────────────────────────────────────

/// Strategy: a sequence of transactions where some are exact duplicates (replay
/// attack candidates) and some are re-ordered permutations of a valid sequence.
/// Used in proptest-level tests and as a seed generator for the state-transition
/// fuzz target.
pub fn arb_duplicate_tx_sequence() -> impl Strategy<Value = Vec<LeeTransaction>> {
    let accounts = test_accounts();
    proptest::collection::vec(arb_native_transfer_tx(accounts), 1..5_usize).prop_flat_map(|txs| {
        // Build a sequence that: original | duplicates | reversed
        let duped: Vec<LeeTransaction> = txs
            .iter()
            .cloned()
            .chain(txs.iter().cloned()) // append exact duplicates
            .chain(txs.iter().rev().cloned()) // append reversed order
            .collect();
        Just(duped)
    })
}

// ── IS-5: Pathological sequences intended to violate protocol rules ───────────

/// Strategy: sequences designed to probe boundary conditions and protocol rules:
/// - zero-value transfers (no-op drain),
/// - self-transfers (sender == recipient),
/// - max-nonce wrapping,
/// - alternating valid / invalid transactions to test partial-batch isolation.
pub fn arb_pathological_sequence() -> impl Strategy<Value = Vec<LeeTransaction>> {
    let accounts = test_accounts();
    let n = accounts.len();
    proptest::collection::vec((0..n, 0..n, 0_u128..5_u128, any::<bool>()), 1..8_usize).prop_map(
        move |params| {
            params
                .into_iter()
                .map(|(from_idx, to_idx, nonce, zero_amount)| {
                    let (from_id, signer) = &accounts[from_idx];
                    let (to_id, _) = &accounts[to_idx];
                    let amount = if zero_amount { 0_u128 } else { u128::MAX }; // 0 or overflow
                    common::test_utils::create_transaction_native_token_transfer(
                        *from_id, nonce, *to_id, amount, signer,
                    )
                })
                .collect()
        },
    )
}
