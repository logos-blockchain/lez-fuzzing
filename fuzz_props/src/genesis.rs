//! Genesis state construction for fuzz targets and tests.
//!
//! LEZ assembles its genesis in `testnet_initial_state::initial_state()`, from the `programs`
//! and `system_accounts` crates. [`genesis_state`] reproduces that setup with fuzz-supplied
//! user accounts, so fuzz targets and tests can build a realistic starting state from
//! arbitrary account data.

use std::sync::LazyLock;

use nssa::{Account, AccountId, GenesisBuilder, PrivacyPreservingTransaction, V03State};
use nssa_core::{Commitment, Nullifier, PrivateAction};
use testnet_initial_state::initial_recovery_bindings;

/// The genesis state without user accounts: system accounts, builtin programs and recovery
/// bindings.
///
/// Seeding a program recomputes its image id, which is far too slow to repeat for every fuzz
/// input. The state is built once and cloned instead: its maps are persistent, so a clone is
/// cheap.
pub static SYSTEM_STATE: LazyLock<V03State> = LazyLock::new(|| {
    GenesisBuilder::new()
        .with_public_accounts(system_accounts())
        .with_recovery_bindings(initial_recovery_bindings())
        .with_programs_at(
            std::iter::once((
                programs::system_upgrader_account_id(),
                programs::system_upgrader(),
                true,
            ))
            .chain(programs::builtin_core_programs().into_iter().map(
                |(name, program)| (AccountId::from_system_program_name(&name), program, false),
            )),
        )
        .build()
});

/// The system accounts of `testnet_initial_state::initial_state()`.
fn system_accounts() -> [(AccountId, Account); 7] {
    let registry = system_upgrader_core::Registry {
        programs: programs::builtin_core_programs()
            .into_iter()
            .map(|(name, _)| (name, None))
            .collect(),
    };
    [
        (
            system_accounts::bridge_account_id(),
            system_accounts::bridge_account(),
        ),
        (
            system_accounts::clock_account_id(),
            system_accounts::clock_account(),
        ),
        (
            system_accounts::sequencer_stake_config_account_id(),
            system_accounts::sequencer_stake_config_account(None, None),
        ),
        (
            system_accounts::fee_state_account_id(),
            system_accounts::fee_state_account(),
        ),
        (system_accounts::fee_escrow_account_id(), Account::default()),
        (system_accounts::fee_inbox_account_id(), Account::default()),
        (
            system_upgrader_core::registry_account_id(),
            Account::default().with_actor_state(
                system_upgrader_core::SYSTEM_UPGRADER_ACCOUNT_ID,
                registry.to_bytes().into(),
            ),
        ),
    ]
}

/// Build a genesis [`V03State`] from the given public account balances and private accounts.
///
/// Mirrors `testnet_initial_state::initial_state()` with fuzz-supplied user accounts: every
/// public account holds its balance in its native-token actor, the system accounts are
/// present, and the builtin programs are registered at their own addresses. The genesis
/// timestamp is fixed at 0, matching `system_accounts::clock_account()`'s default. A supplied
/// account whose id genesis itself populates is ignored.
///
/// # Private accounts
///
/// LEZ has no release-safe constructor for private state, so `private_accounts` are inserted
/// by applying one privacy-preserving transaction that spends the given nullifiers and creates
/// the given commitments, in order. Its proof is synthesised (see [`crate::privacy`]).
///
/// # Panics
///
/// If `private_accounts` is non-empty and `RISC0_DEV_MODE` is off, or if two of its entries
/// share a commitment or a nullifier, or one of them holds a commitment that genesis inserts
/// itself (such as the protocol's `DUMMY_COMMITMENT`).
#[must_use]
pub fn genesis_state(
    balances: &[(AccountId, u128)],
    private_accounts: Vec<(Commitment, Nullifier)>,
) -> V03State {
    let system_state = &*SYSTEM_STATE;
    let mut state = system_state.clone().with_public_accounts(
        balances
            .iter()
            .filter(|(account_id, _)| system_state.get_account_by_id_ref(*account_id).is_none())
            .map(|&(account_id, balance)| (account_id, Account::funded(balance))),
    );
    if !private_accounts.is_empty() {
        let tx = private_genesis_tx(&state, private_accounts);
        state
            .transition_from_privacy_preserving_transaction(&tx, 0, 0)
            .expect(
                "seeding private genesis accounts needs RISC0_DEV_MODE=1 and distinct \
                 commitments and nullifiers that genesis does not hold yet",
            );
    }
    state
}

/// The signerless transaction that inserts `private_accounts` into `state`.
fn private_genesis_tx(
    state: &V03State,
    private_accounts: Vec<(Commitment, Nullifier)>,
) -> PrivacyPreservingTransaction {
    let root = state.commitment_root();
    crate::privacy::build_pure_private_tx(
        state,
        None,
        private_accounts
            .into_iter()
            .map(|(commitment, nullifier)| PrivateAction {
                nullifier,
                root,
                commitment,
                ..PrivateAction::default()
            })
            .collect(),
    )
}

/// Ids of the system accounts that [`genesis_state`] populates itself. A fuzz-generated account
/// landing on one of these would not get its own balance, so generators exclude them.
#[must_use]
pub fn reserved_account_ids() -> Vec<AccountId> {
    system_accounts()
        .into_iter()
        .map(|(account_id, _)| account_id)
        .collect()
}
