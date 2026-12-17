//! Privacy-preserving state-transition fuzzing support — **Path B**.
//!
//! Path A (`fuzz_encoding_privacy_preserving`, `fuzz_privacy_preserving_witness`) covers
//! the *encoding* and *signing* of privacy-preserving transactions. It does not reach the
//! privacy-preserving *executor*:
//! [`ValidatedStateDiff::from_privacy_preserving_transaction`](nssa::ValidatedStateDiff)
//! runs these checks, in order:
//!
//! 1. the message carries a private action or a recovery binding;
//! 2. its nullifiers and its commitments are unique;
//! 3. signers, nonces, signatures and validity windows;
//! 4. the commitments are new (`check_commitments_are_new`);
//! 5. the nullifiers are unspent and bound to a known root (`check_nullifiers_are_valid`);
//! 6. the program-image claims match chain state and the proof passes `Proof::is_valid_for`;
//! 7. the public part, replayed from the proven boundary, executes.
//!
//! Step 7 and the subsequent `apply_state_diff` are only reachable behind a proof that
//! *passes* check 6.
//!
//! # How a passing proof is obtained without a prover
//!
//! `Proof::is_valid_for` borsh-decodes the proof bytes into a `risc0_zkvm::InnerReceipt`,
//! requires its claim to be pruned to a digest, wraps it in a `Receipt` whose journal is the
//! framed `(public_context, execution)` of the message, and calls
//! `Receipt::verify(PRIVACY_PRESERVING_CIRCUIT_ID)`. Under `RISC0_DEV_MODE=1` (exported by
//! every `just fuzz` recipe) a [`FakeReceipt`] passes the integrity step without any ZK
//! computation — **but** `Receipt::verify` still checks that the receipt's *claim digest*
//! equals `ReceiptClaim::ok(image_id, journal_digest).digest()`. A fake receipt is therefore
//! bound to one exact journal and circuit id; it cannot be precomputed once and reused
//! across fuzz-varied messages (the "binding caveat").
//!
//! [`synthesize_passing_proof`] takes the per-message route: it serialises the exact
//! [`PrivacyPreservingCircuitOutput`] the message carries, then builds a [`FakeReceipt`]
//! whose `ReceiptClaim::ok` matches that journal. The proof part of check 6 then passes for
//! that specific message, and execution proceeds into the public part and state application.
//!
//! # Soundness note for callers
//!
//! Because the proof is *forced* to pass, this harness deliberately does **not** assert
//! balance conservation: under a real proof the circuit is what guarantees that the messages
//! crossing from the private to the public side conserve value and carry only grants the
//! transaction's signers gave, and that guarantee is exactly what a synthesised pass
//! bypasses. Asserting conservation here would only re-test the fake. The sound
//! invariants for this path — no panic, state isolation on rejection, commitment insertion,
//! signer-nonce increment, post-state application, and replay rejection — are checked by the
//! `fuzz_privacy_preserving_state_transition` target.
//!
//! Generated messages declare no fee, in the open or in the proof: a transaction that does
//! may be accepted *as reverted*, keeping only its fee effects, which those invariants do not
//! model. Public roots, recovery bindings and private async messages are not generated
//! either.

use std::collections::{BTreeMap, BTreeSet};

use arbitrary::{Arbitrary, Result as ArbResult, Unstructured};
use borsh::to_vec as borsh_to_vec;
use nssa::{
    AccountId, Actor, Authority, Boundary, BoundaryStep, Delivery, PRIVACY_PRESERVING_CIRCUIT_ID,
    PrivacyPreservingTransaction, PublicAccountEvidence, PublicExecutionContext, V03State,
    native_token::Message as NativeMessage,
    privacy_preserving_transaction::{Message as PPMessage, circuit::Proof},
    test_utils::{TestSigner, privacy_witness_for},
};
use nssa_core::{
    Commitment, CommitmentSetDigest, EncryptedNote, EncryptionScheme, EphemeralPublicKey,
    Nullifier, PrivacyPreservingCircuitOutput, PrivateAccountKind, PrivateAction, ProvenExecution,
    SharedSecretKey,
    account::{Account, Nonce},
    program::{MessageEnvelope, ValidityWindow, ValidityWindows},
};
use risc0_zkvm::{FakeReceipt, InnerReceipt, MaybePruned, ReceiptClaim, sha::Digestible as _};

use crate::{arbitrary_types::ArbSigningKeyState, generators::FuzzAccount};

/// Synthesise a [`Proof`] that **passes** `Proof::is_valid_for` for `message`, under
/// `RISC0_DEV_MODE`.
///
/// The returned proof is valid **only** for this exact `message`; it must be regenerated
/// whenever its public context or execution changes. The validator checks program-image
/// claims against chain state separately, so a stale claim is rejected whatever the proof.
#[must_use]
pub fn synthesize_passing_proof(message: &PPMessage) -> Proof {
    let journal = PrivacyPreservingCircuitOutput {
        public_context: message.public_context.clone(),
        execution: message.execution.clone(),
    }
    .to_bytes();

    // `ReceiptClaim::ok` fixes exit code Halted(0) and binds (image_id, journal_digest);
    // `Receipt::verify` reconstructs exactly this claim, so the digests match. The claim has
    // to be pruned: the validator accepts only that one encoding of a proof. In dev mode
    // the fake integrity check is a pass-through, so the whole receipt verifies.
    let claim = ReceiptClaim::ok(PRIVACY_PRESERVING_CIRCUIT_ID, journal);
    let inner = InnerReceipt::Fake(FakeReceipt::new(MaybePruned::<ReceiptClaim>::Pruned(
        claim.digest(),
    )));
    let proof_bytes = borsh_to_vec(&inner).expect("InnerReceipt is borsh-serialisable");
    Proof::from_inner(proof_bytes)
}

/// Build a fuzz-driven [`Account`] for use as a private commitment pre-image.
///
/// The balance lives in the native-token actor state; the nonce is kept small.
pub(crate) fn arb_account(u: &mut Unstructured<'_>) -> ArbResult<Account> {
    Ok(Account {
        nonce: Nonce(u128::arbitrary(u)? % 1024),
        ..Account::funded(u128::arbitrary(u)?)
    })
}

fn encode_native_message(message: &NativeMessage) -> Vec<u8> {
    borsh_to_vec(message).expect("native message is borsh-serialisable")
}

/// Build one fuzz-driven message crossing from the private to the public side, aimed at one of
/// the declared public accounts `targets` (which must not be empty).
///
/// Most draws are native-token messages, which the protocol handles itself and so can
/// actually apply (or be rejected for insufficient balance / overflow): a `Credit`, or a
/// `Transfer` out of the target carrying the grant that authorises it, which credits another
/// declared account in turn. The rest reach an undeclared actor of an arbitrary program with
/// arbitrary bytes, driving the boundary-mismatch rejection path.
pub(crate) fn arb_crossing(
    u: &mut Unstructured<'_>,
    targets: &[AccountId],
) -> ArbResult<Delivery<Actor>> {
    let target = targets[(u8::arbitrary(u)? as usize) % targets.len()];
    let from = Actor::native_balance(AccountId::new(<[u8; 32]>::arbitrary(u)?));
    let mut grants = BTreeSet::new();
    let (to, message) = if (u8::arbitrary(u)? % 4) == 0 {
        let program = AccountId::new(<[u8; 32]>::arbitrary(u)?);
        (Actor::new(target, program), <Vec<u8>>::arbitrary(u)?)
    } else {
        let to = Actor::native_balance(target);
        // Amounts of up to `u64::MAX` usually fit a fuzz account's balance; full-range ones
        // usually do not.
        let amount = if bool::arbitrary(u)? {
            u128::from(u64::arbitrary(u)?)
        } else {
            u128::arbitrary(u)?
        };
        let message = if bool::arbitrary(u)? {
            grants.insert(to);
            NativeMessage::Transfer {
                to: targets[(u8::arbitrary(u)? as usize) % targets.len()],
                amount,
            }
        } else {
            NativeMessage::Credit(amount)
        };
        (to, encode_native_message(&message))
    };
    Ok(Delivery {
        envelope: MessageEnvelope { from, to, message },
        grants,
        pda_seeds: BTreeSet::new(),
    })
}

/// Build the proven boundary of a message that declares `targets`: 0..=3 top-level crossings
/// into the public side, each ending without calling back into the private one.
pub(crate) fn arb_boundary(u: &mut Unstructured<'_>, targets: &[AccountId]) -> ArbResult<Boundary> {
    let n = (u8::arbitrary(u)? as usize) % 4;
    let mut boundary = Boundary::new();
    if targets.is_empty() {
        return Ok(boundary);
    }
    for _ in 0..n {
        boundary.push(BoundaryStep::PrivateToPublic(arb_crossing(u, targets)?));
        boundary.push(BoundaryStep::EndPublicSubtree);
    }
    Ok(boundary)
}

/// Build a fuzz-driven block/timestamp [`ValidityWindow`].
///
/// `from_privacy_preserving_transaction` checks the execution's `validity.is_valid_at(block_id,
/// timestamp)` (returning `LeeError::OutOfValidityWindow`) as part of check 3, *before* proof
/// verification. The windows are part of the synthesised proof's journal, so a bounded window that
/// does cover the block still passes check 6; one that does not exercises the window rejection path
/// and its state-isolation guarantee.
///
/// Windows are left **unbounded most of the time** so the success path (checks 4-7 + apply) stays
/// frequently reachable. When bounded, the half-open `[from, to)` bounds are kept in `0..8` so they
/// straddle the harness's `block_id` / `timestamp` range (both `< 6`), landing on both sides of the
/// check. `try_from` rejects `from >= to`; that falls back to unbounded rather than biasing toward
/// always-valid windows.
pub(crate) fn arb_validity_window(u: &mut Unstructured<'_>) -> ArbResult<ValidityWindow<u64>> {
    if (u8::arbitrary(u)? % 4) != 0 {
        return Ok(ValidityWindow::new_unbounded());
    }
    let from = bool::arbitrary(u)?.then(|| u64::from(u8::arbitrary(u).unwrap_or(0) % 8));
    let to = bool::arbitrary(u)?.then(|| u64::from(u8::arbitrary(u).unwrap_or(0) % 8));
    Ok(ValidityWindow::try_from((from, to)).unwrap_or_else(|_| ValidityWindow::new_unbounded()))
}

/// Build one fuzz-driven [`EncryptedNote`] for the [`PrivateAction`] creating `commitment`.
///
/// The executor does not validate the encrypted notes directly — they are only bound into the proof
/// journal — so this needs no real recipient keys. The ciphertext comes from
/// `EncryptionScheme::encrypt` (a cheap `ChaCha20` + SHA256 transform, no ML-KEM keygen), which
/// gives it a realistic shape; the `epk` is fuzzed directly. The synthesised proof binds whatever
/// we produce, so the later checks + apply stay reachable.
fn arb_encrypted_note(
    u: &mut Unstructured<'_>,
    account: &Account,
    commitment: &Commitment,
) -> ArbResult<EncryptedNote> {
    let shared_secret = SharedSecretKey(<[u8; 32]>::arbitrary(u)?);
    let ciphertext = EncryptionScheme::encrypt(
        account,
        &PrivateAccountKind::Regular,
        &shared_secret,
        commitment,
        None,
    );
    Ok(EncryptedNote {
        ciphertext,
        epk: EphemeralPublicKey(<Vec<u8>>::arbitrary(u)?),
    })
}

/// Build a fuzz-driven account-initialisation nullifier.
fn arb_nullifier(u: &mut Unstructured<'_>) -> ArbResult<Nullifier> {
    let account_id = AccountId::new(<[u8; 32]>::arbitrary(u)?);
    let nsk = <[u8; 32]>::arbitrary(u)?;
    Ok(Nullifier::for_account_initialization(&account_id, &nsk))
}

/// Build a fuzz-driven [`PrivateAction`] spending `nullifier` under `root` and creating a fresh
/// commitment.
fn arb_private_action_spending(
    u: &mut Unstructured<'_>,
    nullifier: Nullifier,
    root: CommitmentSetDigest,
) -> ArbResult<PrivateAction> {
    let account_id = AccountId::new(<[u8; 32]>::arbitrary(u)?);
    let account = arb_account(u)?;
    let commitment = Commitment::new(&account_id, &account);
    Ok(PrivateAction {
        nullifier,
        root,
        commitment,
        encrypted_post_state: arb_encrypted_note(u, &account, &commitment)?,
    })
}

/// Build one fuzz-driven [`PrivateAction`].
///
/// The nullifier is derived from a random account id and key, so distinct draws collide only with
/// negligible probability (the caller still deduplicates — validator check 2). The digest is
/// the **live commitment-set root half the time** so check 5's `root_history` membership
/// passes (the root history is seeded at genesis by the protocol's dummy commitment, so the
/// live root is always a member) and the success path stays frequently reachable; a random
/// digest drives the check-5 rejection path.
fn arb_private_action(
    u: &mut Unstructured<'_>,
    live_root: CommitmentSetDigest,
) -> ArbResult<PrivateAction> {
    let nullifier = arb_nullifier(u)?;
    let root: CommitmentSetDigest = if bool::arbitrary(u)? {
        live_root
    } else {
        <[u8; 32]>::arbitrary(u)?
    };
    arb_private_action_spending(u, nullifier, root)
}

/// Append `action` to `actions` unless its nullifier **or** its commitment already appears
/// there — either duplicate *alone* trips validator check 2 (nullifiers and commitments must
/// each be unique across a message's private actions), so a partial collision must be
/// dropped just like a full one.
pub(crate) fn push_private_action_if_unique(
    actions: &mut Vec<PrivateAction>,
    action: PrivateAction,
) {
    if !actions
        .iter()
        .any(|a| a.nullifier == action.nullifier || a.commitment == action.commitment)
    {
        actions.push(action);
    }
}

/// Generate a privacy-preserving transaction aimed at the **state-transition executor**.
///
/// The transaction is built to *frequently* pass every validation check up to and including
/// proof verification (check 6) so that the public part and `apply_state_diff` are exercised,
/// while fuzz-driven choices (mismatched nullifier digest, occasional garbage proof, unadmitted
/// accounts, bounded validity windows that exclude the block/timestamp) still drive the
/// rejection and isolation paths.
///
/// `state` must be the *current* state the transaction will be validated against — its nonces
/// and commitment root come from there. `accounts` supplies the signers.
pub fn arb_privacy_preserving_tx(
    u: &mut Unstructured<'_>,
    state: &V03State,
    accounts: &[FuzzAccount],
) -> ArbResult<PrivacyPreservingTransaction> {
    // ── Signers ──────────────────────────────────────────────────────────────────────
    // 0..=3 distinct signers drawn from the fuzz accounts.
    let max_signers = accounts.len().min(3);
    let n_signers = if max_signers == 0 {
        0
    } else {
        (u8::arbitrary(u)? as usize) % (max_signers + 1)
    };
    let mut signers: Vec<&TestSigner> = Vec::with_capacity(n_signers);
    let mut signer_ids: Vec<AccountId> = Vec::with_capacity(n_signers);
    for _ in 0..n_signers {
        let account = &accounts[(u8::arbitrary(u)? as usize) % accounts.len()];
        if signer_ids.contains(&account.account_id) {
            continue; // one witness entry per signer
        }
        signers.push(&account.signer);
        signer_ids.push(account.account_id);
    }

    // Nonces read live from state → the nonce check passes by construction, and each signer
    // signs with its current key. After a successful apply both advance, which makes a replay
    // fail check 3.
    let nonces: BTreeMap<AccountId, Nonce> = signer_ids
        .iter()
        .map(|id| (*id, state.get_account_by_id(*id).nonce))
        .collect();

    // ── Declared public accounts ─────────────────────────────────────────────────────
    // Each is declared as its native-token actor. Sometimes the signers themselves (the
    // common shape), otherwise signers are left out so the signer-nonce-increment invariant
    // is exercised on an account the execution never reaches, plus up to 3 extra ids.
    let mut public_account_ids: Vec<AccountId> = Vec::new();
    let mut admission_evidence = Vec::new();
    if bool::arbitrary(u)? {
        public_account_ids.extend_from_slice(&signer_ids);
    }
    let n_extra = (u8::arbitrary(u)? as usize) % 4;
    for _ in 0..n_extra {
        let id = if !accounts.is_empty() && bool::arbitrary(u)? {
            // a known fuzz account — crossings into it are observable in the snapshot
            accounts[(u8::arbitrary(u)? as usize) % accounts.len()].account_id
        } else {
            // An account that does not exist yet. A crossing may only reach it if the message
            // proves it to be public, here by naming its initial key.
            let evidence = PublicAccountEvidence::Key(ArbSigningKeyState::arbitrary(u)?.0);
            let id = evidence
                .account_id()
                .expect("a Schnorr key can be an initial key");
            if bool::arbitrary(u)? {
                admission_evidence.push(evidence);
            }
            id
        };
        if !public_account_ids.contains(&id) {
            public_account_ids.push(id);
        }
    }
    let actors = public_account_ids.iter().map(|id| {
        let authority = if signer_ids.contains(id) {
            Authority::Signer
        } else {
            Authority::None
        };
        (Actor::native_balance(*id), authority)
    });
    let public_context = PublicExecutionContext::new(actors, nonces.keys().copied());

    // ── private_actions (unique nullifiers and commitments — validator check 2) ──────
    // Check 5 additionally requires each action's digest to be in the commitment set's
    // `root_history`. The protocol seeds the history at genesis (the `Default` state inserts
    // a dummy commitment, recording the post-insert root), so an action bound to the live
    // root passes check 5 even on the first transaction in a sequence; a random digest
    // always drives the check-5 rejection path.
    let n_priv = (u8::arbitrary(u)? as usize) % 4;
    let live_root = state.commitment_set_digest();
    let mut private_actions: Vec<PrivateAction> = Vec::new();
    for _ in 0..n_priv {
        let action = arb_private_action(u, live_root)?;
        push_private_action_if_unique(&mut private_actions, action);
    }

    // Validator check 1: with no recovery bindings, the private-action list must be non-empty.
    if private_actions.is_empty() {
        private_actions.push(arb_private_action(u, live_root)?);
    }

    let message = PPMessage {
        public_context,
        execution: ProvenExecution {
            boundary: arb_boundary(u, &public_account_ids)?,
            private_actions,
            validity: ValidityWindows {
                blocks: arb_validity_window(u)?,
                timestamps: arb_validity_window(u)?,
            },
            ..ProvenExecution::default()
        },
        nonces,
        fee: None,
        admission_evidence,
    };

    // Mostly a passing proof (so the public part + apply are reached); occasionally garbage so
    // the proof rejection path is hit from the executor side too.
    let proof = if (u8::arbitrary(u)? % 8) == 0 {
        Proof::from_inner(<Vec<u8>>::arbitrary(u)?)
    } else {
        synthesize_passing_proof(&message)
    };

    let witness_set = privacy_witness_for(&message, proof, &signers);
    Ok(PrivacyPreservingTransaction::new(message, witness_set))
}

/// Build a minimal *pure-private* transaction: at most one signer, no public actors, the given
/// private actions, and unbounded validity windows.
///
/// Two properties matter for the ordering-independence oracle in
/// `fuzz_transaction_ordering_independence`:
///
/// * The transaction names nothing of the chain state but its signer's nonce and the roots of
///   its actions, which stay known once recorded. It is therefore valid whether it is applied
///   *first* or *second*. That is what lets us apply the same transaction in both orderings
///   and compare outcomes soundly.
/// * The signer's nonce is read live from `state`, so check 3 passes by construction
///   at first application; because the paired transaction uses a *different* signer, this
///   signer's nonce is untouched when this tx is applied second — so any rejection of the
///   second application is attributable to the shared nullifier, not to a nonce mismatch.
pub(crate) fn build_pure_private_tx(
    state: &V03State,
    signer: Option<&TestSigner>,
    private_actions: Vec<PrivateAction>,
) -> PrivacyPreservingTransaction {
    let nonces: BTreeMap<AccountId, Nonce> = signer
        .map(TestSigner::account_id)
        .map(|id| (id, state.get_account_by_id(id).nonce))
        .into_iter()
        .collect();
    let message = PPMessage {
        public_context: PublicExecutionContext::new([], nonces.keys().copied()),
        execution: ProvenExecution {
            private_actions,
            ..ProvenExecution::default()
        },
        nonces,
        ..PPMessage::default()
    };
    let proof = synthesize_passing_proof(&message);
    let witness_set = privacy_witness_for(&message, proof, signer.as_slice());
    PrivacyPreservingTransaction::new(message, witness_set)
}

/// Build a **nullifier-conflicting pair**: two *distinct* privacy-preserving transactions
/// (different signers, different fresh commitments) that both declare the **same** nullifier.
///
/// The shared nullifier's digest is bound to the current commitment-set root
/// (`state.commitment_set_digest()`), which is a member of `root_history` from genesis
/// onwards (the protocol seeds the history with its dummy commitment), so check 5 passes for
/// whichever transaction is applied first. The two transactions are otherwise independently
/// valid, so a correct state machine must accept *at most one* of them regardless of
/// application order — the property the ordering-independence target asserts.
///
/// Returns `Err` when there are fewer than two distinct accounts to draw signers from.
pub fn arb_conflicting_nullifier_pair(
    u: &mut Unstructured<'_>,
    state: &V03State,
    accounts: &[FuzzAccount],
) -> ArbResult<(PrivacyPreservingTransaction, PrivacyPreservingTransaction)> {
    if accounts.len() < 2 {
        return Err(arbitrary::Error::IncorrectFormat);
    }
    // Two distinct signer accounts so the pair's nonce checks are independent.
    let i = (u8::arbitrary(u)? as usize) % accounts.len();
    let mut j = (u8::arbitrary(u)? as usize) % accounts.len();
    if j == i {
        j = (i + 1) % accounts.len();
    }
    let (account_b, account_c) = (&accounts[i], &accounts[j]);
    if account_b.account_id == account_c.account_id {
        return Err(arbitrary::Error::IncorrectFormat);
    }

    // One nullifier, shared by both transactions, bound to a historical commitment-set root.
    let root = state.commitment_set_digest();
    let shared_nullifier = arb_nullifier(u)?;

    // Distinct fresh commitments make the two transactions genuinely different (and keep them
    // from colliding with each other on check 4).
    let action_b = arb_private_action_spending(u, shared_nullifier, root)?;
    let action_c = arb_private_action_spending(u, shared_nullifier, root)?;
    if action_b.commitment == action_c.commitment {
        return Err(arbitrary::Error::IncorrectFormat);
    }

    let tx_b = build_pure_private_tx(state, Some(&account_b.signer), vec![action_b]);
    let tx_c = build_pure_private_tx(state, Some(&account_c.signer), vec![action_c]);
    Ok((tx_b, tx_c))
}
