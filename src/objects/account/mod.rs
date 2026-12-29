//! The account log, its replayed state, heartbeats, key boxes and standings.

mod factors;
mod invitations;
mod link;
mod log;
mod pins;
mod sessions;
mod standing;
mod state;
mod sync;
mod transparency;
pub use factors::*;
pub use invitations::*;
pub use link::*;
pub use log::*;
pub use pins::*;
pub use sessions::*;
pub use standing::*;
pub use state::*;
pub use sync::*;
pub use transparency::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KexKeyPair;
    use crate::crypto::SigningKeyPair;
    use crate::encoding::Bytes;
    use crate::objects::PeerAddress;
    use crate::objects::signed::Signed;
    use crate::protocol::constant;
    use crate::protocol::now_ms;

    const WINDOW: i64 = 300_000;

    fn genesis(account: &SigningKeyPair) -> AccountState {
        genesis_at(account, now_ms())
    }

    fn genesis_at(account: &SigningKeyPair, time: i64) -> AccountState {
        registered(account, &SigningKeyPair::generate(), time)
    }

    /// A log as every account starts one: its genesis and its recovery key.
    fn registered(account: &SigningKeyPair, recovery: &SigningKeyPair, time: i64) -> AccountState {
        let address = PeerAddress::parse("john@coffee.com").unwrap();
        let kex = KexKeyPair::generate().public_key().clone();
        let genesis = dated(
            AccountLogEntry::genesis(&address, account, kex),
            time,
            account,
        );
        let state = AccountState::replay(address, &[genesis]).unwrap();
        let entry = dated(set_recovery(&state, account, recovery), time, account);
        state.with(&[entry]).unwrap()
    }

    fn set_recovery(
        state: &AccountState,
        account: &SigningKeyPair,
        recovery: &SigningKeyPair,
    ) -> AccountLogEntry {
        AccountLogEntry::create(
            Some(state),
            state.address(),
            AccountLogEntryType::RecoveryKeySet,
            recovery.public_key().clone(),
            None,
            vec![],
            None,
            None,
            account,
        )
    }

    fn rotate(state: &AccountState, signer: &SigningKeyPair) -> AccountLogEntry {
        rotate_to(state, &SigningKeyPair::generate(), signer)
    }

    fn rotate_to(
        state: &AccountState,
        next: &SigningKeyPair,
        signer: &SigningKeyPair,
    ) -> AccountLogEntry {
        AccountLogEntry::create(
            Some(state),
            state.address(),
            AccountLogEntryType::AccountKeyRotate,
            next.public_key().clone(),
            Some(KexKeyPair::generate().public_key().clone()),
            vec![],
            None,
            None,
            signer,
        )
    }

    fn add_session(state: &AccountState, signer: &SigningKeyPair) -> AccountLogEntry {
        AccountLogEntry::create(
            Some(state),
            state.address(),
            AccountLogEntryType::SessionAdd,
            SigningKeyPair::generate().public_key().clone(),
            Some(KexKeyPair::generate().public_key().clone()),
            vec![],
            None,
            None,
            signer,
        )
    }

    fn dated(mut entry: AccountLogEntry, time: i64, signer: &SigningKeyPair) -> AccountLogEntry {
        entry.time = time;
        entry.signature = Bytes(signer.sign(&entry.tbs()));
        entry
    }

    #[test]
    fn a_move_keeps_identity_and_origin() {
        let account = SigningKeyPair::generate();
        let state = genesis(&account);
        let id = state.account_id();
        let teapot = PeerAddress::parse("john@teapot.com").unwrap();
        let moved = state
            .with(&[AccountLogEntry::moved(&state, &teapot, &account)])
            .unwrap();
        assert_eq!(moved.address(), &teapot);
        assert_eq!(moved.origin().to_string(), "john@coffee.com");
        assert_eq!(moved.account_id(), id);
        assert!(moved.has_moved() && moved.is_known_address(state.address()));
        // a move stays on another domain, and never returns to an address held before
        let same = PeerAddress::parse("jane@coffee.com").unwrap();
        assert!(
            state
                .with(&[AccountLogEntry::moved(&state, &same, &account)])
                .is_err()
        );
        assert!(
            moved
                .with(&[AccountLogEntry::moved(&moved, state.address(), &account)])
                .is_err()
        );
        // entries after a move carry the new address
        assert!(moved.with(&[rotate(&moved, &account)]).is_ok());
    }

    #[test]
    fn account_id_vector() {
        let genesis_hash: Vec<u8> = (0..32).collect();
        assert_eq!(
            hex::encode(account_id(&genesis_hash)),
            "60d5b9bcd76ccdfebb382abb87c8061e8499bbeb1801c36ae5d548fc68cc820d"
        );
    }

    #[test]
    fn the_recovery_key_overrides_within_the_window() {
        let (account, recovery) = (SigningKeyPair::generate(), SigningKeyPair::generate());
        let fork = registered(&account, &recovery, now_ms());
        let evil = PeerAddress::parse("john@evil.com").unwrap();
        let stolen = fork
            .with(&[AccountLogEntry::moved(&fork, &evil, &account)])
            .unwrap();
        // the recovery key signs only rotations, recovery keys and moves
        assert!(fork.with(&[add_session(&fork, &recovery)]).is_err());
        let recovered = fork.with(&[rotate(&fork, &recovery)]).unwrap();
        assert_eq!(recovered.resolve_against(&stolen), Fork::Recovered);
        assert_eq!(stolen.resolve_against(&recovered), Fork::Equivocation);
        assert_eq!(recovered.resolve_against(&fork), Fork::Extends);
    }

    #[test]
    fn a_revocation_signs_whether_the_session_was_taken() {
        let account = SigningKeyPair::generate();
        let state = genesis(&account);
        let session = SigningKeyPair::generate().public_key().clone();
        let added = AccountLogEntry::create(
            Some(&state),
            state.address(),
            AccountLogEntryType::SessionAdd,
            session.clone(),
            Some(KexKeyPair::generate().public_key().clone()),
            vec![],
            None,
            None,
            &account,
        );
        assert!(
            !AccountLogEntry {
                compromised: true,
                ..added.clone()
            }
            .is_well_formed(),
            "only a revocation says a session was taken"
        );
        let state = state.with(&[added]).unwrap();
        let revoke = AccountLogEntry::revoke(
            &state,
            state.address(),
            session.clone(),
            None,
            None,
            Some(vec![Bytes(vec![7; 32])]),
            &account,
        );
        // the flag is signed, so a server cannot turn a compromised revocation into a retired one
        assert!(
            !AccountLogEntry {
                compromised: false,
                space_heads: vec![],
                ..revoke.clone()
            }
            .verify_signature()
        );
        let revoked = state.with(&[revoke]).unwrap();
        let session = revoked.session(&session).unwrap();
        assert!(session.compromised && session.space_heads == [Bytes(vec![7; 32])]);
    }

    #[test]
    fn revoked_sessions_vouch_by_why_they_were_revoked() {
        let key = SigningKeyPair::generate().public_key().clone();
        let session = |revoked: i64, compromised: bool| AccountSession {
            signing_key: key.clone(),
            kex_key: None,
            added: 1_000,
            revoked,
            status: if revoked > 0 {
                SessionStatus::Revoked
            } else {
                SessionStatus::Active
            },
            blocks_head: None,
            revocations_head: None,
            compromised,
            space_heads: vec![],
        };
        let skew = constant::MAX_CLOCK_SKEW_MS;
        assert!(session(0, false).vouches_for(9_000, 9_000));
        assert!(
            !session(0, false).vouches_for(1_000 - skew - 1, 9_000),
            "signed before the session was added"
        );
        // a retired session counts up to its revocation, by the signed time
        assert!(session(5_000, false).vouches_for(5_000, 9_000));
        assert!(!session(5_000, false).vouches_for(5_001, 9_000));
        // a thief chooses the time, so a compromised session counts only for what this device stored before the revocation
        assert!(
            !session(5_000, true).vouches_for(4_000, 6_000),
            "backdated by a thief"
        );
        assert!(session(5_000, true).vouches_for(4_000, 4_500));
    }

    #[test]
    fn a_log_stops_at_its_cap() {
        let account = SigningKeyPair::generate();
        let filled = |entries: i64| {
            let mut state = genesis(&account);
            // the marks a replay would leave, without signing thousands of entries
            while (state.marks.len() as i64) < entries {
                let time = state.time();
                state.marks.push(Mark {
                    hash: [7; 32],
                    time,
                    kind: AccountLogEntryType::SessionAdd,
                    recovery_key: None,
                });
            }
            state
        };
        let below = filled(constant::ACCOUNT_LOG_MAX_ENTRIES - 1);
        assert!(below.with(&[rotate(&below, &account)]).is_ok());
        let full = filled(constant::ACCOUNT_LOG_MAX_ENTRIES);
        assert!(full.with(&[rotate(&full, &account)]).is_err());
    }

    fn grow(state: &AccountState, signer: &SigningKeyPair) -> AccountState {
        state.with(&[add_session(state, signer)]).unwrap()
    }

    fn accepts(
        state: &AccountState,
        pins: &AccountPins,
        now: i64,
        receipts: &[TransparencyProof],
    ) -> bool {
        state.is_accepted(pins, now, || receipts.to_vec(), |_| true)
    }

    fn receipt(state: &AccountState, address: &PeerAddress, time: i64) -> TransparencyProof {
        use crate::crypto::transparency::{MerkleLog, SparseMerkleMap, epoch_leaf, key, value};
        let host = SigningKeyPair::generate();
        let mut map = SparseMerkleMap::new();
        map.put(key(address), value(state.seq(), state.hash()));
        let mut history = MerkleLog::new();
        history.append(epoch_leaf(0, &map.root()));
        let mut head = TransparencyHead::create(
            address.domain(),
            1,
            &history.root(1).unwrap(),
            &map.root(),
            &host,
        );
        head.time = time;
        head.signature = Bytes(host.sign(&head.tbs()));
        TransparencyProof {
            head,
            seq: state.seq(),
            hash: state.hash().into(),
            map: map
                .prove(&key(address))
                .unwrap()
                .iter()
                .map(|h| h.as_slice().into())
                .collect(),
            history: vec![],
            consistency: vec![],
        }
    }

    const START: i64 = 1_700_000_000_000;

    #[test]
    fn pins_keep_the_settled_head_and_those_after_it() {
        let (account, recovery) = (SigningKeyPair::generate(), SigningKeyPair::generate());
        let mut state = registered(&account, &recovery, now_ms());
        let mut pins = AccountPins::of(&state, START);
        assert!(
            pins.settled(START + constant::OVERRIDE_WINDOW_MS - 1)
                .is_none()
        );
        assert_eq!(
            pins.settled(START + constant::OVERRIDE_WINDOW_MS)
                .unwrap()
                .seq,
            1
        );
        let day = 86_400_000;
        for i in 1..=160 {
            state = grow(&state, &account);
            pins = pins.advance(&state, START + i * day / 4);
        }
        let now = START + 40 * day;
        assert_eq!(pins.last().seq, state.seq());
        assert!(pins.heads.len() <= 17, "kept {}", pins.heads.len());
        let settled = pins.settled(now).unwrap();
        assert_eq!(settled, &pins.heads[0]);
        assert!(
            (constant::OVERRIDE_WINDOW_MS..=constant::OVERRIDE_WINDOW_MS + 2 * day)
                .contains(&(now - settled.since))
        );
        assert_eq!(
            pins.recovery_key,
            Some(AccountPins::hash_of(recovery.public_key()))
        );
    }

    #[test]
    fn only_the_recovery_key_forks_a_pinned_log() {
        let (account, recovery) = (SigningKeyPair::generate(), SigningKeyPair::generate());
        let start = registered(&account, &recovery, now_ms());
        let pins = AccountPins::of(&grow(&start, &account), START);
        assert!(
            !accepts(&grow(&start, &account), &pins, START, &[]),
            "the account key replaces nothing"
        );
        assert!(!accepts(&start, &pins, START, &[]), "a log rolled back");
        assert!(accepts(
            &start.with(&[rotate(&start, &recovery)]).unwrap(),
            &pins,
            START,
            &[]
        ));
        // the recovery both logs hold does not explain what the account key signed after it
        let thief = SigningKeyPair::generate();
        let both = start.with(&[rotate_to(&start, &thief, &recovery)]).unwrap();
        let pins = AccountPins::of(&both, START).advance(&grow(&both, &thief), START + 1);
        assert!(!accepts(&grow(&both, &thief), &pins, START + 1, &[]));
    }

    #[test]
    fn a_settled_entry_is_replaced_only_with_a_receipt() {
        let (account, recovery) = (SigningKeyPair::generate(), SigningKeyPair::generate());
        let start = registered(&account, &recovery, now_ms());
        let stolen = grow(&start, &account);
        let pins = AccountPins::of(&stolen, START);
        let recovered = start.with(&[rotate(&start, &recovery)]).unwrap();
        let later = START + constant::OVERRIDE_WINDOW_MS;
        let home = start.address();
        let elsewhere = PeerAddress::parse("john@teapot.com").unwrap();
        assert!(accepts(&recovered, &pins, later - 1, &[]));
        assert!(!accepts(&recovered, &pins, later, &[]));
        assert!(accepts(
            &recovered,
            &pins,
            2 * later,
            &[receipt(&recovered, home, later)]
        ));
        for (bad, why) in [
            (receipt(&recovered, home, later + 1), "made too late"),
            (receipt(&recovered, &elsewhere, START), "another domain"),
            (receipt(&stolen, home, START), "another log"),
            (receipt(&start, home, START), "names nothing of the branch"),
            (
                TransparencyProof {
                    map: vec![Bytes(vec![0; 32])],
                    ..receipt(&recovered, home, START)
                },
                "a proof that does not lead to the root",
            ),
        ] {
            assert!(!accepts(&recovered, &pins, later, &[bad]), "{why}");
        }
        let valid = receipt(&recovered, home, START);
        assert!(
            !recovered.is_accepted(&pins, later, || vec![valid], |_| false),
            "a host key nobody trusts"
        );
    }

    #[test]
    fn only_the_pinned_recovery_key_moves_the_account_late() {
        let (account, recovery) = (SigningKeyPair::generate(), SigningKeyPair::generate());
        let start = registered(&account, &recovery, now_ms());
        let elsewhere = PeerAddress::parse("john@teapot.com").unwrap();
        let recovered = start.with(&[rotate(&start, &recovery)]).unwrap();
        let moved = recovered
            .with(&[AccountLogEntry::moved(&recovered, &elsewhere, &recovery)])
            .unwrap();
        let late = START + 5 * constant::OVERRIDE_WINDOW_MS;
        assert!(accepts(
            &moved,
            &AccountPins::of(&grow(&start, &account), START),
            late,
            &[]
        ));
        // once the key was replaced for good, the old one no longer moves the account
        let replaced = start
            .with(&[set_recovery(&start, &account, &SigningKeyPair::generate())])
            .unwrap();
        assert!(!accepts(
            &moved,
            &AccountPins::of(&replaced, START),
            late,
            &[]
        ));
        assert!(accepts(
            &moved,
            &AccountPins::of(&replaced, START),
            START + 1,
            &[]
        ));
    }

    #[test]
    fn every_account_starts_with_a_recovery_key() {
        let (account, recovery) = (SigningKeyPair::generate(), SigningKeyPair::generate());
        let start = |address: &str| {
            let address = PeerAddress::parse(address).unwrap();
            let kex = KexKeyPair::generate().public_key().clone();
            AccountState::replay(
                address.clone(),
                &[AccountLogEntry::genesis(&address, &account, kex)],
            )
            .unwrap()
        };
        let empty = start("john@coffee.com");
        let elsewhere = PeerAddress::parse("john@teapot.com").unwrap();
        for bad in [
            add_session(&empty, &account),
            AccountLogEntry::moved(&empty, &elsewhere, &account),
            set_recovery(&empty, &account, &account),
            set_recovery(&empty, &recovery, &recovery),
        ] {
            assert!(empty.with(&[bad]).is_err());
        }
        // the server holds a bot's keys, so nobody could keep a recovery key from it
        assert_eq!(grow(&start("newsbot@coffee.com"), &account).seq(), 1);
    }

    #[test]
    fn entry_hashes_follow_the_spec() {
        // Specification test vectors
        let zero = |algorithm: crate::crypto::Algorithm| {
            crate::crypto::TypedKey::new(algorithm, vec![0; algorithm.public_key_length()]).unwrap()
        };
        let mut entry = AccountLogEntry::genesis(
            &PeerAddress::parse("alice@example.com").unwrap(),
            &SigningKeyPair::generate(),
            zero(crate::crypto::Algorithm::X25519MlKem768),
        );
        entry.key = Some(zero(crate::crypto::Algorithm::MlDsa65));
        entry.signer = zero(crate::crypto::Algorithm::MlDsa65);
        entry.time = 1;
        entry.signature = Bytes(vec![0; 3309]);
        assert_eq!(
            hex::encode(crate::crypto::hash(&entry.tbs())),
            "5028544e134a5f4cddbf9d1d5ee702a90896216a145eecb0b94902d3b04e17c6"
        );
        assert_eq!(
            hex::encode(entry.hash()),
            "3cd20483e04b56d8d31879bfe14a27bb079df51bdf7a3cf718a829b9ee3d1b81"
        );
    }

    #[test]
    fn factor_authorization_approves_only_what_it_names() {
        use crate::protocol::method::{SETTINGS_SET_OTP, SETTINGS_SET_PASSWORD};
        let address = PeerAddress::parse("john@example.org").unwrap();
        let session = crate::crypto::uuid_v7();
        let account = SigningKeyPair::generate();
        let a =
            FactorAuthorization::create(&address, SETTINGS_SET_PASSWORD, session, b"new", &account);
        let now = now_ms();
        assert!(a.approves(
            &address,
            SETTINGS_SET_PASSWORD,
            &session,
            b"new",
            account.public_key(),
            now,
            WINDOW
        ));
        assert!(!a.approves(
            &address,
            SETTINGS_SET_OTP,
            &session,
            b"new",
            account.public_key(),
            now,
            WINDOW
        ));
        assert!(!a.approves(
            &address,
            SETTINGS_SET_PASSWORD,
            &crate::crypto::uuid_v7(),
            b"new",
            account.public_key(),
            now,
            WINDOW
        ));
        assert!(!a.approves(
            &PeerAddress::parse("jane@example.org").unwrap(),
            SETTINGS_SET_PASSWORD,
            &session,
            b"new",
            account.public_key(),
            now,
            WINDOW
        ));
        assert!(!a.approves(
            &address,
            SETTINGS_SET_PASSWORD,
            &session,
            b"new",
            SigningKeyPair::generate().public_key(),
            now,
            WINDOW
        ));
        assert!(!a.approves(
            &address,
            SETTINGS_SET_PASSWORD,
            &session,
            b"new",
            account.public_key(),
            now + 2 * WINDOW,
            WINDOW
        ));
        assert!(
            !a.approves(
                &address,
                SETTINGS_SET_PASSWORD,
                &session,
                b"other",
                account.public_key(),
                now,
                WINDOW
            ),
            "another value than the one approved"
        );
    }

    #[test]
    fn a_session_key_cannot_forge_a_factor_authorization() {
        use crate::protocol::method::SETTINGS_SET_PASSWORD;
        let address = PeerAddress::parse("john@example.org").unwrap();
        let session = crate::crypto::uuid_v7();
        let account = SigningKeyPair::generate();
        let forged = FactorAuthorization::create(
            &address,
            SETTINGS_SET_PASSWORD,
            session,
            b"new",
            &SigningKeyPair::generate(),
        );
        let relabeled = FactorAuthorization {
            signer: account.public_key().clone(),
            ..forged.clone()
        };
        assert!(!forged.approves(
            &address,
            SETTINGS_SET_PASSWORD,
            &session,
            b"new",
            account.public_key(),
            now_ms(),
            WINDOW
        ));
        assert!(!relabeled.approves(
            &address,
            SETTINGS_SET_PASSWORD,
            &session,
            b"new",
            account.public_key(),
            now_ms(),
            WINDOW
        ));
    }

    #[test]
    fn replays_a_log() {
        let address = PeerAddress::parse("alice@example.com").unwrap();
        let account = SigningKeyPair::generate();
        let genesis = AccountLogEntry::genesis(
            &address,
            &account,
            KexKeyPair::generate().public_key().clone(),
        );
        let mut state = AccountState::empty(address.clone());
        state.apply(&genesis).unwrap();
        state
            .apply(&set_recovery(&state, &account, &SigningKeyPair::generate()))
            .unwrap();
        let session = SigningKeyPair::generate();
        let add = AccountLogEntry::create(
            Some(&state),
            &address,
            AccountLogEntryType::SessionAdd,
            session.public_key().clone(),
            Some(KexKeyPair::generate().public_key().clone()),
            vec![],
            None,
            None,
            &account,
        );
        state.apply(&add).unwrap();
        let generation = AccountLogEntry::generation(
            &state,
            &address,
            KexKeyPair::generate().public_key().clone(),
            &[1; 32],
            vec![session.public_key().clone()],
            0,
            &session,
        );
        state.apply(&generation).unwrap();
        assert_eq!(state.seq(), 3);
        assert_eq!(state.current_generation().unwrap().number, 1);
        assert!(state.extends_head(0, &genesis.hash()));
        // a session may not add sessions
        let bad = AccountLogEntry::create(
            Some(&state),
            &address,
            AccountLogEntryType::SessionAdd,
            SigningKeyPair::generate().public_key().clone(),
            Some(KexKeyPair::generate().public_key().clone()),
            vec![],
            None,
            None,
            &session,
        );
        assert!(state.clone().apply(&bad).is_err());
        // round trips through both encodings
        for enc in [
            crate::encoding::Encoding::Json,
            crate::encoding::Encoding::Msgpack,
        ] {
            let bytes = crate::encoding::encode_typed(enc, &generation).unwrap();
            let back: AccountLogEntry = crate::encoding::decode_typed(enc, &bytes).unwrap();
            assert_eq!(back, generation);
        }
    }
}
