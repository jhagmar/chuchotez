//! Proofs for protocol and engine flaws found in the eighth audit.

use super::support::{established_pair, group_live_pair, unlock_tick};
use crate::protocol::v1::fixtures::test_engine;
use crate::protocol::v1::{EngineError, EngineState, Policy, UnlockSecret};
use crate::protocol::{Random32, Rng};
use std::cell::Cell;

struct SaltRng {
    n: Cell<u8>,
}

impl Rng for SaltRng {
    fn random32(&self) -> Random32 {
        let i = self.n.get();
        self.n.set(i.wrapping_add(1));
        Random32::from_bytes([i; 32])
    }
}

#[test]
fn passphrase_unlock_survives_a_prf_wrap_with_a_fresh_salt() {
    let mut engine = test_engine();
    let rng = SaltRng { n: Cell::new(1) };
    let pass = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("pass");
    let prf = engine
        .wrap_dek(
            pass.state,
            &rng,
            Policy::Classic,
            &UnlockSecret::Prf([7; 32]),
        )
        .expect("prf");
    engine.lock();
    engine
        .unlock(&prf.header, &UnlockSecret::Passphrase("passpass".into()))
        .expect("passphrase wrap still opens after wrapDek adds a PRF");
}

#[test]
fn apply_folded_restores_a_user_with_no_identity() {
    let (engine, rng, state) = unlock_tick();
    let (mut created, uid) = engine.create_user(state, &rng).expect("user");
    created.state.cover_last_acks();
    let folded = engine.fold(created.state).expect("fold");
    let restored = engine.apply_folded(&folded.snapshot).expect("reload");
    assert_eq!(
        engine.list_users(&restored).expect("users"),
        vec![uid],
        "applyFolded restores a user whose identities array is empty"
    );
}

#[test]
fn two_folds_keep_distinct_fd01_nonces() {
    let (engine, rng, state) = unlock_tick();
    let (mut created, _) = engine.create_user(state, &rng).expect("user");
    created.state.cover_last_acks();
    let first = engine.fold(created.state).expect("fold");
    let second = engine.fold(first.state).expect("fold again");
    assert_ne!(
        &first.snapshot[32..44],
        &second.snapshot[32..44],
        "fold_seq keeps FD01 nonces unique when persist seq is unchanged"
    );
}

#[test]
fn create_group_before_tick_is_not_ticked() {
    let mut pair = established_pair();
    pair.ada.ticked = None;
    let err = pair
        .engine
        .create_group(
            pair.ada,
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id],
            "Team",
            None,
        )
        .unwrap_err();
    assert_eq!(err, EngineError::NotTicked);
}

#[test]
fn kick_of_a_non_member_does_not_rekey_the_group() {
    let (mut pair, gid) = group_live_pair();
    let before = pair
        .ada
        .established_secret(gid)
        .expect("secret before kick");
    let err = pair.engine.kick_group_member(
        pair.ada.clone(),
        &pair.rng,
        crate::protocol::v1::ConversationRef {
            user_id: pair.uid,
            identity_id: pair.iid,
            conversation_id: gid,
        },
        &[0xee; 32],
    );
    match err {
        Err(EngineError::WrongPhase | EngineError::UnknownIds) => {}
        Ok(ok) => {
            pair.ada = ok.state;
            assert_eq!(
                pair.ada.established_secret(gid).expect("secret after"),
                before,
                "kick of a signing_pk that is not a member leaves group_secret unchanged"
            );
        }
        Err(other) => panic!("{other:?}"),
    }
}

#[test]
fn handshake_ingest_packet_refuses_an_unopened_body() {
    let (mut engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, cid) = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let writes = engine.poll(&invited.state).expect("p").write_durable;
    let write = writes.first().expect("notice");
    let err = engine
        .ingest_packet(
            invited.state,
            &rng,
            write.channel.clone(),
            write.tag,
            &[0u8; 512],
        )
        .unwrap_err();
    let _ = cid;
    assert_eq!(err, EngineError::UnknownTag);
}
