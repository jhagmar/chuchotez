use super::super::EngineState;
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::{EngineError, Policy, UnlockSecret};

fn unlock() -> (super::super::Engine, CounterRng, EngineState) {
    let mut engine = test_engine();
    let rng = CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let ticked = engine.tick(wrapped.state, 1_700_000_000).expect("tick");
    (engine, rng, ticked.state)
}

#[test]
fn persist_nonce_starts_with_ps01() {
    let (engine, rng, state) = unlock();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let rec = &created.persist()[0];
    assert_eq!(&rec[32..36], b"PS01");
}

#[test]
fn fold_nonce_starts_with_fd01() {
    let (engine, rng, state) = unlock();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let folded = engine.fold(created.state).expect("fold");
    assert_eq!(&folded.snapshot[32..36], b"FD01");
}

#[test]
fn fold_seq_lives_on_engine_state() {
    let (engine, rng, state) = unlock();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let first = engine.fold(created.state).expect("fold");
    let second = engine.fold(first.state).expect("fold again");
    assert_ne!(
        &first.snapshot[36..44],
        &second.snapshot[36..44],
        "fold_seq on EngineState advances the FD01 nonce"
    );
}

#[test]
fn persist_record_starts_with_sealer_device_id() {
    let (engine, rng, state) = unlock();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let rec = &created.persist()[0];
    assert!(
        rec.len() > 44,
        "persist record is sealer_id (32) || nonce (12) || ciphertext"
    );
    let id = created
        .state
        .device
        .keys
        .as_ref()
        .expect("wrap_dek mints device keys")
        .id;
    assert_eq!(&rec[..32], id.as_bytes());
    assert_eq!(&rec[32..36], b"PS01");
}

#[test]
fn fold_snapshot_starts_with_sealer_device_id() {
    let (engine, rng, state) = unlock();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let folded = engine.fold(created.state.clone()).expect("fold");
    let id = created.state.device.keys.as_ref().expect("device keys").id;
    assert_eq!(&folded.snapshot[..32], id.as_bytes());
    assert_eq!(&folded.snapshot[32..36], b"FD01");
}

#[test]
fn fold_then_later_persist_does_not_reuse_a_nonce() {
    let (engine, rng, state) = unlock();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let folded = engine.fold(created.state.clone()).expect("fold");
    let identity = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let persist_nonce = &identity.0.persist()[0][..12];
    let fold_nonce = if folded.snapshot.starts_with(b"FD01") || folded.snapshot.len() < 44 {
        &folded.snapshot[..12]
    } else {
        &folded.snapshot[32..44]
    };
    assert_ne!(persist_nonce, fold_nonce);
    let persist_tag = if identity.0.persist()[0].starts_with(b"PS01") {
        &identity.0.persist()[0][..4]
    } else {
        &identity.0.persist()[0][32..36]
    };
    assert_eq!(persist_tag, b"PS01");
}

#[test]
fn duplicate_merge_advances_seq_and_seals_a_fresh_nonce() {
    let (engine, rng, state) = unlock();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (identity, _) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let secret = engine.engine_secret().expect("engine secret");
    let mut state = identity.state;
    let payload = crate::protocol::v1::payload::TxPayload::EngineInit;
    let cid = crate::protocol::v1::ConversationId::from_bytes([0; 32]);
    let first = engine
        .merge_tx(&mut state, &secret, cid, payload.clone())
        .expect("first");
    let seq_after_first = state.next_seq;
    let second = engine
        .merge_tx(&mut state, &secret, cid, payload)
        .expect("dup");
    assert_ne!(
        first.2, second.2,
        "duplicate merge seals a new persist record"
    );
    assert!(state.next_seq.as_u64() > seq_after_first.as_u64());
    let n1 = if first.2.len() > 44 && !first.2.starts_with(b"PS01") {
        &first.2[32..44]
    } else {
        &first.2[..12]
    };
    let n2 = if second.2.len() > 44 && !second.2.starts_with(b"PS01") {
        &second.2[32..44]
    } else {
        &second.2[..12]
    };
    assert_ne!(n1, n2);
}

#[test]
fn apply_refuses_a_persist_nonce_that_is_not_ps01() {
    let (mut engine, rng, state) = unlock();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let mut rec = created.persist()[0].clone();
    rec[32..36].copy_from_slice(b"FD01");
    assert_eq!(
        engine.apply(EngineState::new(), &rec).unwrap_err(),
        EngineError::MalformedPersist,
        "a persist record whose nonce tag is not PS01 is refused"
    );
}

#[test]
fn apply_refuses_legacy_version_one_nonce() {
    let (mut engine, rng, state) = unlock();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let mut rec = created.persist()[0].clone();
    rec[32..36].copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        engine.apply(EngineState::new(), &rec).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn lock_drops_the_held_dek() {
    let (mut engine, _, _) = unlock();
    engine.lock();
    assert!(engine.dek.is_none());
}

#[test]
fn apply_refuses_a_conversation_body_when_the_row_secret_is_missing() {
    let (mut engine, rng, state) = unlock();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let invited = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let rec = invited.0.persist()[0].clone();
    let mut state = invited.0.state;
    let _ = state.drop_conversation(invited.1);
    assert_eq!(
        engine.apply(state, &rec).unwrap_err(),
        EngineError::UnknownIds
    );
}

#[test]
fn wrap_dek_mints_device_keys() {
    let (engine, rng, state) = unlock();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    assert!(created.state.device.keys.is_some());
}

#[test]
fn create_invite_records_persist_log() {
    let (engine, rng, state) = unlock();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let invited = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let logged: Vec<_> = invited.0.state.persist_log.values().copied().collect();
    let notice_ids: Vec<_> = invited
        .0
        .state
        .body_pairs()
        .into_iter()
        .filter(|(_, b)| {
            matches!(
                b.payload,
                crate::protocol::v1::payload::TxPayload::Notice(_)
            )
        })
        .map(|(id, _)| id)
        .collect();
    assert!(
        notice_ids.iter().any(|id| logged.contains(id)),
        "create_invite records the notice in persist_log"
    );
}

#[test]
fn apply_of_notice_moves_the_invitee_to_invite_received() {
    let (mut engine, rng, invitee, writes, _) = super::support::invitee_ready();
    let ingested = engine
        .ingest_list(
            invitee.clone(),
            &rng,
            writes[0].0.clone(),
            writes[0].1,
            &writes.iter().map(|w| w.2.clone()).collect::<Vec<_>>(),
        )
        .expect("ingest");
    let mut applied = invitee;
    applied = engine
        .apply(applied, ingested.persist().first().expect("notice"))
        .expect("apply");
    let rows = engine
        .list_conversations(
            &applied,
            applied.users.keys().copied().next().expect("user"),
            applied
                .users
                .values()
                .next()
                .expect("user")
                .identities
                .keys()
                .copied()
                .next()
                .expect("id"),
        )
        .expect("rows");
    assert!(
        rows.iter().any(|row| matches!(
            row.conversation,
            crate::protocol::v1::Conversation::HandshakeDm(
                crate::protocol::v1::Handshake::Invitee(
                    crate::protocol::v1::HandshakeInvitee::InviteReceived { .. }
                )
            )
        )),
        "apply of TxNotice moves the invitee to InviteReceived"
    );
}

#[test]
fn apply_of_reject_fails_the_handshake() {
    let (mut engine, rng, inviter, invitee, ids, ie_ids) = super::support::confirming_pair();
    let rejected = engine
        .reject_established(invitee, &rng, ie_ids)
        .expect("reject");
    let mut applied = inviter;
    for rec in rejected.persist() {
        applied = engine.apply(applied, rec).expect("apply");
    }
    match engine
        .get_conversation(&applied, ids.user_id, ids.identity_id, ids.conversation_id)
        .expect("row")
    {
        crate::protocol::v1::Conversation::HandshakeDm(crate::protocol::v1::Handshake::Failed(
            crate::protocol::v1::FailedReason::ConfirmationRejected,
        )) => {}
        other => panic!("apply of TxReject stores ConfirmationRejected, got {other:?}"),
    }
}

#[test]
fn apply_of_group_invite_opens_an_offer() {
    let mut pair = super::support::established_pair();
    let (grouped, _) = pair
        .engine
        .create_group(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id],
            "Team",
            None,
        )
        .expect("group");
    let mut bob = pair.bob.clone();
    for rec in grouped.persist() {
        bob = pair.engine.apply(bob, rec).expect("apply invite");
    }
    let rows = pair
        .engine
        .list_conversations(&bob, pair.ie_uid, pair.ie_iid)
        .expect("bob");
    assert!(
        rows.iter().any(|row| matches!(
            row.conversation,
            crate::protocol::v1::Conversation::Group(crate::protocol::v1::GroupQuery::GroupOffer(
                _
            ))
        )),
        "apply of TxGroupInvite opens a GroupOffer"
    );
}

#[test]
fn apply_refuses_an_empty_text_body() {
    let mut pair = super::support::established_pair();
    let empty = crate::protocol::v1::payload::DurableBody {
        conversation_id: pair.ada_ids.conversation_id,
        hlc: crate::protocol::v1::payload::Hlc {
            wall_ms: 1,
            counter: 0,
        },
        payload: crate::protocol::v1::payload::TxPayload::Text(
            crate::protocol::v1::payload::TxText {
                body: String::new(),
                reply_to: None,
                expire_at: None,
            },
        ),
    };
    let rec = pair
        .engine
        .persist_record(&pair.ada, pair.ada.next_seq, &empty)
        .expect("seal");
    assert!(
        pair.engine.apply(pair.ada, &rec).is_err(),
        "apply refuses a TxText whose body is empty"
    );
}

#[test]
fn apply_refuses_a_non_nfc_text_body() {
    let mut pair = super::support::established_pair();
    let nfc = crate::protocol::v1::payload::DurableBody {
        conversation_id: pair.ada_ids.conversation_id,
        hlc: crate::protocol::v1::payload::Hlc {
            wall_ms: 1,
            counter: 0,
        },
        payload: crate::protocol::v1::payload::TxPayload::Text(
            crate::protocol::v1::payload::TxText {
                body: "cafe\u{0301}".into(),
                reply_to: None,
                expire_at: None,
            },
        ),
    };
    let rec = pair
        .engine
        .persist_record(&pair.ada, pair.ada.next_seq, &nfc)
        .expect("seal");
    assert!(
        pair.engine.apply(pair.ada, &rec).is_err(),
        "apply refuses a TxText whose body is not Unicode NFC"
    );
}

#[test]
fn apply_refuses_an_empty_media_mime() {
    let mut pair = super::support::established_pair();
    let media = crate::protocol::v1::payload::DurableBody {
        conversation_id: pair.ada_ids.conversation_id,
        hlc: crate::protocol::v1::payload::Hlc {
            wall_ms: 1,
            counter: 0,
        },
        payload: crate::protocol::v1::payload::TxPayload::Media(
            crate::protocol::v1::payload::TxMedia {
                mime: String::new(),
                filename: "a.webp".into(),
                hash: crate::protocol::v1::Tag::from_bytes([1; 32]),
                kind: crate::protocol::v1::Kind::try_from("blossom").expect("k"),
                address: crate::protocol::v1::Address::try_from("https://blob.example").expect("a"),
                tag: crate::protocol::v1::Tag::from_bytes([2; 32]),
                caption: None,
                reply_to: None,
                expire_at: None,
            },
        ),
    };
    let rec = pair
        .engine
        .persist_record(&pair.ada, pair.ada.next_seq, &media)
        .expect("seal");
    assert!(
        pair.engine.apply(pair.ada, &rec).is_err(),
        "apply refuses a TxMedia whose mime is empty"
    );
}
