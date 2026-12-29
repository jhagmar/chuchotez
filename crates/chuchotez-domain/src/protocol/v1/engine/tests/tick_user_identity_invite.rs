use super::super::{ConversationRef, Engine, EngineState};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::{EngineError, Json, Policy, UnlockSecret};

#[test]
fn tick_user_identity_invite() {
    let mut engine = test_engine();
    let rng = CounterRng::new();
    assert_eq!(
        engine.tick(EngineState::new(), 10).unwrap_err(),
        EngineError::Locked
    );
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let wrapped = engine
        .wrap_dek(
            wrapped.state,
            &rng,
            Policy::Classic,
            &UnlockSecret::Prf([8; 32]),
        )
        .expect("prf");
    let ticked = engine.tick(wrapped.state, 1_700_000_000).expect("tick");
    assert_eq!(
        engine.tick(ticked.state.clone(), 1).unwrap_err(),
        EngineError::ClockWentBackwards
    );
    let poll = engine.poll(&ticked.state).expect("poll");
    assert!(poll.write_durable.is_empty());
    let defaults = engine.get_defaults(&ticked.state).expect("def");
    let set = engine
        .set_defaults(ticked.state.clone(), &rng, defaults)
        .expect("set");
    let set = engine
        .set_defaults(
            set.state,
            &rng,
            engine.get_defaults(&EngineState::new()).expect("gd2"),
        )
        .expect("set2");
    let (created, uid) = engine.create_user(set.state, &rng).expect("user");
    assert_eq!(engine.list_users(&created.state).expect("u")[0], uid);
    assert_eq!(
        engine
            .create_identity(
                created.state.clone(),
                &rng,
                crate::protocol::v1::UserId::from_bytes([0; 32]),
                Policy::Classic
            )
            .unwrap_err(),
        EngineError::UnknownIds
    );
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    assert_eq!(
        engine.list_identities(&created.state, uid).expect("i")[0],
        iid
    );
    engine
        .set_display_name(created.state.clone(), &rng, uid, iid, "")
        .unwrap_err();
    let named = engine
        .set_display_name(created.state.clone(), &rng, uid, iid, "Ada")
        .expect("name");
    let unnamed = engine
        .unset_display_name(named.state, &rng, uid, iid)
        .expect("unset");
    assert_eq!(
        engine
            .create_invite(unnamed.state.clone(), &rng, uid, iid, 1, None)
            .unwrap_err(),
        EngineError::ExpiresNotAfterNow
    );
    let (invited, cid) = engine
        .create_invite(unnamed.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    assert!(invited.state.tx_count() > 0);
    let ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: cid,
    };
    let ticket = engine.ticket_host_string(&invited.state, &ids).expect("t");
    assert!(!ticket.is_empty());
    let rows = engine
        .list_conversations(&invited.state, uid, iid)
        .expect("rows");
    assert!(matches!(
        rows[0].conversation,
        super::super::Conversation::HandshakeDm(super::super::Handshake::Inviter(
            super::super::HandshakeInviter::InviteCreated { .. }
        ))
    ));
    let poll = engine.poll(&invited.state).expect("p2");
    let w = &poll.write_durable[0];
    assert_eq!(w.body.len(), crate::protocol::v1::PACKET_LEN);
    let mut acked = engine
        .write_ack(invited.state.clone(), w.channel.clone(), w.tag, &w.body)
        .expect("ack");
    for write in poll.write_durable.iter().skip(1) {
        acked = engine
            .write_ack(acked.state, write.channel.clone(), write.tag, &write.body)
            .expect("ackn");
    }
    assert!(
        engine
            .poll(&acked.state)
            .expect("p3")
            .write_durable
            .is_empty()
    );
    assert_eq!(
        engine
            .write_ack(acked.state.clone(), w.channel.clone(), w.tag, &w.body)
            .unwrap_err(),
        EngineError::UnknownWrite
    );
    let rec = invited.persist()[0].clone();
    let folded = engine.apply(acked.state.clone(), &rec).expect("apply");
    let mut fold_state = folded.clone();
    fold_state.cover_last_acks();
    let snap = engine.fold(fold_state).expect("foldok");
    let _ = snap.persist();
    let _ = snap.pings();
    let restored = engine.apply_folded(&snap.snapshot).expect("fold");
    let restored = engine
        .set_display_name(restored, &rng, uid, iid, "Ada")
        .expect("rename")
        .state;
    assert!(invited.state.send_chain_seq(&cid).unwrap() >= 1);
    assert_eq!(
        invited.state.send_chain_seq(&cid),
        restored.send_chain_seq(&cid)
    );
    assert!(engine.apply(folded.clone(), &[]).is_err());
    let conv = engine
        .get_conversation(&acked.state, uid, iid, cid)
        .expect("q");
    assert!(matches!(
        conv,
        super::super::Conversation::HandshakeDm(super::super::Handshake::Inviter(
            super::super::HandshakeInviter::NoticePinned { .. }
        ))
    ));
    assert_eq!(
        engine
            .confirm_established(acked.state.clone(), &rng, ids)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .reject_established(acked.state.clone(), &rng, ids)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .send_text(acked.state.clone(), &rng, ids, "hi", None)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .send_text(acked.state.clone(), &rng, ids, "", None)
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    assert_eq!(
        engine
            .edit_message(
                acked.state.clone(),
                &rng,
                ids,
                crate::protocol::v1::Tag::from_bytes([1; 32]),
                "x",
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .remove_message(
                acked.state.clone(),
                &rng,
                ids,
                crate::protocol::v1::Tag::from_bytes([1; 32]),
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .send_reaction(
                acked.state.clone(),
                &rng,
                ids,
                crate::protocol::v1::Tag::from_bytes([1; 32]),
                "👍",
                true,
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .send_read(
                acked.state.clone(),
                &rng,
                ids,
                crate::protocol::v1::Tag::from_bytes([1; 32]),
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .send_delivered(
                acked.state.clone(),
                &rng,
                ids,
                crate::protocol::v1::Tag::from_bytes([1; 32]),
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .send_typing(acked.state.clone(), &rng, ids, true)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .send_presence(acked.state.clone(), &rng, ids)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .set_conversation_prefs(
                acked.state.clone(),
                &rng,
                ids,
                crate::protocol::v1::ConversationPrefs {
                    read_receipts: true,
                    online_visible: true,
                    send_typing: true,
                    disappear_after: None,
                    notification_privacy: crate::protocol::v1::NotificationPrivacy::Name,
                    wake: None,
                },
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );
    engine
        .set_profile_pic(acked.state.clone(), &rng, uid, iid, None)
        .expect("pic");
    assert_eq!(
        engine
            .set_group_name(acked.state.clone(), &rng, ids, "G")
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .set_group_photo(acked.state.clone(), &rng, ids, None)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .accept_group(acked.state.clone(), &rng, ids)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .reject_group(acked.state.clone(), &rng, ids)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .kick_group_member(acked.state.clone(), &rng, ids, &[1])
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .leave_group(acked.state.clone(), &rng, ids)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .create_group(acked.state.clone(), &rng, uid, iid, &[], "G", None)
            .unwrap_err(),
        EngineError::MemberCap
    );
    assert_eq!(
        engine
            .create_group(acked.state.clone(), &rng, uid, iid, &[cid], "G", None)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .add_group_member(acked.state.clone(), &rng, ids, cid)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let _ = engine.confirmation_digest(&acked.state, &ids).unwrap_err();
    engine
        .delete_conversation(acked.state.clone(), &rng, ids)
        .expect("dc");
    let (sync_ok, _sid) = engine
        .create_sync_invite(
            restored,
            &rng,
            Policy::Classic,
            1_900_000_000,
            "phone",
            None,
        )
        .expect("sync");
    engine
        .set_device_name(sync_ok.state.clone(), &rng, "phone")
        .expect("dn");
    assert_eq!(
        engine
            .kick_device(
                sync_ok.state.clone(),
                &rng,
                crate::protocol::v1::DeviceId::from_bytes([9; 32]),
            )
            .unwrap_err(),
        EngineError::UnknownIds
    );
    let mut linked = sync_ok.state.clone();
    linked.put_sync(
        crate::protocol::v1::ConversationId::from_bytes([4; 32]),
        super::super::state::DeviceNode::sync(
            crate::protocol::v1::Secret::from_bytes([3; 32]),
            crate::protocol::v1::ConversationId::from_bytes([5; 32]),
            crate::protocol::v1::DeviceId::from_bytes([9; 32]),
        ),
    );
    let kicked = engine
        .kick_device(
            linked,
            &rng,
            crate::protocol::v1::DeviceId::from_bytes([9; 32]),
        )
        .expect("kd2");
    let kick_fresh = engine.tick(EngineState::new(), 2_050_000_000).expect("tk");
    engine
        .apply(kick_fresh.state, &kicked.persist()[0])
        .expect("ak");
    engine.leave_sync(sync_ok.state, &rng).expect("ls");
    assert!(
        engine
            .ingest_list(
                invited.state.clone(),
                &rng,
                w.channel.clone(),
                w.tag,
                &[vec![1]]
            )
            .is_ok()
    );
    assert!(
        engine
            .ingest_list(invited.state.clone(), &rng, w.channel.clone(), w.tag, &[])
            .is_ok()
    );
    assert_eq!(
        engine
            .write_blob_ack(
                invited.state.clone(),
                crate::protocol::v1::Kind::try_from("blossom").expect("k"),
                crate::protocol::v1::Address::try_from("https://blob.example").expect("a"),
                crate::protocol::v1::Tag::from_bytes([1; 32]),
                &[]
            )
            .unwrap_err(),
        EngineError::UnknownWrite
    );
    assert_eq!(
        engine
            .wrap_dek(
                EngineState::new(),
                &rng,
                Policy::Classic,
                &UnlockSecret::Passphrase("short".into())
            )
            .unwrap_err(),
        EngineError::UnlockFailed
    );
    assert_eq!(
        engine.unlock(b"null", &UnlockSecret::Passphrase("passpass".into())),
        Err(EngineError::UnlockFailed)
    );
    let header = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Prf([8; 32]),
        )
        .expect("prfh");
    engine.lock();
    engine
        .unlock(&header.header, &UnlockSecret::Prf([8; 32]))
        .expect("prfu");
    let pass_h = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("ph");
    engine.lock();
    engine
        .unlock(&pass_h.header, &UnlockSecret::Prf([8; 32]))
        .expect("PRF wrap remains after a passphrase wrap that follows unlock");
    engine.lock();
    engine
        .unlock(&pass_h.header, &UnlockSecret::Passphrase("passpass".into()))
        .expect("pu");
    let prf_h = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Prf([8; 32]),
        )
        .expect("pr2");
    engine.lock();
    engine
        .unlock(&prf_h.header, &UnlockSecret::Prf([8; 32]))
        .expect("PRF wrap opens after a PRF wrap that follows unlock");
    engine.lock();
    engine
        .unlock(&prf_h.header, &UnlockSecret::Prf([8; 32]))
        .expect("pru2");
    let salt = engine.suite.b64u().encode(&[9u8; 16]);
    let nonce = engine.suite.b64u().encode(&[8u8; 12]);
    let pass_missing_ct = engine.suite.canonical_json().encode(&Json::Object(vec![
        ("salt".into(), Json::String(salt.clone())),
        ("passphrase_nonce".into(), Json::String(nonce.clone())),
        ("passphrase_wrapped_dek".into(), Json::Null),
    ]));
    engine.lock();
    assert_eq!(
        engine.unlock(
            &pass_missing_ct,
            &UnlockSecret::Passphrase("passpass".into())
        ),
        Err(EngineError::UnlockFailed)
    );
    let prf_missing_ct = engine.suite.canonical_json().encode(&Json::Object(vec![
        ("salt".into(), Json::String(salt)),
        ("prf_nonce".into(), Json::String(nonce)),
        ("prf_wrapped_dek".into(), Json::Null),
    ]));
    assert_eq!(
        engine.unlock(&prf_missing_ct, &UnlockSecret::Prf([8; 32])),
        Err(EngineError::UnlockFailed)
    );
    engine
        .unlock(&prf_h.header, &UnlockSecret::Prf([8; 32]))
        .expect("pru3");
    assert!(Engine::try_new_display_name("Ada").is_ok());
    let received = engine
        .receive_ticket(folded, &rng, uid, iid, &ticket)
        .expect("recv");
    assert_eq!(
        engine
            .receive_sync_ticket(received.0.state.clone(), &rng, &ticket)
            .unwrap_err(),
        EngineError::EmptyEngineRequired
    );
    engine
        .delete_identity(received.0.state.clone(), &rng, uid, iid)
        .expect("di");
    engine.delete_user(received.0.state, &rng, uid).expect("du");
    engine.lock();
    assert_eq!(
        engine.poll(&EngineState::new()).unwrap_err(),
        EngineError::NotTicked
    );
    let _ = invited.pings();
    let _ = format!(
        "{:?}",
        ConversationRef {
            user_id: crate::protocol::v1::UserId::from_bytes([1; 32]),
            identity_id: crate::protocol::v1::IdentityId::from_bytes([2; 32]),
            conversation_id: crate::protocol::v1::ConversationId::from_bytes([3; 32]),
        }
    );
    let _ = format!(
        "{:?}",
        super::super::MediaDraft {
            media_bytes: vec![1],
            mime: "a".into(),
            filename: "b".into(),
            kind: crate::protocol::v1::Kind::try_from("blossom").expect("k"),
            address: crate::protocol::v1::Address::try_from("https://blob.example").expect("a"),
        }
    );
}
