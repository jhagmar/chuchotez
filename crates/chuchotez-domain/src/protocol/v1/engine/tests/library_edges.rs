use super::super::{ConversationRef, EngineState};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::{DurableBody, Hlc, TxPayload};
use crate::protocol::v1::{ConversationId, EngineError, IdentityId, Policy, UnlockSecret, UserId};

#[test]
fn library_edges() {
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
    assert_eq!(
        engine.apply_folded(&[]).unwrap_err(),
        EngineError::MalformedPersist
    );
    let mut ticked = engine.tick(wrapped.state, 1_700_000_000).expect("tick");
    ticked.state.set_next_seq(u64::MAX);
    assert_eq!(
        engine.create_user(ticked.state.clone(), &rng).unwrap_err(),
        EngineError::MalformedPersist
    );
    ticked.state.set_next_seq(0);
    let (created, uid) = engine.create_user(ticked.state, &rng).expect("u");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("i");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, cid) = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: cid,
    };
    assert_eq!(
        engine
            .confirm_established(invited.state.clone(), &rng, ids)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .reject_established(invited.state.clone(), &rng, ids)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let media = engine
        .send_media(
            invited.state.clone(),
            &rng,
            ids,
            &[super::super::MediaDraft {
                media_bytes: b"blob".to_vec(),
                mime: "image/png".into(),
                filename: "a.png".into(),
                kind: crate::protocol::v1::Kind::try_from("blossom").expect("k"),
                address: crate::protocol::v1::Address::try_from("https://blob.example").expect("a"),
            }],
            None,
            Some("cap"),
        )
        .unwrap_err();
    assert_eq!(media, EngineError::WrongPhase);
    assert_eq!(
        engine
            .send_media(invited.state.clone(), &rng, ids, &[], None, None)
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    assert_eq!(
        engine
            .send_media(
                invited.state.clone(),
                &rng,
                ids,
                &vec![
                    super::super::MediaDraft {
                        media_bytes: vec![1],
                        mime: "image/png".into(),
                        filename: "a.png".into(),
                        kind: crate::protocol::v1::Kind::try_from("blossom").expect("k"),
                        address: crate::protocol::v1::Address::try_from("https://blob.example")
                            .expect("a"),
                    };
                    5
                ],
                None,
                None,
            )
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    assert_eq!(
        engine
            .send_media(
                invited.state.clone(),
                &rng,
                ids,
                &[super::super::MediaDraft {
                    media_bytes: vec![1],
                    mime: "image/png".into(),
                    filename: "a\u{0301}.png".into(),
                    kind: crate::protocol::v1::Kind::try_from("blossom").expect("k"),
                    address: crate::protocol::v1::Address::try_from("https://blob.example")
                        .expect("a"),
                }],
                None,
                Some(""),
            )
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    assert_eq!(
        engine
            .ticket_host_string(&EngineState::new(), &ids)
            .unwrap_err(),
        EngineError::UnknownIds
    );
    assert_eq!(
        engine
            .receive_ticket(invited.state.clone(), &rng, uid, iid, "!!")
            .unwrap_err(),
        EngineError::MalformedTicket
    );
    assert_eq!(
        engine
            .get_conversation(
                &invited.state,
                uid,
                iid,
                crate::protocol::v1::ConversationId::from_bytes([9; 32])
            )
            .unwrap_err(),
        EngineError::UnknownIds
    );
    let (sync_ok, sid) = engine
        .create_sync_invite(
            invited.state.clone(),
            &rng,
            Policy::Classic,
            1_900_000_000,
            "phone",
            None,
        )
        .expect("sy");
    let _ = engine
        .create_sync_invite(
            sync_ok.state.clone(),
            &rng,
            Policy::Classic,
            1_900_000_001,
            "phone2",
            None,
        )
        .expect("sy2");
    assert_eq!(
        engine.poll(&sync_ok.state).expect("sp").write_durable[0]
            .body
            .len(),
        crate::protocol::v1::PACKET_LEN
    );
    assert!(sync_ok.state.send_chain_seq(&sid).unwrap() >= 1);
    assert!(matches!(
        engine
            .get_conversation(&sync_ok.state, uid, iid, sid)
            .expect("sq"),
        super::super::Conversation::HandshakeSync(super::super::Handshake::Inviter(
            super::super::HandshakeInviter::InviteCreated { .. }
        ))
    ));
    let sync_rows = engine
        .list_conversations(&sync_ok.state, uid, iid)
        .expect("srows");
    assert!(sync_rows.iter().any(|row| matches!(
        row.conversation,
        super::super::Conversation::HandshakeSync(_)
    )));
    assert_eq!(
        engine
            .create_sync_invite(
                invited.state.clone(),
                &rng,
                Policy::Classic,
                1,
                "phone",
                None
            )
            .unwrap_err(),
        EngineError::ExpiresNotAfterNow
    );
    assert_eq!(
        engine
            .kick_device(
                sync_ok.state.clone(),
                &rng,
                sync_ok.state.device.keys.as_ref().unwrap().id
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .set_group_photo(invited.state.clone(), &rng, ids, Some(&[1, 2, 3]))
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    assert_eq!(
        engine
            .set_profile_pic(invited.state.clone(), &rng, uid, iid, Some(&[1]))
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    engine
        .set_device_name(EngineState::new(), &rng, "")
        .unwrap_err();
    let rec = invited.persist()[0].clone();
    assert_eq!(
        engine.apply_folded(&rec).unwrap_err(),
        EngineError::MalformedPersist
    );
    let empty = engine.tick(EngineState::new(), 2_000_000_000).expect("t2");
    engine
        .receive_sync_ticket(empty.state, &rng, "aa")
        .unwrap_err();
    assert_eq!(
        engine
            .edit_message(
                invited.state.clone(),
                &rng,
                ids,
                crate::protocol::v1::Tag::from_bytes([1; 32]),
                "",
            )
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    assert_eq!(
        engine
            .send_reaction(
                invited.state.clone(),
                &rng,
                ids,
                crate::protocol::v1::Tag::from_bytes([1; 32]),
                "",
                true,
            )
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    assert_eq!(
        engine
            .send_media(
                invited.state.clone(),
                &rng,
                ids,
                &[super::super::MediaDraft {
                    media_bytes: b"blob".to_vec(),
                    mime: String::new(),
                    filename: "a.png".into(),
                    kind: crate::protocol::v1::Kind::try_from("blossom").expect("k"),
                    address: crate::protocol::v1::Address::try_from("https://blob.example")
                        .expect("a"),
                }],
                None,
                None,
            )
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    let named = engine
        .set_device_name(
            engine
                .tick(EngineState::new(), 1_700_000_000)
                .expect("tick")
                .state,
            &rng,
            "phone",
        )
        .expect("dev");
    assert!(named.state.device.name.is_some());
    assert_eq!(
        engine
            .unlock(b"[]", &UnlockSecret::Passphrase("passpass".into()))
            .unwrap_err(),
        EngineError::UnlockFailed
    );
    assert_eq!(
        engine
            .unlock(
                br#"{"salt":1}"#,
                &UnlockSecret::Passphrase("passpass".into())
            )
            .unwrap_err(),
        EngineError::UnlockFailed
    );
    assert_eq!(
        engine
            .confirm_established(invited.state.clone(), &rng, ids)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .send_text(invited.state.clone(), &rng, ids, "hi", None)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .send_text(invited.state.clone(), &rng, ids, "hi", None)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let missing = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: ConversationId::from_bytes([7; 32]),
    };
    assert_eq!(
        engine
            .send_text(invited.state.clone(), &rng, missing, "hi", None)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .delete_conversation(invited.state.clone(), &rng, missing)
            .unwrap_err(),
        EngineError::UnknownIds
    );
    let ghost = ConversationRef {
        user_id: uid,
        identity_id: IdentityId::from_bytes([7; 32]),
        conversation_id: cid,
    };
    assert_eq!(
        engine
            .send_text(invited.state.clone(), &rng, ghost, "hi", None)
            .unwrap_err(),
        EngineError::UnknownIds
    );
    let mut maxed = invited.state.clone();
    maxed.set_next_seq(u64::MAX);
    assert_eq!(
        engine.fold(maxed.clone()).unwrap_err(),
        EngineError::MalformedPersist
    );
    assert_eq!(
        engine
            .create_identity(maxed.clone(), &rng, uid, Policy::Classic)
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    assert_eq!(
        engine
            .set_display_name(maxed.clone(), &rng, uid, iid, "Ada")
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    assert_eq!(
        engine
            .unset_display_name(maxed.clone(), &rng, uid, iid)
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    assert_eq!(
        engine
            .set_profile_pic(maxed.clone(), &rng, uid, iid, None)
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    assert_eq!(
        engine.set_device_name(maxed, &rng, "phone").unwrap_err(),
        EngineError::MalformedPersist
    );
    let secret = engine.engine_secret().expect("es");
    let init = TxPayload::EngineInit;
    let init_id = engine.tx_id(&secret, &init);
    let mut collided = engine
        .tick(EngineState::new(), 2_100_000_000)
        .expect("t3")
        .state;
    collided
        .insert_body(
            init_id,
            DurableBody {
                conversation_id: engine.engine_conversation_id().expect("eid"),
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::EngineCreateUser {
                    user_id: UserId::from_bytes([0; 32]),
                },
            },
        )
        .expect("tx");
    assert_eq!(
        engine
            .set_defaults(
                collided,
                &rng,
                engine.get_defaults(&EngineState::new()).expect("gd")
            )
            .unwrap_err(),
        EngineError::Equivocation
    );
    let rec0 = invited.persist()[0].clone();
    let mut host = invited.state.clone();
    let notice_id = host
        .body_pairs()
        .into_iter()
        .find(|(_, body)| matches!(body.payload, TxPayload::Notice(_)))
        .expect("notice")
        .0;
    host.remove_body(&notice_id);
    let applied = engine.apply(host, &rec0).expect("ap0");
    assert!(applied.tx_count() > 0);
    let mut collide_apply = applied.clone();
    let body = collide_apply.bodies().into_iter().next().expect("b");
    let tx_id = collide_apply.body_pairs()[0].0;
    collide_apply
        .insert_body(
            tx_id,
            DurableBody {
                conversation_id: body.conversation_id,
                hlc: body.hlc,
                payload: TxPayload::Confirm,
            },
        )
        .expect("tx");
    assert_eq!(
        engine.apply(collide_apply, &rec0).unwrap_err(),
        EngineError::Equivocation
    );
    let mut sync_fold_state = sync_ok.state.clone();
    sync_fold_state.cover_last_acks();
    let sync_fold = engine.fold(sync_fold_state).expect("sfold");
    let restored_sync = engine.apply_folded(&sync_fold.snapshot).expect("as");
    assert!(restored_sync.has_sync_handshake());
}
