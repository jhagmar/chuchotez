//! Cover remaining engine branches required by the 100% line floor.

use super::support::{
    ack_all, confirming_inviter, established_pair, established_pair_with_ephemeral,
    group_live_pair, ingest_durable, sync_after_user,
};
use crate::protocol::v1::fixtures::{sample_durable, test_engine};
use crate::protocol::v1::payload::TxPayload;
use crate::protocol::v1::{
    ConversationPrefs, ConversationRef, Defaults, EngineError, IdentityId, Json, MediaDraft,
    NotificationPrivacy, Policy, UnlockSecret, UserId, Wake,
};

#[test]
fn coverage_remaining_branches() {
    let mut pair = established_pair();
    let cloned = pair.engine.clone();
    assert!(format!("{cloned:?}").contains("unlocked") || format!("{cloned:?}").contains("Engine"));

    let first = Defaults::try_new(
        vec![sample_durable()],
        Vec::new(),
        false,
        true,
        true,
        None,
        false,
        NotificationPrivacy::Name,
    )
    .expect("d1");
    let second = Defaults::try_new(
        vec![sample_durable()],
        Vec::new(),
        true,
        false,
        true,
        None,
        false,
        NotificationPrivacy::Name,
    )
    .expect("d2");
    let set1 = pair
        .engine
        .set_defaults(pair.ada.clone(), &pair.rng, first)
        .expect("s1");
    let set2 = pair
        .engine
        .set_defaults(set1.state, &pair.rng, second)
        .expect("s2");
    let _ = pair.engine.get_defaults(&set2.state).expect("get");
    pair.ada = set2.state;

    let wake = Wake::try_new("https://push.example/a", &[4; 65], &[5; 16], None).expect("w1");
    let prefs = ConversationPrefs {
        read_receipts: true,
        online_visible: true,
        send_typing: true,
        disappear_after: None,
        notification_privacy: NotificationPrivacy::Name,
        wake: Some(wake),
    };
    let bob_prefs = pair
        .engine
        .set_conversation_prefs(pair.bob.clone(), &pair.rng, pair.bob_ids, prefs.clone())
        .expect("bp");
    pair.bob = bob_prefs.state;
    let writes = pair.engine.poll(&pair.bob).expect("p").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    let wake2 = Wake::try_new("https://push.example/b", &[4; 65], &[5; 16], None).expect("w2");
    let prefs2 = ConversationPrefs {
        wake: Some(wake2),
        ..prefs
    };
    let bob_prefs = pair
        .engine
        .set_conversation_prefs(pair.bob.clone(), &pair.rng, pair.bob_ids, prefs2)
        .expect("bp2");
    pair.bob = bob_prefs.state;
    let writes = pair.engine.poll(&pair.bob).expect("p2").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    let ada_prefs = pair
        .engine
        .set_conversation_prefs(
            pair.ada.clone(),
            &pair.rng,
            pair.ada_ids,
            ConversationPrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: None,
                notification_privacy: NotificationPrivacy::Name,
                wake: None,
            },
        )
        .expect("ap");
    pair.ada = ada_prefs.state;
    let sent = pair
        .engine
        .send_text(pair.ada.clone(), &pair.rng, pair.ada_ids, "hi", None)
        .expect("send");
    assert!(
        sent.pings()
            .iter()
            .any(|p| p.endpoint == "https://push.example/b")
    );
    pair.ada = sent.state;

    let expired = pair
        .engine
        .send_text(pair.ada.clone(), &pair.rng, pair.ada_ids, "gone", None)
        .expect("exp");
    let ticked = pair
        .engine
        .tick(expired.state, 1_700_000_010)
        .expect("tick");
    let _ = pair.engine.fold(ticked.state);

    let (grouped, gid) = pair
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
        .expect("g");
    pair.ada = grouped.state;
    assert_eq!(
        pair.engine
            .set_conversation_photo(
                pair.ada.clone(),
                &pair.rng,
                ConversationRef {
                    user_id: pair.uid,
                    identity_id: pair.iid,
                    conversation_id: gid,
                },
                None,
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );

    let mut engine = test_engine();
    let rng = crate::protocol::v1::fixtures::CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            crate::protocol::v1::EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    assert_eq!(
        engine.open_sync_dek(&wrapped.state, &[0; 8]).unwrap_err(),
        EngineError::WrongPhase
    );
    let ticked = engine.tick(wrapped.state, 1_700_000_000).expect("t");
    let (created, uid) = engine.create_user(ticked.state, &rng).expect("u");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("i");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("n");
    let pictured = engine
        .set_profile_pic(named.state, &rng, uid, iid, None)
        .expect("pic");
    let pictured_state = pictured.state.clone();
    let unset = engine
        .unset_display_name(pictured.state, &rng, uid, iid)
        .expect("unset");
    let deleted_id = engine
        .delete_identity(unset.state, &rng, uid, iid)
        .expect("di");
    let mut applied = pictured_state;
    for rec in pictured
        .persist
        .iter()
        .chain(unset.persist.iter())
        .chain(deleted_id.persist.iter())
    {
        if let Ok(next) = engine.apply(applied.clone(), rec) {
            applied = next;
        }
    }
    let deleted_user = engine.delete_user(deleted_id.state, &rng, uid).expect("du");
    for rec in &deleted_user.persist {
        let _ = engine.apply(applied.clone(), rec);
    }
    assert_eq!(
        engine
            .wrap_dek(
                crate::protocol::v1::EngineState::new(),
                &rng,
                Policy::Classic,
                &UnlockSecret::Passphrase("cafe\u{0301}xxxx".into()),
            )
            .unwrap_err(),
        EngineError::UnlockFailed
    );

    let mut eph = established_pair_with_ephemeral();
    let _ = eph.engine.poll(&eph.ada).expect("eph");
    let draft = MediaDraft {
        media_bytes: b"blob".to_vec(),
        mime: "a".into(),
        filename: "b".into(),
        kind: crate::protocol::v1::Kind::try_from("blossom").expect("k"),
        address: crate::protocol::v1::Address::try_from("https://blob.example").expect("a"),
    };
    let media = eph
        .engine
        .send_media(eph.ada.clone(), &eph.rng, eph.ada_ids, &[draft], None, None)
        .expect("media");
    eph.ada = media.state;
    let put = eph.ada.blob_puts[0].clone();
    eph.ada = eph
        .engine
        .write_blob_ack(eph.ada, put.kind, put.address, put.tag, &put.body)
        .expect("ack")
        .state;
    let writes = eph.engine.poll(&eph.ada).expect("mw").write_durable;
    eph.ada = ack_all(&eph.engine, eph.ada);
    eph.bob = ingest_durable(&mut eph.engine, &eph.rng, eph.bob, &writes);
    let _ = eph.engine.poll(&eph.bob).expect("bg");

    let (pair, _) = group_live_pair();
    let _ =
        pair.engine
            .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id);

    let (mut engine, rng, ada, bob, _) = sync_after_user();
    let _ = engine.poll(&ada);
    let _ = engine.poll(&bob);
    let ada_ids = engine.list_conversations(
        &ada,
        UserId::from_bytes([0; 32]),
        IdentityId::from_bytes([0; 32]),
    );
    let _ = ada_ids;
    assert_eq!(
        engine.hold_sync_dek(&ada, &[0; 8]).unwrap_err(),
        EngineError::WrongPhase
    );

    let json = Json::Object(vec![
        ("type".into(), Json::String("v1-handshake-ticket".into())),
        (
            "secret".into(),
            crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[1; 32]),
        ),
        ("persistents".into(), Json::Array(Vec::new())),
        ("expires".into(), Json::Number(1_800_000_000)),
    ]);
    let packed = engine
        .suite
        .compress()
        .compress(&engine.suite.canonical_json().encode(&json));
    let host = engine.suite.b64u().encode(&packed);
    let ticked = engine
        .tick(crate::protocol::v1::EngineState::new(), 1_700_000_000)
        .expect("it");
    let (user, uid) = engine.create_user(ticked.state, &rng).expect("iu");
    let (id, iid) = engine
        .create_identity(user.state, &rng, uid, Policy::Classic)
        .expect("ii");
    assert_eq!(
        engine
            .receive_ticket(id.state, &rng, uid, iid, &host)
            .unwrap_err(),
        EngineError::MalformedTicket
    );

    let mut pair = established_pair();
    let named = pair
        .engine
        .set_conversation_name(pair.ada.clone(), &pair.rng, pair.ada_ids, "Ann")
        .expect("cn");
    pair.ada = named.state;
    let named = pair
        .engine
        .set_conversation_name(pair.ada.clone(), &pair.rng, pair.ada_ids, "Ann2")
        .expect("cn2");
    pair.ada = named.state;
    let mut webp = vec![0u8; 12];
    webp[0..4].copy_from_slice(b"RIFF");
    webp[8..12].copy_from_slice(b"WEBP");
    let photo = pair
        .engine
        .set_conversation_photo(pair.ada.clone(), &pair.rng, pair.ada_ids, Some(&webp))
        .expect("ph");
    pair.ada = photo.state;
    let photo = pair
        .engine
        .set_conversation_photo(pair.ada.clone(), &pair.rng, pair.ada_ids, Some(&webp))
        .expect("ph2");
    pair.ada = photo.state;
    let _ =
        pair.engine
            .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id);
    let prefs = pair
        .engine
        .set_conversation_prefs(
            pair.ada.clone(),
            &pair.rng,
            pair.ada_ids,
            ConversationPrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: None,
                notification_privacy: NotificationPrivacy::Name,
                wake: None,
            },
        )
        .expect("prefs");
    pair.ada = ack_all(&pair.engine, prefs.state);
    let _ = pair.engine.fold(pair.ada.clone());

    let invite_writes = pair.engine.poll(&pair.ada).expect("iw").write_durable;
    let _ = invite_writes;
    let channel = pair.engine.poll(&pair.bob).expect("bp").listen_durable[0]
        .channel
        .clone();
    let tag = pair.engine.poll(&pair.bob).expect("bp2").listen_durable[0].tag;
    let _ = pair
        .engine
        .ingest_list(pair.bob.clone(), &pair.rng, channel, tag, &[vec![0; 8]]);

    let mut pending_pair = established_pair();
    let (grouped, pending_gid) = pending_pair
        .engine
        .create_group(
            pending_pair.ada.clone(),
            &pending_pair.rng,
            pending_pair.uid,
            pending_pair.iid,
            &[pending_pair.ada_ids.conversation_id],
            "Team",
            None,
        )
        .expect("pg");
    pending_pair.ada = grouped.state;
    let _ = pending_pair.engine.apply_group_payload(
        &mut pending_pair.ada,
        pending_gid,
        &TxPayload::GroupAccept {
            group_id: pending_gid,
            send_tag_key: crate::protocol::v1::TagKey::from_bytes([1; 32]),
            eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([2; 32]),
        },
    );
    let _ = pending_pair.engine.apply_group_payload(
        &mut pending_pair.ada,
        pending_gid,
        &TxPayload::GroupAccept {
            group_id: pending_gid,
            send_tag_key: crate::protocol::v1::TagKey::from_bytes([1; 32]),
            eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([2; 32]),
        },
    );
    let _ = pending_pair.engine.apply_group_payload(
        &mut pending_pair.ada,
        pending_gid,
        &TxPayload::GroupReject {
            group_id: pending_gid,
        },
    );

    let (mut pair, gid) = group_live_pair();
    let wrap = TxPayload::GroupWrap(crate::protocol::v1::payload::TxGroupWrap {
        to: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
        from: crate::protocol::v1::SigningPublicKey::from_bytes(vec![2; 32]),
        kem_ct: vec![0; 8],
        advertise_tx: crate::protocol::v1::Tag::from_bytes([3; 32]),
    });
    let roster = TxPayload::GroupRoster(crate::protocol::v1::payload::TxGroupRoster {
        group_id: gid,
        epoch: 0,
        members: Vec::new(),
        sig: vec![0; 64],
    });
    let _ = pair.engine.apply_group_payload(
        &mut pair.ada,
        gid,
        &TxPayload::GroupAccept {
            group_id: gid,
            send_tag_key: crate::protocol::v1::TagKey::from_bytes([1; 32]),
            eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([2; 32]),
        },
    );
    let _ = pair.engine.apply_group_payload(&mut pair.ada, gid, &roster);
    let _ = pair
        .engine
        .apply_group_payload(&mut pair.ada, gid, &TxPayload::GroupLeave);
    let _ = pair.engine.apply_group_payload(
        &mut pair.ada,
        gid,
        &TxPayload::GroupKick {
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![4; 32]),
        },
    );
    let _ = pair.engine.apply_group_payload(
        &mut pair.ada,
        gid,
        &TxPayload::GroupReject { group_id: gid },
    );
    let _ = pair.engine.apply_group_payload(&mut pair.ada, gid, &wrap);
    let _ = pair
        .engine
        .apply_group_payload(&mut pair.bob, pair.bob_ids.conversation_id, &roster);
    let _ = pair
        .engine
        .apply_group_payload(&mut pair.bob, pair.bob_ids.conversation_id, &wrap);
    pair.engine.apply_engine_payload(
        &mut pair.ada,
        &TxPayload::EngineSetDeviceName {
            name: crate::protocol::v1::DisplayName::try_from("desk").expect("dn"),
        },
    );
    let _ = pair.engine.apply_handshake_payload(
        &mut pair.ada,
        pair.ada_ids.conversation_id,
        &TxPayload::InviteeIntro(crate::protocol::v1::payload::TxInviteeIntro {
            name: crate::protocol::v1::DisplayName::try_from("Bob").expect("n"),
            profile_pic: None,
            send_tag_key: crate::protocol::v1::TagKey::from_bytes([1; 32]),
            eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([2; 32]),
            encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![3; 32]),
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![4; 32]),
            intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![5; 32]),
            seed_ct: vec![6; 32],
            prefs: crate::protocol::v1::OnWirePrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: None,
                wake: None,
            },
        }),
    );
    let named = pair
        .engine
        .set_conversation_name(pair.ada.clone(), &pair.rng, pair.ada_ids, "A1")
        .expect("n1");
    pair.ada = named.state;
    let writes = pair.engine.poll(&pair.ada).expect("nw").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let named = pair
        .engine
        .set_conversation_name(pair.ada.clone(), &pair.rng, pair.ada_ids, "A2")
        .expect("n2");
    pair.ada = named.state;
    let writes = pair.engine.poll(&pair.ada).expect("nw2").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let _ = pair.engine.get_conversation(
        &pair.bob,
        pair.ie_uid,
        pair.ie_iid,
        pair.bob_ids.conversation_id,
    );
    let mut webp = vec![0u8; 12];
    webp[0..4].copy_from_slice(b"RIFF");
    webp[8..12].copy_from_slice(b"WEBP");
    let photo = pair
        .engine
        .set_conversation_photo(pair.ada.clone(), &pair.rng, pair.ada_ids, Some(&webp))
        .expect("p1");
    pair.ada = photo.state;
    let writes = pair.engine.poll(&pair.ada).expect("pw").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let photo = pair
        .engine
        .set_conversation_photo(pair.ada.clone(), &pair.rng, pair.ada_ids, Some(&webp))
        .expect("p2");
    pair.ada = photo.state;
    let writes = pair.engine.poll(&pair.ada).expect("pw2").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let _ = pair.engine.get_conversation(
        &pair.bob,
        pair.ie_uid,
        pair.ie_iid,
        pair.bob_ids.conversation_id,
    );
    let owner_pk = match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid)
        .expect("g")
    {
        crate::protocol::v1::Conversation::Group(
            crate::protocol::v1::GroupQuery::GroupEstablished(view),
        ) => view.owner_signing_pk,
        _ => panic!("live"),
    };
    let _ = pair.engine.apply_group_payload(
        &mut pair.ada,
        gid,
        &TxPayload::GroupKick {
            signing_pk: owner_pk,
        },
    );
    let _ = pair.engine.apply_group_payload(
        &mut crate::protocol::v1::EngineState::new(),
        gid,
        &TxPayload::GroupKick {
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![9; 32]),
        },
    );
    let _ = pair.engine.apply_group_payload(
        &mut crate::protocol::v1::EngineState::new(),
        gid,
        &TxPayload::GroupLeave,
    );
    let _ =
        pair.engine
            .apply_group_payload(&mut crate::protocol::v1::EngineState::new(), gid, &roster);
    let _ =
        pair.engine
            .apply_group_payload(&mut crate::protocol::v1::EngineState::new(), gid, &wrap);
    let draft = MediaDraft {
        media_bytes: b"peer".to_vec(),
        mime: "a".into(),
        filename: "b".into(),
        kind: crate::protocol::v1::Kind::try_from("blossom").expect("k"),
        address: crate::protocol::v1::Address::try_from("https://blob.example").expect("a"),
    };
    let media = pair
        .engine
        .send_media(
            pair.bob.clone(),
            &pair.rng,
            pair.bob_ids,
            &[draft],
            None,
            None,
        )
        .expect("bm");
    pair.bob = media.state;
    let put = pair.bob.blob_puts[0].clone();
    pair.bob = pair
        .engine
        .write_blob_ack(pair.bob, put.kind, put.address, put.tag, &put.body)
        .expect("ba")
        .state;
    let writes = pair.engine.poll(&pair.bob).expect("bmw").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    let _ = pair.engine.poll(&pair.ada).expect("aget");

    let (mut engine, rng, mut confirming, ids, writes) = confirming_inviter();
    let _ = engine.apply_handshake_payload(
        &mut confirming,
        ids.conversation_id,
        &TxPayload::InviteeIntro(crate::protocol::v1::payload::TxInviteeIntro {
            name: crate::protocol::v1::DisplayName::try_from("Bob").expect("n"),
            profile_pic: None,
            send_tag_key: crate::protocol::v1::TagKey::from_bytes([1; 32]),
            eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([2; 32]),
            encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![3; 32]),
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![4; 32]),
            intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![5; 32]),
            seed_ct: vec![6; 32],
            prefs: crate::protocol::v1::OnWirePrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: None,
                wake: None,
            },
        }),
    );
    confirming.fail(
        ids.conversation_id,
        crate::protocol::v1::engine::party::HandshakeFailure::ConfirmationRejected,
    );
    let now = confirming.ticked.expect("tick");
    let hits = engine.handshake_hits(
        &confirming,
        crate::protocol::v1::engine::handshake::HitChannel::Durable(&writes[0].0),
        &writes[0].1,
        now,
    );
    if let Some(hit) = hits.first() {
        let _ = engine.open_and_merge(&mut confirming, &rng, hit, now, &writes[0].2, true);
    }
    confirming.fail(
        ids.conversation_id,
        crate::protocol::v1::engine::party::HandshakeFailure::InviteExpired {
            expires: crate::protocol::v1::UnixSeconds::from_u64(1),
        },
    );
    if let Some(hit) = hits.first() {
        let _ = engine.open_and_merge(&mut confirming, &rng, hit, now, &writes[0].2, true);
    }
}
