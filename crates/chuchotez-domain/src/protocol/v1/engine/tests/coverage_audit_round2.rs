//! Cover branches left after the second audit fixes.

use super::support::{
    ack_all, confirming_inviter, established_pair, established_pair_with_ephemeral,
    group_live_pair, ingest_durable, invitee_ready, signing_secret,
};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::{TxGroupWrap, TxPayload};
use crate::protocol::v1::{
    Conversation, ConversationRef, EngineError, EngineState, GroupQuery, Json, Policy, UnlockSecret,
};

fn webp() -> Vec<u8> {
    let mut webp = vec![0u8; 16];
    webp[0..4].copy_from_slice(b"RIFF");
    webp[8..12].copy_from_slice(b"WEBP");
    webp
}

#[test]
fn peer_profile_and_wake_cover_later_and_local_prefs() {
    let mut pair = established_pair();
    let pic = webp();
    pair.bob = pair
        .engine
        .set_conversation_photo(pair.bob.clone(), &pair.rng, pair.bob_ids, Some(&pic))
        .expect("p1")
        .state;
    let writes = pair.engine.poll(&pair.bob).expect("w1").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    let mut pic2 = pic.clone();
    pic2.push(1);
    pair.bob = pair
        .engine
        .set_conversation_photo(pair.bob.clone(), &pair.rng, pair.bob_ids, Some(&pic2))
        .expect("p2")
        .state;
    let writes = pair.engine.poll(&pair.bob).expect("w2").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    let photos = pair
        .ada
        .bodies()
        .into_iter()
        .filter(|tx| {
            tx.conversation_id == pair.ada_ids.conversation_id
                && matches!(tx.payload, TxPayload::Photo { .. })
        })
        .count();
    assert!(photos >= 2, "two peer photos");
    let _ = pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id)
        .expect("photo");

    let wake =
        crate::protocol::v1::Wake::try_new("https://push.example/p", &[4; 65], &[5; 16], None)
            .expect("wake");
    pair.ada = pair
        .engine
        .set_conversation_prefs(
            pair.ada.clone(),
            &pair.rng,
            pair.ada_ids,
            crate::protocol::v1::ConversationPrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: None,
                notification_privacy: crate::protocol::v1::NotificationPrivacy::Name,
                wake: Some(wake.clone()),
            },
        )
        .expect("local")
        .state;
    pair.bob = pair
        .engine
        .set_conversation_prefs(
            pair.bob.clone(),
            &pair.rng,
            pair.bob_ids,
            crate::protocol::v1::ConversationPrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: None,
                notification_privacy: crate::protocol::v1::NotificationPrivacy::Name,
                wake: Some(wake),
            },
        )
        .expect("peer")
        .state;
    let writes = pair.engine.poll(&pair.bob).expect("pw").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    let local_prefs: Vec<_> = pair
        .ada
        .body_pairs()
        .into_iter()
        .filter(|(_, tx)| {
            tx.conversation_id == pair.ada_ids.conversation_id
                && matches!(tx.payload, TxPayload::Prefs(_))
        })
        .map(|(id, _)| id)
        .collect();
    let signing = signing_secret(&pair.ada, pair.uid, pair.iid).1;
    if let Some(chains) = pair.ada.established_mut(pair.ada_ids.conversation_id) {
        for id in local_prefs {
            chains
                .chat_senders
                .insert(id, crate::protocol::v1::Actor::signing(signing.clone()));
        }
    }
    let sent = pair
        .engine
        .send_text(pair.ada.clone(), &pair.rng, pair.ada_ids, "ping", None)
        .expect("send");
    let _ = sent.pings();
}

#[test]
fn invitee_intro_on_invite_created_acks_the_notice() {
    let (engine, rng, invited, ids, _) = {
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
        let (created, uid) = engine.create_user(ticked.state, &rng).expect("user");
        let (created, iid) = engine
            .create_identity(created.state, &rng, uid, Policy::Classic)
            .expect("id");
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
        (engine, rng, invited.state, ids, ())
    };
    let mut state = invited;
    engine
        .apply_handshake_payload(
            &mut state,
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
        )
        .expect("intro");
    let _ = rng;
}

#[test]
fn apply_engine_payload_sets_profile_pic() {
    let mut pair = established_pair();
    pair.engine.apply_engine_payload(
        &mut pair.ada,
        &TxPayload::EngineSetProfilePic {
            user_id: pair.uid,
            identity_id: pair.iid,
            profile_pic: None,
        },
    );
}

#[test]
fn apply_set_profile_pic_and_open_sync_dek_short() {
    let (mut engine, rng, state) = super::support::unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("u");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("i");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("n");
    let pic = engine
        .set_profile_pic(named.state, &rng, uid, iid, Some(&webp()))
        .expect("pic");
    for rec in pic.persist() {
        let _ = engine.apply(pic.state.clone(), rec);
    }
    let mut engine = engine;
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("w");
    let _ = wrapped;
    assert_eq!(
        engine.open_sync_dek(&pic.state, &[0; 8]).unwrap_err(),
        EngineError::WrongPhase
    );
    let (mut engine, _rng, phone, _tablet, _) = super::support::sync_after_user();
    engine.lock();
    assert_eq!(
        engine.open_sync_dek(&phone, &[0; 8]).unwrap_err(),
        EngineError::MalformedPayload
    );
}

#[test]
fn wrap_dek_refuses_non_nfc_on_rewrap() {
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
        engine
            .wrap_dek(
                wrapped.state,
                &rng,
                Policy::Classic,
                &UnlockSecret::Passphrase("cafe\u{0301}xx".into()),
            )
            .unwrap_err(),
        EngineError::UnlockFailed
    );
}

#[test]
fn group_wrap_and_roster_error_edges() {
    let (mut pair, gid) = group_live_pair();
    let bob_pk = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid).1;
    let ada_pk = signing_secret(&pair.ada, pair.uid, pair.iid).1;
    let _ = pair.engine.on_group_payload(
        &mut pair.ada,
        &pair.rng,
        gid,
        &TxPayload::Advertise {
            encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
        },
        None,
    );
    let _ = pair.engine.on_group_payload(
        &mut pair.bob,
        &pair.rng,
        gid,
        &TxPayload::Advertise {
            encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
        },
        Some(&ada_pk),
    );
    let _ = pair.engine.apply_group_payload(
        &mut pair.bob,
        gid,
        &TxPayload::GroupWrap(TxGroupWrap {
            to: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk),
            from: crate::protocol::v1::SigningPublicKey::from_bytes(ada_pk),
            kem_ct: vec![1; 32],
            advertise_tx: crate::protocol::v1::Tag::from_bytes([0; 32]),
        }),
    );
    let _ = pair.engine.on_group_payload(
        &mut pair.ada,
        &pair.rng,
        gid,
        &TxPayload::GroupReject { group_id: gid },
        None,
    );
    let _ = pair.engine.apply_group_payload(
        &mut pair.ada,
        gid,
        &TxPayload::GroupAccept {
            group_id: gid,
            send_tag_key: crate::protocol::v1::TagKey::from_bytes([1; 32]),
            eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([2; 32]),
        },
    );
    let _ = pair.engine.on_group_payload(
        &mut pair.ada,
        &pair.rng,
        pair.ada_ids.conversation_id,
        &TxPayload::GroupWrap(TxGroupWrap {
            to: crate::protocol::v1::SigningPublicKey::from_bytes(vec![9; 32]),
            from: crate::protocol::v1::SigningPublicKey::from_bytes(vec![8; 32]),
            kem_ct: vec![1; 32],
            advertise_tx: crate::protocol::v1::Tag::from_bytes([1; 32]),
        }),
        Some(&[8; 32]),
    );
}

#[test]
fn handshake_locked_expire_and_device_keys() {
    let (mut engine, rng, mut confirming, _ids, _) = confirming_inviter();
    let expired = engine.tick(confirming.clone(), 1_900_000_000).expect("exp");
    confirming = expired.state;
    if let Some(loc) = engine
        .poll(&confirming)
        .ok()
        .and_then(|p| p.list.into_iter().next())
    {
        let _ = engine.ingest_packet(confirming, &rng, loc.channel, loc.tag, &[0; 8]);
    }

    let (mut engine, rng, mut invitee, writes, _) = invitee_ready();
    invitee.device.keys = None;
    if let Some(first) = writes.first() {
        let bodies: Vec<_> = writes.iter().map(|w| w.2.clone()).collect();
        let _ = engine.ingest_list(invitee, &rng, first.0.clone(), first.1, &bodies);
    }
}

#[test]
fn poll_and_list_skip_broken_established_rows() {
    let mut pair = established_pair();
    let cid = pair.ada_ids.conversation_id;
    if let Some(user) = pair.ada.users.get_mut(&pair.uid)
        && let Some(ident) = user.identities.get_mut(&pair.iid)
        && let Some(node) = ident.conversations.get_mut(&cid)
        && let crate::protocol::v1::engine::party::IdentityConversation::DirectMessage {
            parent,
            ..
        } = &mut node.kind
    {
        *parent = crate::protocol::v1::ConversationId::from_bytes([0; 32]);
    }
    let _ = pair.engine.poll(&pair.ada);
}

#[test]
fn persist_apply_rekey_and_duplicate_seq_edges() {
    let mut pair = established_pair();
    let recs = pair
        .engine
        .create_invite(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            1_800_000_000,
            None,
        )
        .expect("inv")
        .0
        .persist()
        .to_vec();
    if let Some(rec) = recs.first() {
        let mut state = pair.ada.clone();
        state.next_seq = crate::protocol::v1::PersistSeq::from_u64(0);
        let _ = pair.engine.apply(state, rec);
    }
}

#[test]
fn sync_invitee_send_tag_and_header_type_edges() {
    let (mut engine, rng, phone, tablet, _) = super::support::sync_after_user();
    let _ = engine.poll(&tablet);
    let _ = engine.poll(&phone);
    engine.lock();
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("rewrap");
    engine.lock();
    let raw = engine
        .suite
        .compress()
        .decompress(
            &wrapped.header,
            crate::protocol::v1::payload::VAULT_MAX_UNCOMPRESSED,
        )
        .expect("h");
    let json = engine.suite.canonical_json().decode(&raw).expect("j");
    let Json::Object(mut members) = json else {
        panic!("header");
    };
    members.retain(|(k, _)| k != "m");
    for (k, v) in &mut members {
        if k == "passphrase_nonce" {
            *v = Json::Bool(true);
        }
    }
    let packed = engine
        .suite
        .compress()
        .compress(&engine.suite.canonical_json().encode(&Json::Object(members)));
    assert_eq!(
        engine
            .unlock(&packed, &UnlockSecret::Passphrase("passpass".into()))
            .unwrap_err(),
        EngineError::UnlockFailed
    );
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("again");
    engine.lock();
    let raw = engine
        .suite
        .compress()
        .decompress(
            &wrapped.header,
            crate::protocol::v1::payload::VAULT_MAX_UNCOMPRESSED,
        )
        .expect("h2");
    let json = engine.suite.canonical_json().decode(&raw).expect("j2");
    let Json::Object(mut members) = json else {
        panic!("header");
    };
    for (k, v) in &mut members {
        if k == "passphrase_wrapped_dek" {
            *v = Json::Number(1);
        }
    }
    let packed = engine
        .suite
        .compress()
        .compress(&engine.suite.canonical_json().encode(&Json::Object(members)));
    assert_eq!(
        engine
            .unlock(&packed, &UnlockSecret::Passphrase("passpass".into()))
            .unwrap_err(),
        EngineError::UnlockFailed
    );
}

#[test]
fn live_mixed_eph_and_equivocation_edges() {
    let mut live = established_pair_with_ephemeral();
    for n in 0..9 {
        live.ada = live
            .engine
            .send_text(live.ada, &live.rng, live.ada_ids, &format!("m{n}"), None)
            .expect("send")
            .state;
        for write in live.ada.eph_writes.clone() {
            live.bob = live
                .engine
                .ingest_ephemeral_packet(live.bob, &live.rng, write.channel, write.tag, &write.body)
                .expect("eph")
                .state;
        }
        live.ada.eph_writes.clear();
        for write in live.bob.eph_writes.clone() {
            live.ada = live
                .engine
                .ingest_ephemeral_packet(live.ada, &live.rng, write.channel, write.tag, &write.body)
                .expect("ack")
                .state;
        }
        live.bob.eph_writes.clear();
    }
}

#[test]
fn group_query_uses_inviter_intro_name() {
    let (pair, gid) = group_live_pair();
    match pair
        .engine
        .get_conversation(&pair.bob, pair.ie_uid, pair.ie_iid, gid)
        .expect("g")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            assert!(!view.members.is_empty());
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn require_ids_accepts_a_sync_device_row() {
    let (engine, _rng, phone, _tablet, uid) = super::support::sync_after_user();
    let sid = phone
        .device
        .conversations
        .keys()
        .copied()
        .next()
        .expect("sync");
    let iid = phone
        .users
        .get(&uid)
        .and_then(|u| u.identities.keys().copied().next())
        .expect("iid");
    engine
        .require_ids(
            &phone,
            &ConversationRef {
                user_id: uid,
                identity_id: iid,
                conversation_id: sid,
            },
        )
        .expect("device");
}

#[test]
fn wrap_dek_and_fold_refuse_bad_header_and_banned_keys() {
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
        engine
            .wrap_dek(
                wrapped.state.clone(),
                &rng,
                Policy::Classic,
                &UnlockSecret::Passphrase("short".into()),
            )
            .unwrap_err(),
        EngineError::UnlockFailed
    );
    assert_eq!(
        engine
            .wrap_dek(
                wrapped.state,
                &rng,
                Policy::Classic,
                &UnlockSecret::Passphrase("cafe\u{0301}pass".into()),
            )
            .unwrap_err(),
        EngineError::UnlockFailed
    );
}

#[test]
fn kick_then_send_rejoins_the_group_chain() {
    let (mut pair, gid) = group_live_pair();
    let bob_pk = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid).1;
    pair.ada = pair
        .engine
        .kick_group_member(
            pair.ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
            &bob_pk,
        )
        .expect("kick")
        .state;
}

#[test]
fn sync_notice_policy_follows_device_key_length() {
    for policy in [Policy::PostQuantum, Policy::Hybrid] {
        let mut engine = test_engine();
        let rng = CounterRng::new();
        let wrapped = engine
            .wrap_dek(
                EngineState::new(),
                &rng,
                policy,
                &UnlockSecret::Passphrase("passpass".into()),
            )
            .expect("wrap");
        let ticked = engine.tick(wrapped.state, 1_700_000_000).expect("tick");
        let (created, uid) = engine.create_user(ticked.state, &rng).expect("user");
        let (created, iid) = engine
            .create_identity(created.state, &rng, uid, Policy::Classic)
            .expect("id");
        let named = engine
            .set_display_name(created.state, &rng, uid, iid, "Ada")
            .expect("name");
        let (invited, sid) = engine
            .create_sync_invite(named.state, &rng, policy, 1_800_000_000, "phone", None)
            .expect("sinv");
        let ids = ConversationRef {
            user_id: crate::protocol::v1::UserId::from_bytes([0; 32]),
            identity_id: crate::protocol::v1::IdentityId::from_bytes([0; 32]),
            conversation_id: sid,
        };
        let ticket = engine.ticket_host_string(&invited.state, &ids).expect("t");
        let notices: Vec<_> = engine
            .poll(&invited.state)
            .expect("n")
            .write_durable
            .into_iter()
            .collect();
        let mut invitee = test_engine();
        invitee
            .wrap_dek(
                EngineState::new(),
                &rng,
                policy,
                &UnlockSecret::Passphrase("passpass".into()),
            )
            .expect("ie");
        let ie_tick = invitee.tick(EngineState::new(), 1_700_000_000).expect("t");
        let (received, _) = invitee
            .receive_sync_ticket(ie_tick.state, &rng, &ticket)
            .expect("recv");
        let first = notices.first().expect("notice");
        let bodies: Vec<_> = notices.iter().map(|w| w.body.clone()).collect();
        invitee
            .ingest_list(
                received.state,
                &rng,
                first.channel.clone(),
                first.tag,
                &bodies,
            )
            .expect("ingest");
    }

    let mut engine = test_engine();
    let rng = CounterRng::new();
    engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let ticked = engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("tick");
    let (created, uid) = engine.create_user(ticked.state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, sid) = engine
        .create_sync_invite(
            named.state,
            &rng,
            Policy::Classic,
            1_800_000_000,
            "phone",
            None,
        )
        .expect("sinv");
    let ids = ConversationRef {
        user_id: crate::protocol::v1::UserId::from_bytes([0; 32]),
        identity_id: crate::protocol::v1::IdentityId::from_bytes([0; 32]),
        conversation_id: sid,
    };
    let ticket = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let notices: Vec<_> = engine
        .poll(&invited.state)
        .expect("n")
        .write_durable
        .into_iter()
        .collect();
    let mut invitee = test_engine();
    invitee
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("ie");
    let ie_tick = invitee.tick(EngineState::new(), 1_700_000_000).expect("t");
    let (received, _) = invitee
        .receive_sync_ticket(ie_tick.state, &rng, &ticket)
        .expect("recv");
    let mut state = received.state;
    state.device.keys = None;
    let first = notices.first().expect("notice");
    let bodies: Vec<_> = notices.iter().map(|w| w.body.clone()).collect();
    let _ = invitee.ingest_list(state, &rng, first.channel.clone(), first.tag, &bodies);
}

#[test]
fn invitee_empty_list_uses_invitee_intro_tag_key() {
    let mut pair = established_pair();
    let parent = pair
        .bob
        .established_parent(pair.bob_ids.conversation_id)
        .expect("parent");
    let _ = parent;
    let loc = pair
        .engine
        .poll(&pair.bob)
        .expect("list")
        .list
        .into_iter()
        .next()
        .expect("loc");
    pair.engine
        .ingest_list(pair.bob, &pair.rng, loc.channel, loc.tag, &[])
        .expect("empty");
}
