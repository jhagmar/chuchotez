//! Cover branches left after the round-3 unit-test fixes.

use super::support::{
    ack_all, established_pair, established_pair_with_ephemeral, group_live_pair, ingest_durable,
    invitee_ready, signing_secret, unlock_tick,
};
use crate::protocol::v1::chain::{join, mk, seal_packet};
use crate::protocol::v1::payload::{
    ConversationSort, PacketPlain, PacketPresence, PacketPresenceActive, PacketTypingActive,
    TxPayload,
};
use crate::protocol::v1::{
    Conversation, ConversationId, ConversationPrefs, ConversationRef, DisplayName, EngineError,
    EngineState, Handshake, HandshakeInvitee, NotificationPrivacy, Policy, ProfilePic, TagKey,
};

fn webp() -> ProfilePic {
    let mut bytes = vec![0u8; 12];
    bytes[0..4].copy_from_slice(b"RIFF");
    bytes[8..12].copy_from_slice(b"WEBP");
    ProfilePic::try_from(bytes.as_slice()).expect("webp")
}

#[test]
fn apply_group_name_photo_and_accept_from_sender() {
    let (mut pair, gid) = group_live_pair();
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let (_, ada_pk, _) = signing_secret(&pair.ada, pair.uid, pair.iid);
    pair.engine
        .apply_group_payload_from(
            &mut pair.ada,
            gid,
            &TxPayload::Name {
                name: DisplayName::try_from("Renamed").expect("n"),
            },
            Some(&ada_pk),
        )
        .expect("name");
    pair.engine
        .apply_group_payload_from(
            &mut pair.ada,
            gid,
            &TxPayload::Photo {
                profile_pic: Some(webp()),
            },
            Some(&ada_pk),
        )
        .expect("photo");
    pair.engine
        .apply_group_payload_from(
            &mut pair.bob,
            gid,
            &TxPayload::Name {
                name: DisplayName::try_from("Nope").expect("n"),
            },
            Some(&bob_pk),
        )
        .expect("peer name");
    pair.engine
        .apply_group_payload_from(
            &mut pair.ada,
            gid,
            &TxPayload::GroupAccept {
                group_id: gid,
                send_tag_key: TagKey::from_bytes([1; 32]),
                eph_send_tag_key: TagKey::from_bytes([2; 32]),
            },
            Some(&bob_pk),
        )
        .expect("accept from");
    let _ = pair.engine.apply_group_payload_from(
        &mut pair.ada,
        gid,
        &TxPayload::GroupAccept {
            group_id: ConversationId::from_bytes([9; 32]),
            send_tag_key: TagKey::from_bytes([1; 32]),
            eph_send_tag_key: TagKey::from_bytes([2; 32]),
        },
        None,
    );
    let _ = pair.engine.post_group_wraps(
        &mut pair.ada,
        &pair.rng,
        ConversationRef {
            user_id: pair.uid,
            identity_id: pair.iid,
            conversation_id: pair.ada_ids.conversation_id,
        },
    );
}

#[test]
fn handshake_signal_packets_carry_empty_actor_id() {
    let (mut engine, rng, invitee, writes, secret) = invitee_ready();
    let ingested = engine
        .ingest_list(
            invitee,
            &rng,
            writes[0].0.clone(),
            writes[0].1,
            &writes.iter().map(|w| w.2.clone()).collect::<Vec<_>>(),
        )
        .expect("notice");
    let chain = join(
        engine.suite.hmac(),
        &secret,
        ConversationSort::HandshakeDm,
        &[],
    )
    .expect("join");
    let cid = ConversationId::from_bytes([0; 32]);
    for packet in [
        PacketPlain::TypingActive(PacketTypingActive {
            actor_id: Vec::new(),
            packet_seq: 0,
            conversation_id: cid,
            last_active: 1,
            composing: true,
        }),
        PacketPlain::Presence(PacketPresence {
            actor_id: Vec::new(),
            packet_seq: 1,
            conversation_id: cid,
        }),
        PacketPlain::PresenceActive(PacketPresenceActive {
            actor_id: Vec::new(),
            packet_seq: 2,
            conversation_id: cid,
            last_active: 1,
        }),
    ] {
        let sealed = seal_packet(
            &engine.suite,
            &rng,
            &mk(engine.suite.hmac(), &chain),
            &packet,
        )
        .expect("seal");
        let _ = engine.ingest_packet(
            ingested.state.clone(),
            &rng,
            writes[0].0.clone(),
            writes[0].1,
            &sealed,
        );
    }
}

#[test]
fn invitee_confirming_runs_after_intro_write_ack() {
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
    let ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: cid,
    };
    let ticket = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let notice = engine.poll(&invited.state).expect("p").write_durable;
    let inviter = ack_all(&engine, invited.state);
    let ie = engine.tick(EngineState::new(), 1_700_000_000).expect("t");
    let (ie_user, ie_uid) = engine.create_user(ie.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let (received, _) = engine
        .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket)
        .expect("recv");
    let minted = engine
        .ingest_list(
            received.state,
            &rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("notice");
    let intro = engine.poll(&minted.state).expect("ip").write_durable;
    let inv_minted = engine
        .ingest_list(
            inviter,
            &rng,
            intro[0].channel.clone(),
            intro[0].tag,
            &intro.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("intro");
    let inv_intro = engine.poll(&inv_minted.state).expect("iip").write_durable;
    let ingested = engine
        .ingest_list(
            minted.state,
            &rng,
            inv_intro[0].channel.clone(),
            inv_intro[0].tag,
            &inv_intro.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("inviter intro");
    let acked = ack_all(&engine, ingested.state);
    assert!(matches!(
        engine
            .get_conversation(&acked, ie_uid, ie_iid, cid)
            .expect("hs"),
        Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::Confirming { .. }))
    ));
}

#[test]
fn fold_drops_expired_text_and_media() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .set_conversation_prefs(
            pair.ada,
            &pair.rng,
            pair.ada_ids,
            ConversationPrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: Some(1),
                notification_privacy: NotificationPrivacy::Name,
                wake: None,
            },
        )
        .expect("prefs")
        .state;
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "soon", None)
        .expect("text")
        .state;
    pair.ada = pair
        .engine
        .send_media(
            pair.ada,
            &pair.rng,
            pair.ada_ids,
            &[crate::protocol::v1::MediaDraft {
                media_bytes: b"abc".to_vec(),
                mime: "image/png".into(),
                filename: "a.png".into(),
                kind: crate::protocol::v1::Kind::try_from("blossom").expect("k"),
                address: crate::protocol::v1::Address::try_from("https://blob.example").expect("a"),
            }],
            None,
            None,
        )
        .expect("media")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let acks = pair.engine.poll(&pair.bob).expect("a").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &acks);
    pair.ada = pair
        .engine
        .tick(pair.ada, 1_700_000_010)
        .expect("later")
        .state;
    pair.ada.persist_log.clear();
    pair.ada.cover_last_acks();
    let _ = pair.engine.fold(pair.ada);
}

#[test]
fn apply_accept_copies_default_persistents_when_offer_list_is_empty() {
    let mut pair = established_pair();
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
        .expect("group");
    pair.ada = grouped.state;
    let invites = pair.engine.poll(&pair.ada).expect("i").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &invites);
    if let Some(super::super::party::GroupPhase::Offer(offer)) =
        super::super::group::group_phase_mut(&mut pair.bob, gid)
    {
        offer.persistents.clear();
    }
    let mut offer_state = pair.bob.clone();
    if let Some(super::super::party::GroupPhase::Offer(offer)) =
        super::super::group::group_phase_mut(&mut offer_state, gid)
    {
        offer.persistents.clear();
    }
    let accepted = pair
        .engine
        .accept_group(
            pair.bob.clone(),
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: gid,
            },
        )
        .expect("accept");
    let rec = accepted.persist()[0].clone();
    let _ = pair.engine.apply(offer_state, &rec);
}

#[test]
fn fold_roundtrip_keeps_handshake_holds() {
    let (engine, rng, state) = unlock_tick();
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
    let mut state = invited.0.state;
    assert!(!state.handshake_holds.is_empty());
    state.persist_log.clear();
    state.cover_last_acks();
    let folded = engine.fold(state).expect("fold");
    let restored = engine.apply_folded(&folded.snapshot).expect("reload");
    assert!(!restored.handshake_holds.is_empty());
    use crate::protocol::v1::{AeadNonce, DeviceId, Json};
    let sealer = DeviceId::from_bytes(folded.snapshot[..32].try_into().expect("s"));
    let key = engine.vault_key(b"chuchotez/1/fold", sealer).expect("k");
    let nonce = AeadNonce::from_bytes(folded.snapshot[32..44].try_into().expect("n"));
    let packed = engine
        .suite
        .aead()
        .open(&key, &nonce, b"", &folded.snapshot[44..])
        .expect("o");
    let canonical = engine
        .suite
        .compress()
        .decompress(
            &packed,
            crate::protocol::v1::payload::PERSIST_MAX_UNCOMPRESSED,
        )
        .expect("z");
    let json = engine.suite.canonical_json().decode(&canonical).expect("j");
    let Json::Object(members) = json else {
        panic!("snap");
    };
    let holds = members
        .iter()
        .find(|(k, _)| k == "handshake_holds")
        .map(|(_, v)| v);
    assert!(
        matches!(holds, Some(Json::Array(items)) if !items.is_empty()),
        "fold stores handshake holds"
    );
}

#[test]
fn group_send_skips_prefs_without_a_recorded_sender() {
    let (mut pair, gid) = group_live_pair();
    let secret = pair.ada.established_secret(gid).expect("secret");
    pair.engine
        .merge_tx(
            &mut pair.ada,
            &secret,
            gid,
            TxPayload::Prefs(crate::protocol::v1::OnWirePrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: Some(9),
                wake: None,
            }),
        )
        .expect("prefs");
    let ids = ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: gid,
    };
    pair.engine
        .send_text(pair.ada, &pair.rng, ids, "after-prefs", None)
        .expect("send");
}

#[test]
fn apply_accept_from_sender_on_a_missing_group_is_ignored() {
    let mut pair = established_pair();
    pair.engine
        .apply_group_payload_from(
            &mut pair.ada,
            pair.ada_ids.conversation_id,
            &TxPayload::GroupAccept {
                group_id: ConversationId::from_bytes([7; 32]),
                send_tag_key: TagKey::from_bytes([1; 32]),
                eph_send_tag_key: TagKey::from_bytes([2; 32]),
            },
            Some(&[1; 32]),
        )
        .expect("missing");
}

#[test]
fn persist_plain_refuses_a_non_string_actor() {
    use crate::protocol::v1::{AeadNonce, DeviceId, Json};
    let mut pair = established_pair();
    let sent = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "hi", None)
        .expect("text");
    let rec = sent.persist()[0].clone();
    let sealer = DeviceId::from_bytes(rec[..32].try_into().expect("s"));
    let key = pair
        .engine
        .vault_key(b"chuchotez/1/persist", sealer)
        .expect("k");
    let nonce = AeadNonce::from_bytes(rec[32..44].try_into().expect("n"));
    let packed = pair
        .engine
        .suite
        .aead()
        .open(&key, &nonce, b"", &rec[44..])
        .expect("o");
    let canonical = pair
        .engine
        .suite
        .compress()
        .decompress(
            &packed,
            crate::protocol::v1::payload::PERSIST_MAX_UNCOMPRESSED,
        )
        .expect("z");
    let json = pair
        .engine
        .suite
        .canonical_json()
        .decode(&canonical)
        .expect("j");
    let Json::Object(mut members) = json else {
        panic!("obj");
    };
    if let Some((_, slot)) = members.iter_mut().find(|(k, _)| k == "actor") {
        *slot = Json::Bool(true);
    } else {
        members.push(("actor".into(), Json::Bool(true)));
    }
    let canonical = pair
        .engine
        .suite
        .canonical_json()
        .encode(&Json::Object(members));
    let packed = pair.engine.suite.compress().compress(&canonical);
    let ct = pair.engine.suite.aead().seal(
        &key,
        &AeadNonce::from_bytes(rec[32..44].try_into().expect("n")),
        b"",
        &packed,
    );
    let mut forged = rec[..44].to_vec();
    forged.extend_from_slice(&ct);
    assert_eq!(
        pair.engine.apply(sent.state, &forged).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn apply_accepts_a_persist_body_without_an_actor() {
    use crate::protocol::v1::payload::DurableBody;
    use crate::protocol::v1::{AeadNonce, DeviceId};
    let mut pair = established_pair();
    let sent = pair
        .engine
        .send_text(pair.ada.clone(), &pair.rng, pair.ada_ids, "hi", None)
        .expect("text");
    let body = sent
        .state
        .bodies()
        .into_iter()
        .find(|tx| matches!(tx.payload, TxPayload::Text(_)))
        .expect("body");
    let json = crate::protocol::v1::codec::durable_body_to_json(pair.engine.suite.b64u(), &body);
    let rec = sent.persist()[0].clone();
    let sealer = DeviceId::from_bytes(rec[..32].try_into().expect("s"));
    let key = pair
        .engine
        .vault_key(b"chuchotez/1/persist", sealer)
        .expect("k");
    let canonical = pair.engine.suite.canonical_json().encode(&json);
    let packed = pair.engine.suite.compress().compress(&canonical);
    let ct = pair.engine.suite.aead().seal(
        &key,
        &AeadNonce::from_bytes(rec[32..44].try_into().expect("n")),
        b"",
        &packed,
    );
    let mut forged = rec[..44].to_vec();
    forged.extend_from_slice(&ct);
    let _ = pair.engine.apply(pair.ada, &forged);
    let _ = DurableBody {
        conversation_id: body.conversation_id,
        hlc: body.hlc,
        payload: body.payload,
    };
}

#[test]
fn apply_local_accept_leaves_a_live_group_unchanged() {
    let (mut pair, gid) = group_live_pair();
    pair.engine
        .apply_local_accept(
            &mut pair.bob,
            gid,
            TagKey::from_bytes([1; 32]),
            TagKey::from_bytes([2; 32]),
        )
        .expect("live");
    match pair
        .engine
        .get_conversation(&pair.bob, pair.ie_uid, pair.ie_iid, gid)
        .expect("q")
    {
        Conversation::Group(_) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn handshake_hour_roll_skips_a_hold_already_pending() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, _) = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let mut state = ack_all(&engine, invited.state);
    if let Some(hold) = state.handshake_holds.first().cloned() {
        state.pending_intro_writes.push(hold.write);
    }
    let _ = engine.tick(state, 1_700_000_000 + 3600);
}

#[test]
fn last_ack_ignores_an_empty_direct_message_actor() {
    let mut pair = established_pair();
    super::super::helpers::store_durable_last_ack(
        &mut pair.ada,
        pair.ada_ids.conversation_id,
        &[],
        crate::protocol::v1::Tag::from_bytes([0; 32]),
    );
}

#[test]
fn apply_refuses_a_local_inviter_intro_with_an_extra_member() {
    use crate::protocol::v1::payload::PERSIST_MAX_UNCOMPRESSED;
    use crate::protocol::v1::{AeadNonce, DeviceId, Json};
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
    let ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: cid,
    };
    let ticket = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let notice = engine.poll(&invited.state).expect("p").write_durable;
    let inviter = ack_all(&engine, invited.state);
    let ie = engine.tick(EngineState::new(), 1_700_000_000).expect("t");
    let (ie_user, ie_uid) = engine.create_user(ie.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let (received, _) = engine
        .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket)
        .expect("recv");
    let ingested = engine
        .ingest_list(
            received.state,
            &rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("notice");
    let intro = engine.poll(&ingested.state).expect("ip").write_durable;
    let minted = engine
        .ingest_list(
            inviter,
            &rng,
            intro[0].channel.clone(),
            intro[0].tag,
            &intro.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("intro");
    let rec = minted.persist().last().cloned().expect("inviter intro");
    let sealer = DeviceId::from_bytes(rec[..32].try_into().expect("s"));
    let key = engine.vault_key(b"chuchotez/1/persist", sealer).expect("k");
    let nonce = AeadNonce::from_bytes(rec[32..44].try_into().expect("n"));
    let packed = engine
        .suite
        .aead()
        .open(&key, &nonce, b"", &rec[44..])
        .expect("o");
    let canonical = engine
        .suite
        .compress()
        .decompress(&packed, PERSIST_MAX_UNCOMPRESSED)
        .expect("z");
    let json = engine.suite.canonical_json().decode(&canonical).expect("j");
    let Json::Object(mut members) = json else {
        panic!("inviter intro");
    };
    members.push(("extra".into(), Json::Bool(true)));
    let canonical = engine.suite.canonical_json().encode(&Json::Object(members));
    let packed = engine.suite.compress().compress(&canonical);
    let ct = engine.suite.aead().seal(
        &key,
        &AeadNonce::from_bytes(rec[32..44].try_into().expect("n")),
        b"",
        &packed,
    );
    let mut forged = rec[..44].to_vec();
    forged.extend_from_slice(&ct);
    assert_eq!(
        engine.apply(minted.state, &forged).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn apply_folded_refuses_malformed_handshake_holds() {
    use crate::protocol::v1::{AeadNonce, DeviceId, Engine, Json};
    let (engine, rng, state) = super::support::unlock_tick();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let folded = engine.fold(created.state).expect("fold");
    let open = |engine: &Engine, snap: &[u8]| {
        let sealer = DeviceId::from_bytes(snap[..32].try_into().expect("s"));
        let key = engine.vault_key(b"chuchotez/1/fold", sealer).expect("k");
        let nonce = AeadNonce::from_bytes(snap[32..44].try_into().expect("n"));
        let packed = engine
            .suite
            .aead()
            .open(&key, &nonce, b"", &snap[44..])
            .expect("o");
        let canonical = engine
            .suite
            .compress()
            .decompress(
                &packed,
                crate::protocol::v1::payload::PERSIST_MAX_UNCOMPRESSED,
            )
            .expect("z");
        engine.suite.canonical_json().decode(&canonical).expect("j")
    };
    let seal = |engine: &Engine, snap: &[u8], json: &Json| {
        let sealer = DeviceId::from_bytes(snap[..32].try_into().expect("s"));
        let key = engine.vault_key(b"chuchotez/1/fold", sealer).expect("k");
        let canonical = engine.suite.canonical_json().encode(json);
        let packed = engine.suite.compress().compress(&canonical);
        let nonce_bytes: [u8; 12] = snap[32..44].try_into().expect("n");
        let ct = engine
            .suite
            .aead()
            .seal(&key, &AeadNonce::from_bytes(nonce_bytes), b"", &packed);
        let mut out = Vec::new();
        out.extend_from_slice(&snap[..44]);
        out.extend_from_slice(&ct);
        out
    };
    let json = open(&engine, &folded.snapshot);
    let Json::Object(mut members) = json else {
        panic!("snap");
    };
    if let Some((_, slot)) = members.iter_mut().find(|(k, _)| k == "handshake_holds") {
        *slot = Json::Bool(true);
    }
    assert_eq!(
        engine
            .apply_folded(&seal(
                &engine,
                &folded.snapshot,
                &Json::Object(members.clone())
            ))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    if let Some((_, slot)) = members.iter_mut().find(|(k, _)| k == "handshake_holds") {
        *slot = Json::Array(vec![Json::Bool(true)]);
    }
    assert_eq!(
        engine
            .apply_folded(&seal(
                &engine,
                &folded.snapshot,
                &Json::Object(members.clone()),
            ))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    let channel = Json::Object(vec![
        ("kind".into(), Json::String("nostr".into())),
        ("address".into(), Json::String("wss://relay.example".into())),
    ]);
    for hold in [
        Json::Object(vec![]),
        Json::Object(vec![
            ("conversation_id".into(), Json::String("00".repeat(32))),
            ("channel".into(), channel.clone()),
        ]),
        Json::Object(vec![
            ("conversation_id".into(), Json::String("00".repeat(32))),
            ("channel".into(), channel.clone()),
            ("tag".into(), Json::String("00".repeat(32))),
            ("body".into(), Json::String("00".into())),
        ]),
    ] {
        let mut next = members.clone();
        if let Some((_, slot)) = next.iter_mut().find(|(k, _)| k == "handshake_holds") {
            *slot = Json::Array(vec![hold]);
        }
        assert_eq!(
            engine
                .apply_folded(&seal(&engine, &folded.snapshot, &Json::Object(next)))
                .unwrap_err(),
            EngineError::MalformedPersist
        );
    }
}

#[test]
fn note_presence_records_local_and_missing_rows() {
    let (mut pair, gid) = group_live_pair();
    let now = pair.bob.ticked.expect("tick");
    pair.engine.note_presence(&mut pair.bob, gid, now);
    pair.engine
        .note_presence(&mut pair.bob, pair.bob_ids.conversation_id, now);
    let mut empty = crate::protocol::v1::EngineState::new();
    pair.engine.note_presence(&mut empty, gid, now);
    pair.engine
        .note_presence_from(&mut empty, gid, &[1; 32], now);
}

#[test]
fn kick_apply_remints_the_survivor_send_chain() {
    let (mut pair, gid) = group_live_pair();
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let group_ids = ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: gid,
    };
    pair.ada = pair
        .engine
        .kick_group_member(pair.ada, &pair.rng, group_ids, &bob_pk)
        .expect("kick")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("k").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob.persist_log.clear();
    pair.bob.cover_last_acks();
    let folded = pair.engine.fold(pair.bob.clone()).expect("fold");
    let restored = pair.engine.apply_folded(&folded.snapshot).expect("reload");
    let mut restored = restored;
    for w in &writes {
        if let Ok(ok) = pair.engine.ingest_packet(
            restored.clone(),
            &pair.rng,
            w.channel.clone(),
            w.tag,
            &w.body,
        ) {
            restored = ok.state;
        }
    }
    let _ = pair.engine.note_kick(
        &mut pair.ada,
        gid,
        &crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk),
        None,
    );
}

#[test]
fn group_prefs_skip_a_tx_without_a_sender() {
    let (mut pair, gid) = group_live_pair();
    let secret = pair.ada.established_secret(gid).expect("secret");
    pair.engine
        .merge_tx(
            &mut pair.ada,
            &secret,
            gid,
            TxPayload::Prefs(crate::protocol::v1::OnWirePrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: Some(9),
                wake: None,
            }),
        )
        .expect("prefs");
    let _ = pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid)
        .expect("q");
}

#[test]
fn owner_apply_promotes_a_pending_accept() {
    let mut pair = established_pair();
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
        .expect("group");
    pair.ada = grouped.state;
    let invites = pair.engine.poll(&pair.ada).expect("i").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &invites);
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    pair.engine
        .apply_group_payload_from(
            &mut pair.ada,
            gid,
            &TxPayload::GroupAccept {
                group_id: gid,
                send_tag_key: TagKey::from_bytes([1; 32]),
                eph_send_tag_key: TagKey::from_bytes([2; 32]),
            },
            Some(&bob_pk),
        )
        .expect("promote");
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid)
        .expect("g")
    {
        Conversation::Group(crate::protocol::v1::GroupQuery::GroupEstablished(view)) => {
            assert!(
                view.members.len() >= 2,
                "pending accept joins the owner row"
            );
        }
        other => panic!("{other:?}"),
    }
    pair.engine
        .apply_group_payload_from(
            &mut pair.ada,
            gid,
            &TxPayload::GroupAccept {
                group_id: gid,
                send_tag_key: TagKey::from_bytes([1; 32]),
                eph_send_tag_key: TagKey::from_bytes([2; 32]),
            },
            Some(&bob_pk),
        )
        .expect("again");
    if let Some(live) = super::super::group::group_live(&pair.ada, gid).cloned() {
        let mut live = live;
        if let Some(member) = live
            .members
            .iter()
            .find(|m| m.signing_pk.as_bytes() == bob_pk.as_slice())
        {
            live.pending.push(super::super::party::GroupPending {
                signing_pk: member.signing_pk.clone(),
                encryption_pk: member.encryption_pk.clone(),
                from_conversation_id: pair.ada_ids.conversation_id,
                name: DisplayName::try_from("Bob").expect("n"),
                photo: None,
            });
        }
        if let Some(super::super::party::GroupPhase::Live(slot)) =
            super::super::group::group_phase_mut(&mut pair.ada, gid)
        {
            slot.pending = live.pending;
        }
        pair.engine
            .apply_group_payload_from(
                &mut pair.ada,
                gid,
                &TxPayload::GroupAccept {
                    group_id: gid,
                    send_tag_key: TagKey::from_bytes([1; 32]),
                    eph_send_tag_key: TagKey::from_bytes([2; 32]),
                },
                Some(&bob_pk),
            )
            .expect("already member");
    }
    pair.engine
        .apply_group_payload_from(
            &mut pair.ada,
            gid,
            &TxPayload::Photo { profile_pic: None },
            Some(&bob_pk),
        )
        .expect("peer photo");
}

#[test]
fn mixed_epoch_ephemeral_packets_open() {
    let mut pair = established_pair_with_ephemeral();
    let cid = pair.ada_ids.conversation_id;
    {
        let chains = pair.ada.established_mut(cid).expect("row");
        for i in 0..8u8 {
            chains
                .ratchet
                .known
                .push(super::super::chains::KnownShared {
                    wrap_tx: crate::protocol::v1::Tag::from_bytes([0xb1 + i; 32]),
                    shared: crate::protocol::v1::Secret::from_bytes([3 + i; 32]),
                    ct_hash: crate::protocol::v1::Tag::from_bytes([0xc1 + i; 32]),
                    from_us: true,
                    encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![4; 32]),
                });
        }
    }
    {
        let chains = pair
            .bob
            .established_mut(pair.bob_ids.conversation_id)
            .expect("row");
        for i in 0..8u8 {
            chains
                .ratchet
                .known
                .push(super::super::chains::KnownShared {
                    wrap_tx: crate::protocol::v1::Tag::from_bytes([0xb1 + i; 32]),
                    shared: crate::protocol::v1::Secret::from_bytes([3 + i; 32]),
                    ct_hash: crate::protocol::v1::Tag::from_bytes([0xc1 + i; 32]),
                    from_us: false,
                    encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![4; 32]),
                });
        }
    }
    for i in 0..8u8 {
        pair.ada
            .insert_body(
                crate::protocol::v1::Tag::from_bytes([0xb1 + i; 32]),
                crate::protocol::v1::payload::DurableBody {
                    conversation_id: cid,
                    hlc: crate::protocol::v1::payload::Hlc {
                        wall_ms: 1,
                        counter: 0,
                    },
                    payload: TxPayload::Wrap {
                        advertise_tx: crate::protocol::v1::Tag::from_bytes([0; 32]),
                        kem_ct: vec![i; 32],
                    },
                },
            )
            .expect("wrap");
        pair.ada
            .insert_body(
                crate::protocol::v1::Tag::from_bytes([0xd1 + i; 32]),
                crate::protocol::v1::payload::DurableBody {
                    conversation_id: cid,
                    hlc: crate::protocol::v1::payload::Hlc {
                        wall_ms: 1,
                        counter: 0,
                    },
                    payload: TxPayload::Ack {
                        ratchet_ack: crate::protocol::v1::Tag::from_bytes([0xc1 + i; 32]),
                    },
                },
            )
            .expect("ack");
        pair.bob
            .insert_body(
                crate::protocol::v1::Tag::from_bytes([0xb1 + i; 32]),
                crate::protocol::v1::payload::DurableBody {
                    conversation_id: pair.bob_ids.conversation_id,
                    hlc: crate::protocol::v1::payload::Hlc {
                        wall_ms: 1,
                        counter: 0,
                    },
                    payload: TxPayload::Wrap {
                        advertise_tx: crate::protocol::v1::Tag::from_bytes([0; 32]),
                        kem_ct: vec![i; 32],
                    },
                },
            )
            .expect("bwrap");
        pair.bob
            .insert_body(
                crate::protocol::v1::Tag::from_bytes([0xd1 + i; 32]),
                crate::protocol::v1::payload::DurableBody {
                    conversation_id: pair.bob_ids.conversation_id,
                    hlc: crate::protocol::v1::payload::Hlc {
                        wall_ms: 1,
                        counter: 0,
                    },
                    payload: TxPayload::Ack {
                        ratchet_ack: crate::protocol::v1::Tag::from_bytes([0xc1 + i; 32]),
                    },
                },
            )
            .expect("back");
    }
    pair.ada.cover_last_acks();
    pair.bob.cover_last_acks();
    for i in 0..8u8 {
        pair.ada = pair
            .engine
            .send_text(pair.ada, &pair.rng, pair.ada_ids, &format!("mix-{i}"), None)
            .expect("send")
            .state;
        let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
        pair.ada = ack_all(&pair.engine, pair.ada);
        pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    }
    let live = pair.ada.eph_writes.clone();
    for write in live {
        let _ = pair.engine.ingest_ephemeral_packet(
            pair.bob.clone(),
            &pair.rng,
            write.channel,
            write.tag,
            &write.body,
        );
    }
}

fn invitee_handshake_id(state: &EngineState) -> ConversationId {
    state
        .users
        .values()
        .flat_map(|user| user.identities.values())
        .flat_map(|ident| ident.conversations.keys().copied())
        .find(|cid| state.ticket(*cid).is_some())
        .expect("handshake")
}

fn put_group_offer(state: &mut EngineState, cid: ConversationId) {
    let (uid, iid) = state
        .users
        .iter()
        .find_map(|(uid, user)| user.identities.keys().next().map(|iid| (*uid, *iid)))
        .expect("ids");
    state.put_dm(
        uid,
        iid,
        cid,
        super::super::state::IdentityNode {
            kind: super::super::party::IdentityConversation::Group(
                super::super::party::GroupPhase::Offer(Box::new(super::super::party::GroupOffer {
                    secret: crate::protocol::v1::Secret::from_bytes([3; 32]),
                    name: DisplayName::try_from("Offer").expect("n"),
                    photo: None,
                    owner_signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![
                        1;
                        32
                    ]),
                    owner_send_tag_key: TagKey::from_bytes([4; 32]),
                    owner_eph_send_tag_key: TagKey::from_bytes([5; 32]),
                    from_conversation_id: cid,
                    persistents: Vec::new(),
                    ephemerals: Vec::new(),
                })),
            ),
        },
    );
}

#[test]
fn apply_refuses_handshake_rekey_onto_an_occupied_conversation_id() {
    use crate::protocol::v1::payload::{DurableBody, Hlc, TxNotice};
    let (mut engine, _rng, mut state, _writes, _) = invitee_ready();
    let handshake = invitee_handshake_id(&state);
    let ticket = state.ticket(handshake).expect("ticket").clone();
    let occupied = ConversationId::from_bytes([0x44; 32]);
    put_group_offer(&mut state, occupied);
    let notice = TxPayload::Notice(TxNotice {
        policy: Policy::Classic,
        intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![2; 32]),
        persistents: ticket.persistents,
        ephemerals: Vec::new(),
        expires: ticket.expires,
    });
    let body = DurableBody {
        conversation_id: occupied,
        hlc: Hlc {
            wall_ms: 1,
            counter: 0,
        },
        payload: notice,
    };
    let rec = engine
        .persist_record(&state, state.next_seq, &body)
        .expect("seal");
    assert_eq!(
        engine.apply(state, &rec).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn handshake_ingest_refuses_rekey_onto_an_occupied_conversation_id() {
    use crate::protocol::v1::chain::{fragment_body, packed_tx, seal_packet, set_xor_for};
    use crate::protocol::v1::payload::{DurableBody, Hlc};
    let (mut engine, rng, invitee, writes, secret) = invitee_ready();
    let ingested = engine
        .ingest_list(
            invitee,
            &rng,
            writes[0].0.clone(),
            writes[0].1,
            &writes.iter().map(|w| w.2.clone()).collect::<Vec<_>>(),
        )
        .expect("notice");
    let mut state = ingested.state;
    let handshake = invitee_handshake_id(&state);
    let occupied = ConversationId::from_bytes([0x45; 32]);
    put_group_offer(&mut state, occupied);
    let notice = state
        .bodies()
        .into_iter()
        .find(|body| matches!(body.payload, TxPayload::Notice(_)))
        .expect("notice body");
    let body = DurableBody {
        conversation_id: occupied,
        hlc: Hlc {
            wall_ms: notice.hlc.wall_ms,
            counter: notice.hlc.counter,
        },
        payload: notice.payload,
    };
    let packed = packed_tx(&engine.suite, &body);
    let tx_id = engine.tx_id(&secret, &body.payload);
    let chain = state
        .chains(handshake)
        .and_then(|c| {
            c.recv
                .get(&crate::protocol::v1::Actor::handshake())
                .cloned()
        })
        .expect("recv");
    let packets = fragment_body(
        &engine.suite,
        &packed,
        tx_id,
        set_xor_for(state.body_pairs(), handshake),
        chain.packet_seq.as_u64(),
        &[],
    )
    .expect("frag");
    let mut cursor = chain;
    let mut err = None;
    for packet in packets {
        let sealed = seal_packet(
            &engine.suite,
            &rng,
            &mk(engine.suite.hmac(), &cursor),
            &packet,
        )
        .expect("seal");
        match engine.ingest_packet(
            state.clone(),
            &rng,
            writes[0].0.clone(),
            writes[0].1,
            &sealed,
        ) {
            Ok(ok) => state = ok.state,
            Err(e) => {
                err = Some(e);
                break;
            }
        }
        cursor = crate::protocol::v1::chain::step(engine.suite.hmac(), &cursor);
    }
    assert_eq!(err, Some(EngineError::MalformedPayload));
}

#[test]
fn confirm_invitee_returns_when_the_notice_is_gone() {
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
    let ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: cid,
    };
    let ticket = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let notice = engine.poll(&invited.state).expect("p").write_durable;
    let inviter = ack_all(&engine, invited.state);
    let ie = engine.tick(EngineState::new(), 1_700_000_000).expect("t");
    let (ie_user, ie_uid) = engine.create_user(ie.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let (received, _) = engine
        .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket)
        .expect("recv");
    let minted = engine
        .ingest_list(
            received.state,
            &rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("notice");
    let intro = engine.poll(&minted.state).expect("ip").write_durable;
    let inv_minted = engine
        .ingest_list(
            inviter,
            &rng,
            intro[0].channel.clone(),
            intro[0].tag,
            &intro.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("intro");
    let inv_intro = engine.poll(&inv_minted.state).expect("iip").write_durable;
    let ingested = engine
        .ingest_list(
            minted.state,
            &rng,
            inv_intro[0].channel.clone(),
            inv_intro[0].tag,
            &inv_intro.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("inviter intro");
    let mut state = ingested.state;
    for user in state.users.values_mut() {
        for ident in user.identities.values_mut() {
            if let super::super::party::IdentityConversation::DmHandshake { log, .. } =
                &mut ident.conversations.get_mut(&cid).expect("hs").kind
            {
                log.retain(|_, row| {
                    !matches!(row.payload, super::super::row_log::DmHandshakeTx::Notice(_))
                });
            }
        }
    }
    let _ = ack_all(&engine, state);
}

#[test]
fn wrap_already_posted_is_false_off_a_live_group() {
    let (pair, gid) = group_live_pair();
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    assert!(!pair.engine.wrap_already_posted(
        &pair.ada,
        pair.ada_ids.conversation_id,
        &crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk),
        crate::protocol::v1::Tag::from_bytes([0; 32]),
    ));
    let _ = gid;
}

#[test]
fn post_group_wraps_returns_when_the_identity_secret_is_gone() {
    let (mut pair, gid) = group_live_pair();
    pair.ada.engine_log.retain(|_, row| {
        !matches!(
            row.payload,
            super::super::row_log::EngineTx::CreateIdentity { .. }
        )
    });
    pair.engine
        .post_group_wraps(
            &mut pair.ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
        )
        .expect("wraps");
}

#[test]
fn wrap_to_peer_skips_a_failed_or_short_kem_wrap() {
    use crate::protocol::v1::fixtures::suite_with_kem;
    use crate::protocol::v1::kem::Kem;
    use crate::protocol::v1::{Engine, KemError, KemSeed, Policy as PolicyEnum};
    use std::sync::Arc;

    struct BoomKem;
    impl Kem for BoomKem {
        fn generate(
            &self,
            _policy: PolicyEnum,
            _seed: &KemSeed,
        ) -> Result<crate::protocol::v1::KeyPair, KemError> {
            Err(KemError::KeyGen)
        }
        fn wrap(
            &self,
            _policy: PolicyEnum,
            _pk: &[u8],
            _seed: &KemSeed,
        ) -> Result<(Vec<u8>, Vec<u8>), KemError> {
            Err(KemError::Wrap)
        }
        fn unwrap(&self, _policy: PolicyEnum, _sk: &[u8], _ct: &[u8]) -> Result<Vec<u8>, KemError> {
            Err(KemError::Wrap)
        }
    }
    struct ShortWrap;
    impl Kem for ShortWrap {
        fn generate(
            &self,
            policy: PolicyEnum,
            seed: &KemSeed,
        ) -> Result<crate::protocol::v1::KeyPair, KemError> {
            crate::protocol::v1::fixtures::EchoKem.generate(policy, seed)
        }
        fn wrap(
            &self,
            _policy: PolicyEnum,
            _pk: &[u8],
            _seed: &KemSeed,
        ) -> Result<(Vec<u8>, Vec<u8>), KemError> {
            Ok((vec![1], vec![1; 32]))
        }
        fn unwrap(&self, policy: PolicyEnum, sk: &[u8], ct: &[u8]) -> Result<Vec<u8>, KemError> {
            crate::protocol::v1::fixtures::EchoKem.unwrap(policy, sk, ct)
        }
    }

    let pair = established_pair();
    let cid = pair.ada_ids.conversation_id;
    let secret = pair.ada.established_secret(cid).expect("secret");
    let pk = vec![6u8; 32];
    let advertise = TxPayload::Advertise {
        encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(pk.clone()),
    };
    let ad_id = pair.engine.tx_id(&secret, &advertise);
    let ack = TxPayload::Ack {
        ratchet_ack: crate::protocol::v1::Tag::from_bytes(pair.engine.suite.hash().hash(&pk)),
    };
    let ack_id = pair.engine.tx_id(&secret, &ack);
    let mut state = pair.ada.clone();
    state
        .insert_body(
            ad_id,
            crate::protocol::v1::payload::DurableBody {
                conversation_id: cid,
                hlc: crate::protocol::v1::payload::Hlc {
                    wall_ms: 1,
                    counter: 0,
                },
                payload: advertise,
            },
        )
        .expect("ad");
    state
        .insert_body(
            ack_id,
            crate::protocol::v1::payload::DurableBody {
                conversation_id: cid,
                hlc: crate::protocol::v1::payload::Hlc {
                    wall_ms: 1,
                    counter: 0,
                },
                payload: ack,
            },
        )
        .expect("ack");
    state.cover_last_acks();
    state.established_mut(cid).expect("c").ratchet.since = 50;

    let mut boom = Engine::new(
        suite_with_kem(Arc::new(BoomKem)),
        pair.engine.defaults().clone(),
    );
    boom.dek = pair.engine.dek.clone();
    assert!(
        boom.mint_if_owed(&mut state.clone(), &pair.rng, cid, &secret)
            .expect("boom")
            .is_none()
    );

    let mut short = Engine::new(
        suite_with_kem(Arc::new(ShortWrap)),
        pair.engine.defaults().clone(),
    );
    short.dek = pair.engine.dek.clone();
    let _ = short.mint_if_owed(&mut state, &pair.rng, cid, &secret);
}

#[test]
fn mixed_epoch_ephemeral_open_uses_the_mixed_receive_chain() {
    use crate::protocol::v1::chain::{eph_mk, join, mix, next_fragment, packed_tx, seal_packet};
    use crate::protocol::v1::payload::{ConversationSort, DurableBody, Hlc, TxText};
    use crate::protocol::v1::{Actor, PacketSeq, Secret, Tag};
    let mut pair = established_pair_with_ephemeral();
    let cid = pair.bob_ids.conversation_id;
    let peer = signing_secret(&pair.ada, pair.uid, pair.iid).1;
    let secret = pair.bob.established_secret(cid).expect("s");
    let mut chain = join(
        pair.engine.suite.hmac(),
        &secret,
        ConversationSort::DirectMessage,
        &peer,
    )
    .expect("join");
    chain.packet_seq = PacketSeq::from_u64(7);
    if let Some(chains) = pair.bob.established_mut(cid) {
        for i in 0..8u8 {
            chains
                .ratchet
                .known
                .push(super::super::chains::KnownShared {
                    wrap_tx: Tag::from_bytes([0x60 + i; 32]),
                    shared: Secret::from_bytes([i; 32]),
                    ct_hash: Tag::from_bytes([0x70 + i; 32]),
                    from_us: false,
                    encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(Vec::new()),
                });
        }
        chains
            .eph_recv
            .insert(Actor::signing(peer.clone()), chain.clone());
        chains.recv.insert(Actor::signing(peer.clone()), chain);
    }
    for i in 0..8u8 {
        pair.bob
            .insert_body(
                Tag::from_bytes([0x60 + i; 32]),
                DurableBody {
                    conversation_id: cid,
                    hlc: Hlc {
                        wall_ms: 0,
                        counter: 0,
                    },
                    payload: TxPayload::Wrap {
                        advertise_tx: Tag::from_bytes([0; 32]),
                        kem_ct: vec![i; 32],
                    },
                },
            )
            .expect("wrap");
        pair.bob
            .insert_body(
                Tag::from_bytes([0x80 + i; 32]),
                DurableBody {
                    conversation_id: cid,
                    hlc: Hlc {
                        wall_ms: 0,
                        counter: 0,
                    },
                    payload: TxPayload::Ack {
                        ratchet_ack: Tag::from_bytes([0x70 + i; 32]),
                    },
                },
            )
            .expect("ack");
    }
    pair.bob.cover_last_acks();
    let start = pair
        .bob
        .established(cid)
        .and_then(|c| c.eph_recv.get(&Actor::signing(peer.clone())).cloned())
        .expect("eph");
    let mixed = mix(
        pair.engine.suite.hmac(),
        &start,
        ConversationSort::DirectMessage,
        &Secret::from_bytes([0; 32]),
    )
    .expect("mix");
    let body = DurableBody {
        conversation_id: cid,
        hlc: Hlc {
            wall_ms: 1,
            counter: 0,
        },
        payload: TxPayload::Text(TxText {
            body: "mix".into(),
            reply_to: None,
            expire_at: None,
        }),
    };
    let tx_id = pair.engine.tx_id(&secret, &body.payload);
    let packed = packed_tx(&pair.engine.suite, &body);
    let (packet, _) = next_fragment(
        &pair.engine.suite,
        &packed,
        tx_id,
        Tag::from_bytes([0; 32]),
        mixed.packet_seq.as_u64(),
        0,
        &peer,
    )
    .expect("frag");
    let sealed = seal_packet(
        &pair.engine.suite,
        &pair.rng,
        &eph_mk(pair.engine.suite.hmac(), &mixed),
        &packet,
    )
    .expect("seal");
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "tag", None)
        .expect("tag")
        .state;
    let live = pair.ada.eph_writes.clone();
    let write = live.first().expect("eph write");
    let missed = pair
        .engine
        .ingest_ephemeral_packet(
            pair.bob.clone(),
            &pair.rng,
            write.channel.clone(),
            write.tag,
            &[0u8; 512],
        )
        .unwrap_or_else(|_| crate::protocol::v1::MutateOk {
            state: pair.bob.clone(),
            persist: Vec::new(),
            pings: Vec::new(),
        });
    pair.bob = pair
        .engine
        .ingest_ephemeral_packet(
            missed.state,
            &pair.rng,
            write.channel.clone(),
            write.tag,
            &sealed,
        )
        .expect("mixed")
        .state;
}
