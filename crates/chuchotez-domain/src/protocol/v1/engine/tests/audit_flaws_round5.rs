//! Proofs for protocol and engine flaws found in the fifth audit.

use super::support::{
    ack_all, confirming_pair, established_pair, established_pair_with_ephemeral, group_live_pair,
    ingest_durable, invitee_ready, signing_secret, sync_after_user, unlock_tick,
};
use crate::protocol::v1::chain::{join, mk, packed_tx, seal_packet, set_xor_for};
use crate::protocol::v1::payload::{
    ConversationSort, DurableBody, Hlc, PacketPlain, PacketPresenceActive, PacketTypingActive,
    TxNotice, TxPayload,
};
use crate::protocol::v1::{
    Address, AeadNonce, Conversation, ConversationRef, DeviceId, DurableChannel, EngineError,
    EngineState, FailedReason, GroupQuery, Handshake, HandshakeInvitee, IdentityId, Json, Kind,
    Policy, Secret, Tag, UnlockSecret, UserId,
};

fn open_persist(engine: &crate::protocol::v1::Engine, rec: &[u8]) -> Json {
    let sealer = DeviceId::from_bytes(rec[..32].try_into().expect("sealer"));
    let key = engine
        .vault_key(b"chuchotez/1/persist", sealer)
        .expect("key");
    let nonce = AeadNonce::from_bytes(rec[32..44].try_into().expect("nonce"));
    let packed = engine
        .suite
        .aead()
        .open(&key, &nonce, b"", &rec[44..])
        .expect("open");
    let canonical = engine
        .suite
        .compress()
        .decompress(&packed, crate::protocol::v1::PERSIST_MAX_UNCOMPRESSED)
        .expect("z");
    engine.suite.canonical_json().decode(&canonical).expect("j")
}

fn actor_bytes(engine: &crate::protocol::v1::Engine, json: &Json) -> Vec<u8> {
    let Json::Object(members) = json else {
        panic!("persist");
    };
    match members.iter().find(|(k, _)| k == "actor").map(|(_, v)| v) {
        Some(Json::String(s)) => engine.suite.b64u().decode(s).unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn fill_mix_fifo(state: &mut EngineState, cid: crate::protocol::v1::ConversationId, from_us: bool) {
    {
        let chains = state.established_mut(cid).expect("row");
        for i in 0..8u8 {
            chains
                .ratchet
                .known
                .push(super::super::chains::KnownShared {
                    wrap_tx: Tag::from_bytes([0xb1 + i; 32]),
                    shared: Secret::from_bytes([3 + i; 32]),
                    ct_hash: Tag::from_bytes([0xc1 + i; 32]),
                    from_us,
                    encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![4; 32]),
                });
        }
    }
    for i in 0..8u8 {
        state
            .insert_body(
                Tag::from_bytes([0xb1 + i; 32]),
                DurableBody {
                    conversation_id: cid,
                    hlc: Hlc {
                        wall_ms: 1,
                        counter: 0,
                    },
                    payload: TxPayload::Wrap {
                        advertise_tx: Tag::from_bytes([0; 32]),
                        kem_ct: vec![i; 32],
                    },
                },
            )
            .expect("wrap");
        state
            .insert_body(
                Tag::from_bytes([0xd1 + i; 32]),
                DurableBody {
                    conversation_id: cid,
                    hlc: Hlc {
                        wall_ms: 1,
                        counter: 0,
                    },
                    payload: TxPayload::Ack {
                        ratchet_ack: Tag::from_bytes([0xc1 + i; 32]),
                    },
                },
            )
            .expect("ack");
    }
    state.cover_last_acks();
}

fn send_epoch(state: &EngineState, cid: crate::protocol::v1::ConversationId) -> u64 {
    state
        .established(cid)
        .and_then(|chains| chains.send.values().next())
        .map(|chain| chain.epoch.as_u64())
        .unwrap_or(0)
}

#[test]
fn create_sync_invite_remints_classic_device_keys_after_hybrid_wrap() {
    let mut engine = crate::protocol::v1::fixtures::test_engine();
    let rng = crate::protocol::v1::fixtures::CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Hybrid,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let ticked = engine.tick(wrapped.state, 1_700_000_000).expect("tick");
    let invited = engine
        .create_sync_invite(
            ticked.state,
            &rng,
            Policy::Classic,
            1_800_000_000,
            "phone",
            None,
        )
        .expect("sinv");
    let len = invited
        .0
        .state
        .device
        .keys
        .as_ref()
        .expect("keys")
        .enc
        .public_bytes()
        .len();
    assert_eq!(
        len,
        crate::protocol::v1::kem_pk_len(Policy::Classic),
        "createSyncInvite remints device keys for its Policy"
    );
}

#[test]
fn confirming_handshake_lists_persist_tag_catch_up_after_hour_roll() {
    let (engine, _rng, inv, ie, ids, ie_ids) = confirming_pair();
    let confirmed = engine
        .confirm_established(inv, &_rng, ids)
        .expect("confirm");
    let later = engine
        .tick(ie, 1_700_000_000 + 2 * 3600)
        .expect("roll")
        .state;
    let poll = engine.poll(&later).expect("poll");
    let intro =
        super::super::helpers::inviter_intro_for(&later, ie_ids.conversation_id).expect("intro");
    let confirm_bin = crate::protocol::v1::payload::time_bin(
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
    );
    let tag = super::super::live::bin_tag(
        engine.suite.hmac(),
        intro.send_tag_key,
        ConversationSort::HandshakeDm
            .persist_label()
            .expect("label"),
        confirm_bin,
    );
    let _ = confirmed;
    assert!(
        poll.list.iter().any(|loc| loc.tag == tag),
        "poll.list catch-up includes the PersistTag of the confirm hour"
    );
}

#[test]
fn create_invite_refuses_a_deleted_identity() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let deleted = engine
        .delete_identity(named.state, &rng, uid, iid)
        .expect("del");
    let err = engine
        .create_invite(deleted.state, &rng, uid, iid, 1_800_000_000, None)
        .unwrap_err();
    assert_eq!(err, EngineError::UnknownIds);
}

#[test]
fn receive_sync_ticket_accepts_after_the_last_user_is_deleted() {
    let (engine, rng, phone, _tablet, _) = sync_after_user();
    let uid = engine.list_users(&phone).expect("users")[0];
    let deleted = engine.delete_user(phone, &rng, uid).expect("del");
    let (inviter, inv_rng, inv_state) = unlock_tick();
    let (created, _) = inviter.create_user(inv_state, &inv_rng).expect("u");
    let (invited, sid) = inviter
        .create_sync_invite(
            created.state,
            &inv_rng,
            Policy::Classic,
            1_800_000_000,
            "phone",
            None,
        )
        .expect("sinv");
    let ticket = inviter
        .ticket_host_string(
            &invited.state,
            &ConversationRef {
                user_id: UserId::from_bytes([0; 32]),
                identity_id: IdentityId::from_bytes([0; 32]),
                conversation_id: sid,
            },
        )
        .expect("t");
    engine
        .receive_sync_ticket(deleted.state, &rng, &ticket)
        .expect("pair after deleteUser");
}

#[test]
fn inviter_stops_notice_writes_after_the_ticket_is_consumed() {
    let (engine, rng, mut inviter, _invitee, ids, _ie_ids) = confirming_pair();
    inviter = engine.tick(inviter, 1_700_000_001).expect("tick").state;
    let writes = engine.poll(&inviter).expect("poll").write_durable;
    let ticket = inviter.ticket(ids.conversation_id).expect("ticket");
    let notice_tag = super::super::helpers::invite_tag(
        engine.suite.hmac(),
        ticket.secret.as_bytes(),
        crate::protocol::v1::payload::time_bin(crate::protocol::v1::UnixSeconds::from_u64(
            1_700_000_001,
        )),
    );
    let _ = rng;
    assert!(
        writes.iter().all(|w| w.tag != notice_tag),
        "notice writes stop after the first valid invitee intro"
    );
}

#[test]
fn local_handshake_persist_actor_is_empty() {
    let (engine, rng, inviter, _ie, ids, _ie_ids) = confirming_pair();
    let confirmed = engine
        .confirm_established(inviter, &rng, ids)
        .expect("confirm");
    let json = open_persist(&engine, &confirmed.persist()[0]);
    assert!(
        actor_bytes(&engine, &json).is_empty(),
        "handshake persist actor is empty"
    );
}

#[test]
fn apply_of_peer_confirm_persist_does_not_spawn() {
    let (mut engine, rng, inv_conf, ie_conf, ids, ie_ids) = confirming_pair();
    let confirmed = engine
        .confirm_established(inv_conf, &rng, ids)
        .expect("inv-conf");
    let writes: Vec<_> = engine
        .poll(&confirmed.state)
        .expect("writes")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let mut persist = Vec::new();
    let mut ingested_state = ie_conf.clone();
    for write in &writes {
        let ok = engine
            .ingest_packet(ingested_state, &rng, write.0.clone(), write.1, &write.2)
            .expect("ingest");
        persist.extend(ok.persist);
        ingested_state = ok.state;
    }
    let mut replayed = ie_conf;
    for rec in &persist {
        replayed = engine.apply(replayed, rec).expect("apply");
    }
    let rows = engine
        .list_conversations(&replayed, ie_ids.user_id, ie_ids.identity_id)
        .expect("list");
    assert!(
        rows.iter()
            .all(|row| !matches!(row.conversation, Conversation::DirectMessage(_))),
        "apply of a peer TxConfirm persist does not spawn the child"
    );
}

#[test]
fn apply_folded_refuses_an_extra_member_on_a_snapshot_tx() {
    let (engine, rng, state) = unlock_tick();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let folded = engine.fold(created.state).expect("fold");
    let snap = reseal_fold(&engine, &folded.snapshot, |json| {
        let Json::Object(members) = json else {
            panic!("snap");
        };
        if let Some((_, Json::Array(txs))) = members.iter_mut().find(|(k, _)| k == "txs")
            && let Some(Json::Object(tx)) = txs.first_mut()
        {
            tx.push(("extra".into(), Json::Bool(true)));
        }
    });
    assert_eq!(
        engine.apply_folded(&snap).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn handshake_equivocation_stores_failed_equivocation() {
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
    let cid = ingested.state.handshake_entries().first().expect("hs").cid;
    let mut collide = ingested.state.clone();
    let notice_id = collide
        .body_pairs()
        .into_iter()
        .find(|(_, body)| matches!(body.payload, TxPayload::Notice(_)))
        .expect("notice")
        .0;
    collide
        .insert_body(
            notice_id,
            DurableBody {
                conversation_id: cid,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Confirm,
            },
        )
        .expect("tx");
    let after = engine
        .ingest_list(
            collide,
            &rng,
            writes[0].0.clone(),
            writes[0].1,
            &writes.iter().map(|w| w.2.clone()).collect::<Vec<_>>(),
        )
        .expect("equivocation stores Failed")
        .state;
    let _ = secret;
    let uid = *after.users.keys().next().expect("uid");
    let iid = *after
        .users
        .get(&uid)
        .expect("user")
        .identities
        .keys()
        .next()
        .expect("iid");
    match engine.get_conversation(&after, uid, iid, cid).expect("row") {
        Conversation::HandshakeDm(Handshake::Failed(FailedReason::Equivocation)) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn set_device_name_before_tick_persists_an_engine_tx() {
    let mut engine = crate::protocol::v1::fixtures::test_engine();
    let rng = crate::protocol::v1::fixtures::CounterRng::new();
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
            .set_device_name(wrapped.state, &rng, "tablet")
            .unwrap_err(),
        EngineError::NotTicked
    );
}

#[test]
fn receive_opens_a_mixed_packet_after_skipping_the_pre_mix_packet() {
    let mut pair = established_pair();
    fill_mix_fifo(&mut pair.ada, pair.ada_ids.conversation_id, true);
    fill_mix_fifo(&mut pair.bob, pair.bob_ids.conversation_id, false);
    let mut writes = Vec::new();
    for i in 0..8 {
        pair.ada = pair
            .engine
            .send_text(pair.ada, &pair.rng, pair.ada_ids, &format!("mix-{i}"), None)
            .expect("send")
            .state;
        writes.push(pair.engine.poll(&pair.ada).expect("p").write_durable);
        pair.ada = ack_all(&pair.engine, pair.ada);
    }
    assert_eq!(send_epoch(&pair.ada, pair.ada_ids.conversation_id), 1);
    for batch in writes.iter().take(6) {
        pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, batch);
    }
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes[7]);
    match pair
        .engine
        .get_conversation(
            &pair.bob,
            pair.ie_uid,
            pair.ie_iid,
            pair.bob_ids.conversation_id,
        )
        .expect("dm")
    {
        Conversation::DirectMessage(view) => {
            assert!(
                view.messages.iter().any(|row| matches!(
                    &row.item,
                    crate::protocol::v1::ChatItem::Text(text) if text.body == "mix-7"
                )),
                "receive skip-ahead opens a later-epoch mix packet"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn xor_ack_mixes_when_it_is_the_eighth_durable_packet() {
    let mut pair = established_pair();
    fill_mix_fifo(&mut pair.ada, pair.ada_ids.conversation_id, true);
    for i in 0..7 {
        pair.ada = pair
            .engine
            .send_text(pair.ada, &pair.rng, pair.ada_ids, &format!("pre-{i}"), None)
            .expect("send")
            .state;
        pair.ada = ack_all(&pair.engine, pair.ada);
    }
    pair.bob = pair
        .engine
        .send_text(pair.bob, &pair.rng, pair.bob_ids, "from-bob", None)
        .expect("bob")
        .state;
    let writes = pair.engine.poll(&pair.bob).expect("bp").write_durable;
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    assert_eq!(
        send_epoch(&pair.ada, pair.ada_ids.conversation_id),
        1,
        "an XOR-ack that is the 8th durable packet mixes"
    );
}

#[test]
fn typing_last_active_follows_packet_presence_active() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair.engine.tick(pair.ada, 1_700_000_100).expect("t").state;
    pair.bob = pair.engine.tick(pair.bob, 1_700_000_100).expect("t").state;
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    pair.bob = pair
        .engine
        .send_typing(pair.bob, &pair.rng, pair.bob_ids, true)
        .expect("typing")
        .state;
    let writes = pair.bob.eph_writes.clone();
    for write in writes {
        pair.ada = pair
            .engine
            .ingest_ephemeral_packet(pair.ada, &pair.rng, write.channel, write.tag, &write.body)
            .expect("in")
            .state;
    }
    pair.ada = pair.engine.tick(pair.ada, 1_700_000_104).expect("t2").state;
    let secret = pair
        .bob
        .established_secret(pair.bob_ids.conversation_id)
        .expect("secret");
    let chain = join(
        pair.engine.suite.hmac(),
        &secret,
        ConversationSort::DirectMessage,
        &bob_pk,
    )
    .expect("join");
    let packet = PacketPlain::PresenceActive(PacketPresenceActive {
        actor_id: bob_pk.clone(),
        packet_seq: 0,
        conversation_id: pair.bob_ids.conversation_id,
        last_active: 1_700_000_104,
    });
    let body = seal_packet(
        &pair.engine.suite,
        &pair.rng,
        &crate::protocol::v1::chain::eph_mk(pair.engine.suite.hmac(), &chain),
        &packet,
    )
    .expect("seal");
    let channel = pair.engine.defaults().ephemerals()[0].clone();
    let tag = super::super::live::bin_tag(
        pair.engine.suite.hmac(),
        super::super::live::intro_tag_keys(
            &pair.bob,
            pair.bob
                .established_parent(pair.bob_ids.conversation_id)
                .expect("p"),
            &bob_pk,
        )
        .expect("tags")
        .1,
        ConversationSort::DirectMessage.eph_label().expect("eph"),
        crate::protocol::v1::payload::time_bin(crate::protocol::v1::UnixSeconds::from_u64(
            1_700_000_104,
        )),
    );
    pair.ada = pair
        .engine
        .ingest_ephemeral_packet(pair.ada, &pair.rng, channel, tag, &body)
        .expect("presence")
        .state;
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id)
        .expect("dm")
    {
        Conversation::DirectMessage(view) => {
            assert_eq!(
                view.typing.map(|t| t.last_active.as_u64()),
                Some(1_700_000_104),
                "query typing lastActive is the latest PacketPresenceActive last_active"
            );
        }
        other => panic!("{other:?}"),
    }
    let _ = PacketTypingActive {
        actor_id: Vec::new(),
        packet_seq: 0,
        conversation_id: pair.ada_ids.conversation_id,
        last_active: 0,
        composing: false,
    };
}

#[test]
fn fold_waits_for_a_sync_persistent_ack_of_an_engine_tx() {
    let (engine, rng, phone, _tablet, _) = sync_after_user();
    let created = engine.create_user(phone, &rng).expect("user");
    let err = engine.fold(created.0.state).unwrap_err();
    assert_eq!(
        err,
        EngineError::WrongPhase,
        "fold is WrongPhase while a Sync engine tx is outside the watermark"
    );
}

#[test]
fn fold_reload_after_kicking_one_of_two_sync_peers_keeps_history() {
    let (mut engine, rng, phone, tablet, _) = sync_after_user();
    let named = engine
        .set_device_name(tablet, &rng, "tablet-2")
        .expect("name");
    let tablet = named.state;
    let writes = engine.poll(&tablet).expect("p").write_durable;
    let phone = ingest_durable(&mut engine, &rng, phone, &writes);
    let peer = phone
        .device
        .conversations
        .values()
        .find_map(|node| match &node.kind {
            super::super::party::DeviceConversation::Synchronization { peer, .. } => Some(*peer),
            _ => None,
        })
        .expect("peer");
    let kicked = engine.kick_device(phone, &rng, peer).expect("kick");
    let mut state = kicked.state;
    state.persist_log.clear();
    state.cover_last_acks();
    let folded = engine.fold(state).expect("fold");
    engine
        .apply_folded(&folded.snapshot)
        .expect("reload remaining sync history");
}

#[test]
fn group_ingest_after_owner_leave_still_opens_the_other_group() {
    let mut pair = established_pair();
    let (g1, gid1) = pair
        .engine
        .create_group(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id],
            "One",
            None,
        )
        .expect("g1");
    pair.ada = g1.state;
    let (g2, gid2) = pair
        .engine
        .create_group(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id],
            "Two",
            None,
        )
        .expect("g2");
    pair.ada = g2.state;
    pair.ada = pair
        .engine
        .leave_group(
            pair.ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid1,
            },
        )
        .expect("leave")
        .state;
    pair.ada = pair
        .engine
        .send_text(
            pair.ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid2,
            },
            "two",
            None,
        )
        .expect("text")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    let opened = pair.engine.ingest_packet(
        pair.ada.clone(),
        &pair.rng,
        writes[0].channel.clone(),
        writes[0].tag,
        &writes[0].body,
    );
    assert!(
        opened.is_ok(),
        "a packet for the remaining group still opens after the owner left the other group"
    );
}

#[test]
fn group_invite_from_a_different_dm_peer_is_ignored() {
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
    let invite = grouped
        .state
        .bodies()
        .into_iter()
        .find_map(|body| match body.payload {
            TxPayload::GroupInvite(invite) => Some(invite),
            _ => None,
        })
        .expect("invite");
    pair.engine
        .on_group_payload(
            &mut pair.bob,
            &pair.rng,
            pair.bob_ids.conversation_id,
            &TxPayload::GroupInvite(invite),
            Some(&[0x11; 32]),
        )
        .expect("ingest");
    match pair
        .engine
        .get_conversation(&pair.bob, pair.ie_uid, pair.ie_iid, gid)
    {
        Err(_) | Ok(Conversation::DirectMessage(_)) => {}
        Ok(other) => {
            panic!("invite from a different DM sender must not open a GroupOffer: {other:?}")
        }
    }
}

#[test]
fn create_sync_invite_requires_a_display_name() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, _) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let err = engine
        .create_sync_invite(
            created.state,
            &rng,
            Policy::Classic,
            1_800_000_000,
            "phone",
            None,
        )
        .unwrap_err();
    assert_eq!(err, EngineError::WrongPhase);
}

#[test]
fn group_member_query_photo_is_the_member_profile_pic() {
    let mut pair = established_pair();
    let mut webp = vec![0u8; 16];
    webp[0..4].copy_from_slice(b"RIFF");
    webp[8..12].copy_from_slice(b"WEBP");
    pair.ada = pair
        .engine
        .set_profile_pic(pair.ada, &pair.rng, pair.uid, pair.iid, Some(&webp))
        .expect("pic")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    pair.ada = pair
        .engine
        .set_conversation_photo(pair.ada, &pair.rng, pair.ada_ids, Some(&webp))
        .expect("dm pic")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("pp").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let (_pair, gid) = {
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
        ((), gid)
    };
    let invite_writes = pair.engine.poll(&pair.ada).expect("i").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &invite_writes);
    pair.bob = pair
        .engine
        .accept_group(
            pair.bob,
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: gid,
            },
        )
        .expect("acc")
        .state;
    let writes = pair.engine.poll(&pair.bob).expect("a").write_durable;
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    let roster = pair.engine.poll(&pair.ada).expect("r").write_durable;
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &roster);
    match pair
        .engine
        .get_conversation(&pair.bob, pair.ie_uid, pair.ie_iid, gid)
        .expect("g")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            let ada_pk = signing_secret(&pair.ada, pair.uid, pair.iid).1;
            let ada = view
                .members
                .iter()
                .find(|m| m.signing_pk.as_bytes() == ada_pk.as_slice())
                .expect("ada");
            assert!(
                ada.photo.is_some(),
                "GroupMemberQuery.photo is the member profile pic"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn group_wrap_retires_the_unused_advertise_secret() {
    let (pair, gid) = group_live_pair();
    let unused = pair
        .bob
        .established(gid)
        .map(|c| c.ratchet.unused.len())
        .unwrap_or(0);
    assert_eq!(
        unused, 0,
        "a successful TxGroupWrap retires the unused advertise sk"
    );
}

#[test]
fn established_ingest_refuses_a_packet_with_the_wrong_actor_id() {
    let mut pair = established_pair();
    pair.bob = pair
        .engine
        .send_text(pair.bob, &pair.rng, pair.bob_ids, "hi", None)
        .expect("text")
        .state;
    let write = pair.engine.poll(&pair.bob).expect("p").write_durable[0].clone();
    let secret = pair
        .bob
        .established_secret(pair.bob_ids.conversation_id)
        .expect("secret");
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let chain = join(
        pair.engine.suite.hmac(),
        &secret,
        ConversationSort::DirectMessage,
        &bob_pk,
    )
    .expect("join");
    let opened = crate::protocol::v1::chain::open_skip_ahead(
        &pair.engine.suite,
        &chain,
        &[],
        1_700_000_000,
        &write.body,
    )
    .expect("open");
    let mut plain = opened.packet;
    match &mut plain {
        PacketPlain::TxFragLast(last) => last.actor_id.clear(),
        PacketPlain::TxFragMore(more) => more.actor_id.clear(),
        _ => {}
    }
    let forged = seal_packet(&pair.engine.suite, &pair.rng, &opened.mk, &plain).expect("seal");
    let err = pair
        .engine
        .ingest_packet(pair.ada, &pair.rng, write.channel, write.tag, &forged)
        .unwrap_err();
    assert_eq!(err, EngineError::UnknownTag);
}

#[test]
fn fold_refuses_seq_u64_max() {
    let (engine, rng, state) = unlock_tick();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let mut ready = created.state;
    ready.fold_seq = u64::MAX;
    assert_eq!(
        engine.fold(ready).unwrap_err(),
        EngineError::MalformedPersist
    );
}

fn reseal_fold(
    engine: &crate::protocol::v1::Engine,
    snapshot: &[u8],
    edit: impl FnOnce(&mut Json),
) -> Vec<u8> {
    let sealer = DeviceId::from_bytes(snapshot[..32].try_into().expect("s"));
    let key = engine.vault_key(b"chuchotez/1/fold", sealer).expect("k");
    let nonce = AeadNonce::from_bytes(snapshot[32..44].try_into().expect("n"));
    let packed = engine
        .suite
        .aead()
        .open(&key, &nonce, b"", &snapshot[44..])
        .expect("open");
    let canonical = engine
        .suite
        .compress()
        .decompress(&packed, crate::protocol::v1::PERSIST_MAX_UNCOMPRESSED)
        .expect("z");
    let mut json = engine.suite.canonical_json().decode(&canonical).expect("j");
    edit(&mut json);
    let canonical = engine.suite.canonical_json().encode(&json);
    let packed = engine.suite.compress().compress(&canonical);
    let ct = engine.suite.aead().seal(&key, &nonce, b"", &packed);
    let mut snap = snapshot[..44].to_vec();
    snap.extend_from_slice(&ct);
    snap
}

#[test]
fn apply_folded_refuses_a_snapshot_missing_fold_seq() {
    let (engine, rng, state) = unlock_tick();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let folded = engine.fold(created.state).expect("fold");
    let snap = reseal_fold(&engine, &folded.snapshot, |json| {
        let Json::Object(members) = json else {
            panic!("snap");
        };
        members.retain(|(k, _)| k != "fold_seq");
    });
    assert_eq!(
        engine.apply_folded(&snap).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn apply_folded_refuses_txs_that_are_not_an_array() {
    let (engine, rng, state) = unlock_tick();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let folded = engine.fold(created.state).expect("fold");
    let snap = reseal_fold(&engine, &folded.snapshot, |json| {
        let Json::Object(members) = json else {
            panic!("snap");
        };
        if let Some((_, v)) = members.iter_mut().find(|(k, _)| k == "txs") {
            *v = Json::Number(1);
        }
    });
    assert_eq!(
        engine.apply_folded(&snap).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn apply_folded_refuses_next_seq_u64_max() {
    let (engine, rng, state) = unlock_tick();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let folded = engine.fold(created.state).expect("fold");
    let snap = reseal_fold(&engine, &folded.snapshot, |json| {
        let Json::Object(members) = json else {
            panic!("snap");
        };
        if let Some((_, v)) = members.iter_mut().find(|(k, _)| k == "next_seq") {
            *v = Json::Number(u64::MAX);
        }
    });
    assert_eq!(
        engine.apply_folded(&snap).unwrap_err(),
        EngineError::MalformedPersist
    );
}

fn strip_group_persistents(json: &mut Json) {
    match json {
        Json::Object(members) => {
            if members.iter().any(|(k, _)| k == "epoch") {
                members.retain(|(k, _)| k != "persistents");
            }
            for (_, v) in members.iter_mut() {
                strip_group_persistents(v);
            }
        }
        Json::Array(items) => {
            for item in items {
                strip_group_persistents(item);
            }
        }
        _ => {}
    }
}

#[test]
fn fold_refuses_a_live_group_missing_persistents() {
    let (pair, _) = group_live_pair();
    let mut state = pair.ada.clone();
    state.persist_log.clear();
    state.cover_last_acks();
    let folded = pair.engine.fold(state).expect("fold");
    let snap = reseal_fold(&pair.engine, &folded.snapshot, strip_group_persistents);
    assert_eq!(
        pair.engine.apply_folded(&snap).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn set_conversation_prefs_refuses_disappear_after_zero() {
    let pair = established_pair();
    let err = pair
        .engine
        .set_conversation_prefs(
            pair.ada,
            &pair.rng,
            pair.ada_ids,
            crate::protocol::v1::ConversationPrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: Some(0),
                notification_privacy: crate::protocol::v1::NotificationPrivacy::Name,
                wake: None,
            },
        )
        .unwrap_err();
    assert_eq!(err, EngineError::MalformedPayload);
}

#[test]
fn defaults_refuse_disappear_after_zero() {
    let err = crate::protocol::v1::Defaults::try_new(
        vec![crate::protocol::v1::fixtures::sample_durable()],
        Vec::new(),
        true,
        true,
        true,
        Some(0),
        false,
        crate::protocol::v1::NotificationPrivacy::Name,
    );
    assert!(err.is_err());
}

fn reseal_persist_seq(engine: &crate::protocol::v1::Engine, rec: &[u8], seq: u64) -> Vec<u8> {
    let sealer = DeviceId::from_bytes(rec[..32].try_into().expect("s"));
    let key = engine.vault_key(b"chuchotez/1/persist", sealer).expect("k");
    let old_nonce = AeadNonce::from_bytes(rec[32..44].try_into().expect("n"));
    let packed = engine
        .suite
        .aead()
        .open(&key, &old_nonce, b"", &rec[44..])
        .expect("open");
    let mut nonce_bytes = rec[32..44].to_vec();
    nonce_bytes[4..].copy_from_slice(&seq.to_be_bytes());
    let nonce = AeadNonce::from_bytes(nonce_bytes.as_slice().try_into().expect("n"));
    let ct = engine.suite.aead().seal(&key, &nonce, b"", &packed);
    let mut out = rec[..32].to_vec();
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    out
}

#[test]
fn apply_refuses_a_reused_persist_seq() {
    let (mut engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, _) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let reused = reseal_persist_seq(&engine, &created.persist()[0], 0);
    assert_eq!(
        engine.apply(created.state, &reused).unwrap_err(),
        EngineError::MalformedPersist
    );
}

fn reseal_persist(
    engine: &crate::protocol::v1::Engine,
    rec: &[u8],
    edit: impl FnOnce(&mut Json),
) -> Vec<u8> {
    let sealer = DeviceId::from_bytes(rec[..32].try_into().expect("s"));
    let key = engine.vault_key(b"chuchotez/1/persist", sealer).expect("k");
    let nonce = AeadNonce::from_bytes(rec[32..44].try_into().expect("n"));
    let packed = engine
        .suite
        .aead()
        .open(&key, &nonce, b"", &rec[44..])
        .expect("open");
    let canonical = engine
        .suite
        .compress()
        .decompress(&packed, crate::protocol::v1::PERSIST_MAX_UNCOMPRESSED)
        .expect("z");
    let mut json = engine.suite.canonical_json().decode(&canonical).expect("j");
    edit(&mut json);
    let canonical = engine.suite.canonical_json().encode(&json);
    let packed = engine.suite.compress().compress(&canonical);
    let ct = engine.suite.aead().seal(&key, &nonce, b"", &packed);
    let mut out = rec[..44].to_vec();
    out.extend_from_slice(&ct);
    out
}

#[test]
fn apply_refuses_a_handshake_persist_with_a_nonempty_actor() {
    let (mut engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("u");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("n");
    let (invited, _) = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let rec = invited.persist()[0].clone();
    let forged = reseal_persist(&engine, &rec, |json| {
        let Json::Object(members) = json else {
            panic!("p");
        };
        if let Some((_, v)) = members.iter_mut().find(|(k, _)| k == "actor") {
            *v = Json::String(engine.suite.b64u().encode(&[7u8; 32]));
        }
    });
    let mut stripped = invited.state.clone();
    stripped.persist_log.clear();
    if let Some(id) = stripped
        .body_pairs()
        .into_iter()
        .find(|(_, body)| matches!(body.payload, TxPayload::Notice(_)))
        .map(|(id, _)| id)
    {
        stripped.remove_body(&id);
    }
    assert_eq!(
        engine.apply(stripped, &forged).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn apply_refuses_a_one_byte_dm_actor() {
    let mut pair = established_pair();
    let sent = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "hello", None)
        .expect("send");
    let rec = sent.persist()[0].clone();
    let forged = reseal_persist(&pair.engine, &rec, |json| {
        let Json::Object(members) = json else {
            panic!("p");
        };
        if let Some((_, v)) = members.iter_mut().find(|(k, _)| k == "actor") {
            *v = Json::String(pair.engine.suite.b64u().encode(&[1u8]));
        }
    });
    assert_eq!(
        pair.engine.apply(pair.bob, &forged).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn apply_refuses_an_established_persist_without_actor() {
    let mut pair = established_pair();
    let sent = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "hello", None)
        .expect("send");
    let rec = sent.persist()[0].clone();
    let stripped = reseal_persist(&pair.engine, &rec, |json| {
        let Json::Object(members) = json else {
            panic!("p");
        };
        members.retain(|(k, _)| k != "actor");
    });
    assert_eq!(
        pair.engine.apply(pair.bob, &stripped).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn wrap_dek_hybrid_keys_survive_create_user() {
    let mut engine = crate::protocol::v1::fixtures::test_engine();
    let rng = crate::protocol::v1::fixtures::CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Hybrid,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let ticked = engine.tick(wrapped.state, 1_700_000_000).expect("tick");
    let (created, _) = engine.create_user(ticked.state, &rng).expect("user");
    let len = created
        .state
        .device
        .keys
        .as_ref()
        .expect("keys")
        .enc
        .public_bytes()
        .len();
    assert_eq!(len, crate::protocol::v1::kem_pk_len(Policy::Hybrid));
}

#[test]
fn persist_catch_up_ingest_opens_after_two_hours() {
    let (mut engine, rng, inv, ie, ids, ie_ids) = confirming_pair();
    let confirmed = engine.confirm_established(inv, &rng, ids).expect("confirm");
    let writes = engine.poll(&confirmed.state).expect("p").write_durable;
    let later = engine
        .tick(ie, 1_700_000_000 + 2 * 3600)
        .expect("roll")
        .state;
    let poll = engine.poll(&later).expect("poll");
    let intro =
        super::super::helpers::inviter_intro_for(&later, ie_ids.conversation_id).expect("intro");
    let confirm_bin = crate::protocol::v1::payload::time_bin(
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
    );
    let tag = super::super::live::bin_tag(
        engine.suite.hmac(),
        intro.send_tag_key,
        ConversationSort::HandshakeDm
            .persist_label()
            .expect("label"),
        confirm_bin,
    );
    let loc = poll.list.iter().find(|loc| loc.tag == tag).expect("loc");
    let bodies: Vec<_> = writes
        .iter()
        .filter(|w| w.tag == tag)
        .map(|w| w.body.clone())
        .collect();
    engine
        .ingest_list(later, &rng, loc.channel.clone(), tag, &bodies)
        .expect("catch-up");
}

#[test]
fn persist_tag_list_completes_send_tag_progress() {
    let (mut engine, rng, inv, ie, ids, ie_ids) = confirming_pair();
    let _ = engine.confirm_established(inv, &rng, ids).expect("confirm");
    let poll = engine.poll(&ie).expect("poll");
    let intro =
        super::super::helpers::inviter_intro_for(&ie, ie_ids.conversation_id).expect("intro");
    let confirm_bin = crate::protocol::v1::payload::time_bin(
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
    );
    let tag = super::super::live::bin_tag(
        engine.suite.hmac(),
        intro.send_tag_key,
        ConversationSort::HandshakeDm
            .persist_label()
            .expect("label"),
        confirm_bin,
    );
    let loc = poll.list.iter().find(|loc| loc.tag == tag).expect("loc");
    let listed = engine
        .ingest_list(ie, &rng, loc.channel.clone(), tag, &[])
        .expect("list")
        .state;
    let later = engine
        .tick(listed, 1_700_000_000 + 2 * 3600)
        .expect("roll")
        .state;
    let poll = engine.poll(&later).expect("poll2");
    assert!(
        poll.list.iter().all(|row| row.tag != tag),
        "completed PersistTag leaves catch-up"
    );
}

fn reseal_notice_persistents(
    engine: &crate::protocol::v1::Engine,
    rng: &crate::protocol::v1::fixtures::CounterRng,
    secret: &Secret,
    writes: &[(DurableChannel, Tag, Vec<u8>)],
) -> Vec<Vec<u8>> {
    let chain = join(
        engine.suite.hmac(),
        secret,
        ConversationSort::HandshakeDm,
        &[],
    )
    .expect("join");
    let mut parts = Vec::new();
    let mut cursor = chain.clone();
    for write in writes {
        let opened = crate::protocol::v1::chain::open_skip_ahead(
            &engine.suite,
            &cursor,
            &[],
            1_700_000_000,
            &write.2,
        )
        .expect("open");
        cursor = opened.chain;
        match opened.packet {
            PacketPlain::TxFragMore(more) => parts.push(more.frag),
            PacketPlain::TxFragLast(last) => parts.push(last.frag),
            other => panic!("{other:?}"),
        }
    }
    let mut packed = Vec::new();
    for part in parts {
        packed.extend_from_slice(&part);
    }
    let canonical = engine
        .suite
        .compress()
        .decompress(
            &packed,
            crate::protocol::v1::payload::PACKET_MAX_UNCOMPRESSED,
        )
        .expect("z");
    let json = engine.suite.canonical_json().decode(&canonical).expect("j");
    let mut body =
        crate::protocol::v1::codec::durable_body_from_json(engine.suite.b64u(), &json).expect("b");
    let TxPayload::Notice(notice) = &mut body.payload else {
        panic!("notice");
    };
    notice.persistents = vec![DurableChannel::new(
        Kind::try_from("https").expect("k"),
        Address::try_from("https://other.example").expect("a"),
    )];
    let tx_id = engine.tx_id(secret, &body.payload);
    let packed = packed_tx(&engine.suite, &body);
    let set_xor = set_xor_for([(tx_id, body.clone())], body.conversation_id);
    let packets =
        crate::protocol::v1::chain::fragment_body(&engine.suite, &packed, tx_id, set_xor, 0, &[])
            .expect("frag");
    let mut mk_chain = chain;
    let mut out = Vec::new();
    for packet in packets {
        out.push(
            seal_packet(
                &engine.suite,
                rng,
                &mk(engine.suite.hmac(), &mk_chain),
                &packet,
            )
            .expect("seal"),
        );
        mk_chain = crate::protocol::v1::chain::step(engine.suite.hmac(), &mk_chain);
    }
    out
}

#[test]
fn handshake_ingest_refuses_a_notice_whose_channels_disagree_with_the_ticket() {
    let (mut engine, rng, invitee, writes, secret) = invitee_ready();
    let cid = invitee.handshake_entries().first().expect("hs").cid;
    let bodies = reseal_notice_persistents(&engine, &rng, &secret, &writes);
    let ingested = engine.ingest_list(
        invitee.clone(),
        &rng,
        writes[0].0.clone(),
        writes[0].1,
        &bodies,
    );
    let state = match ingested {
        Ok(ok) => ok.state,
        Err(_) => invitee,
    };
    assert_eq!(
        state.handshake_entries().first().expect("hs").cid,
        cid,
        "a refused notice leaves the ticket conversation id"
    );
    let uid = *state.users.keys().next().expect("uid");
    let iid = *state
        .users
        .get(&uid)
        .expect("user")
        .identities
        .keys()
        .next()
        .expect("iid");
    match engine.get_conversation(&state, uid, iid, cid).expect("row") {
        Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::TicketReceived)) => {}
        other => panic!("notice channels must match the ticket, got {other:?}"),
    }
    let _ = TxNotice {
        policy: Policy::Classic,
        intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![9; 32]),
        persistents: Vec::new(),
        ephemerals: Vec::new(),
        expires: crate::protocol::v1::UnixSeconds::from_u64(0),
    };
}
