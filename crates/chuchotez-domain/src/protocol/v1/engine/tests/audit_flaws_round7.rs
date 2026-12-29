//! Proofs for protocol and engine flaws found in the seventh audit.

use super::support::{
    ack_all, established_pair, group_live_pair, ingest_durable, signing_secret, sync_after_user,
    unlock_tick,
};
use crate::protocol::v1::payload::{DurableBody, Hlc, TxPayload};
use crate::protocol::v1::{
    Address, Conversation, ConversationRef, Defaults, EngineError, EphemeralChannel, GroupQuery,
    Handshake, HandshakeInvitee, HandshakeInviter, Kind, NotificationPrivacy, Policy, Secret, Tag,
    UnlockSecret,
};

fn fill_mix_fifo(
    state: &mut crate::protocol::v1::EngineState,
    cid: crate::protocol::v1::ConversationId,
) {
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
                    from_us: true,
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

#[test]
fn apply_reloads_a_notice_when_two_tickets_share_channels_and_expiry() {
    let (mut engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let invitee_base = named.state.clone();
    let (inv_a, cid_a) = engine
        .create_invite(named.state.clone(), &rng, uid, iid, 1_800_000_000, None)
        .expect("inv-a");
    let (inv_b, cid_b) = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv-b");
    let ticket_a = engine
        .ticket_host_string(
            &inv_a.state,
            &ConversationRef {
                user_id: uid,
                identity_id: iid,
                conversation_id: cid_a,
            },
        )
        .expect("ta");
    let ticket_b = engine
        .ticket_host_string(
            &inv_b.state,
            &ConversationRef {
                user_id: uid,
                identity_id: iid,
                conversation_id: cid_b,
            },
        )
        .expect("tb");
    let (recv_a, _) = engine
        .receive_ticket(invitee_base, &rng, uid, iid, &ticket_a)
        .expect("ra");
    let (recv_b, local_b) = engine
        .receive_ticket(recv_a.state, &rng, uid, iid, &ticket_b)
        .expect("rb");
    let notice_b: Vec<_> = engine.poll(&inv_b.state).expect("nb").write_durable;
    let ingested = engine
        .ingest_list(
            recv_b.state.clone(),
            &rng,
            notice_b[0].channel.clone(),
            notice_b[0].tag,
            &notice_b.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("ingest-b");
    let mut replayed = recv_b.state;
    for rec in ingested.persist() {
        replayed = engine.apply(replayed, rec).expect("apply notice");
    }
    let _ = local_b;
    match engine
        .get_conversation(&replayed, uid, iid, cid_b)
        .expect("row")
    {
        Conversation::HandshakeDm(Handshake::Invitee(
            HandshakeInvitee::InviteReceived { .. } | HandshakeInvitee::IntroductionMinted { .. },
        )) => {}
        other => panic!("apply reloads the matching invitee notice, got {other:?}"),
    }
}

#[test]
fn wrap_dek_prf_keeps_the_passphrase_wrap() {
    let mut engine = crate::protocol::v1::fixtures::test_engine();
    let rng = crate::protocol::v1::fixtures::CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            crate::protocol::v1::EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("pass");
    let rewrapped = engine
        .wrap_dek(
            wrapped.state,
            &rng,
            Policy::Classic,
            &UnlockSecret::Prf([9; 32]),
        )
        .expect("prf");
    engine.lock();
    engine
        .unlock(
            &rewrapped.header,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("passphrase still unlocks after a PRF wrap");
}

#[test]
fn set_display_name_leaves_invite_created_until_notice_write_ack() {
    let (engine, rng, state) = unlock_tick();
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
    match engine
        .get_conversation(&invited.state, uid, iid, cid)
        .expect("row")
    {
        Conversation::HandshakeDm(Handshake::Inviter(HandshakeInviter::InviteCreated {
            ..
        })) => {}
        other => panic!("createInvite starts InviteCreated, got {other:?}"),
    }
    let renamed = engine
        .set_display_name(invited.state, &rng, uid, iid, "Ada2")
        .expect("rename");
    match engine
        .get_conversation(&renamed.state, uid, iid, cid)
        .expect("row")
    {
        Conversation::HandshakeDm(Handshake::Inviter(HandshakeInviter::InviteCreated {
            ..
        })) => {}
        other => panic!("InviteCreated stays until notice writeAck, got {other:?}"),
    }
}

#[test]
fn ingest_ephemeral_packet_ignores_a_handshake_durable_notice() {
    let (mut engine, rng, state) = unlock_tick();
    let eph = EphemeralChannel::new(
        Kind::try_from("webrtc").expect("k"),
        Address::try_from("https://eph.example").expect("a"),
    );
    let defaults = Defaults::try_new(
        engine
            .get_defaults(&state)
            .expect("d")
            .persistents()
            .to_vec(),
        vec![eph.clone()],
        true,
        true,
        true,
        None,
        false,
        NotificationPrivacy::Name,
    )
    .expect("def");
    let stated = engine.set_defaults(state, &rng, defaults).expect("sd");
    let (created, uid) = engine.create_user(stated.state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, cid) = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let ticket = engine
        .ticket_host_string(
            &invited.state,
            &ConversationRef {
                user_id: uid,
                identity_id: iid,
                conversation_id: cid,
            },
        )
        .expect("t");
    let notice: Vec<_> = engine.poll(&invited.state).expect("p").write_durable;
    let ie_tick = engine
        .tick(crate::protocol::v1::EngineState::new(), 1_700_000_000)
        .expect("it")
        .state;
    let ie_wrap = engine
        .wrap_dek(
            ie_tick,
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("iw");
    let ie_tick = engine
        .tick(ie_wrap.state, 1_700_000_000)
        .expect("it2")
        .state;
    let (ie_user, ie_uid) = engine.create_user(ie_tick, &rng).expect("iu");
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
    let _local = engine
        .list_conversations(&ingested.state, ie_uid, ie_iid)
        .expect("list")
        .into_iter()
        .find(|row| matches!(row.conversation, Conversation::HandshakeDm(_)))
        .expect("hs")
        .conversation_id;
    let after =
        engine.ingest_ephemeral_packet(ingested.state, &rng, eph, notice[0].tag, &notice[0].body);
    assert!(
        matches!(
            after,
            Err(EngineError::UnknownTag | EngineError::WrongPhase)
        ),
        "handshake durable packets stay on persistents"
    );
}

#[test]
fn fold_waits_until_a_sync_engine_tx_is_persistent_acked() {
    let (engine, rng, phone, _tablet, _) = sync_after_user();
    let mut phone = phone;
    phone.persist_log.clear();
    phone.cover_last_acks();
    let created = engine.create_user(phone, &rng).expect("user");
    let err = engine.fold(created.0.state).unwrap_err();
    assert_eq!(
        err,
        EngineError::WrongPhase,
        "fold is WrongPhase while a Sync engine tx is outside the watermark"
    );
}

#[test]
fn owner_opens_a_survivor_group_wrap_after_kick() {
    let mut pair = established_pair();
    let (invited, carol_cid) = pair
        .engine
        .create_invite(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            1_800_000_000,
            None,
        )
        .expect("carol-inv");
    pair.ada = invited.state;
    let ticket = pair
        .engine
        .ticket_host_string(
            &pair.ada,
            &ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: carol_cid,
            },
        )
        .expect("ticket");
    let notice: Vec<_> = pair.engine.poll(&pair.ada).expect("n").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    let carol_tick = pair
        .engine
        .tick(crate::protocol::v1::EngineState::new(), 1_700_000_000)
        .expect("ct");
    let carol_wrap = pair
        .engine
        .wrap_dek(
            carol_tick.state,
            &pair.rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("cw");
    let carol_tick = pair
        .engine
        .tick(carol_wrap.state, 1_700_000_000)
        .expect("ct2");
    let (carol_user, carol_uid) = pair
        .engine
        .create_user(carol_tick.state, &pair.rng)
        .expect("cu");
    let (carol_id, carol_iid) = pair
        .engine
        .create_identity(carol_user.state, &pair.rng, carol_uid, Policy::Classic)
        .expect("ci");
    let carol_named = pair
        .engine
        .set_display_name(carol_id.state, &pair.rng, carol_uid, carol_iid, "Carol")
        .expect("cn");
    let (received, _) = pair
        .engine
        .receive_ticket(carol_named.state, &pair.rng, carol_uid, carol_iid, &ticket)
        .expect("recv");
    let minted = pair
        .engine
        .ingest_list(
            received.state,
            &pair.rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("ing");
    let intro: Vec<_> = pair.engine.poll(&minted.state).expect("ip").write_durable;
    let sent = ack_all(&pair.engine, minted.state);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &intro);
    let inv_intro: Vec<_> = pair.engine.poll(&pair.ada).expect("ii").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    let confirming = pair
        .engine
        .ingest_list(
            sent,
            &pair.rng,
            inv_intro[0].channel.clone(),
            inv_intro[0].tag,
            &inv_intro.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("conf");
    let carol_ids = pair
        .engine
        .list_conversations(&confirming.state, carol_uid, carol_iid)
        .expect("list")
        .into_iter()
        .find(|row| matches!(row.conversation, Conversation::HandshakeDm(_)))
        .expect("hs");
    let mut carol = pair
        .engine
        .confirm_established(
            confirming.state,
            &pair.rng,
            ConversationRef {
                user_id: carol_uid,
                identity_id: carol_iid,
                conversation_id: carol_ids.conversation_id,
            },
        )
        .expect("cconf")
        .state;
    pair.ada = pair
        .engine
        .confirm_established(
            pair.ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: carol_cid,
            },
        )
        .expect("aconf")
        .state;
    let ada_conf: Vec<_> = pair.engine.poll(&pair.ada).expect("ac").write_durable;
    let carol_conf: Vec<_> = pair.engine.poll(&carol).expect("cc").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    carol = ack_all(&pair.engine, carol);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &carol_conf);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &ada_conf);
    let carol_child = pair
        .engine
        .list_conversations(&pair.ada, pair.uid, pair.iid)
        .expect("alist")
        .into_iter()
        .find(|row| {
            matches!(row.conversation, Conversation::DirectMessage(_))
                && row.conversation_id != pair.ada_ids.conversation_id
        })
        .expect("carol dm")
        .conversation_id;
    let (grouped, gid) = pair
        .engine
        .create_group(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id, carol_child],
            "Team",
            None,
        )
        .expect("group");
    pair.ada = grouped.state;
    let invites = pair.engine.poll(&pair.ada).expect("gi").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &invites);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &invites);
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
        .expect("bacc")
        .state;
    carol = pair
        .engine
        .accept_group(
            carol,
            &pair.rng,
            ConversationRef {
                user_id: carol_uid,
                identity_id: carol_iid,
                conversation_id: gid,
            },
        )
        .expect("cacc")
        .state;
    let bob_acc = pair.engine.poll(&pair.bob).expect("ba").write_durable;
    let carol_acc = pair.engine.poll(&carol).expect("ca").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    carol = ack_all(&pair.engine, carol);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &bob_acc);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &carol_acc);
    let roster = pair.engine.poll(&pair.ada).expect("r").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &roster);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &roster);
    for _ in 0..4 {
        let ada_w = pair.engine.poll(&pair.ada).expect("ap").write_durable;
        let bob_w = pair.engine.poll(&pair.bob).expect("bp").write_durable;
        let carol_w = pair.engine.poll(&carol).expect("cp").write_durable;
        pair.ada = ack_all(&pair.engine, pair.ada);
        pair.bob = ack_all(&pair.engine, pair.bob);
        carol = ack_all(&pair.engine, carol);
        pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &bob_w);
        pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &carol_w);
        pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &ada_w);
        pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &carol_w);
        carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &ada_w);
        carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &bob_w);
    }
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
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
    let kick_writes = pair.engine.poll(&pair.ada).expect("kw").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &kick_writes);
    let carol_wraps = pair.engine.poll(&carol).expect("cw").write_durable;
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &carol_wraps);
    let known = pair
        .ada
        .established(gid)
        .map(|c| c.ratchet.known.iter().any(|row| !row.from_us))
        .unwrap_or(false);
    assert!(known, "the owner opens a survivor TxGroupWrap after kick");
}

#[test]
fn xor_ack_at_packet_seq_seven_mixes() {
    let mut pair = established_pair();
    fill_mix_fifo(&mut pair.ada, pair.ada_ids.conversation_id);
    let (_, signing, _) = signing_secret(&pair.ada, pair.uid, pair.iid);
    let secret = pair
        .ada
        .established_secret(pair.ada_ids.conversation_id)
        .expect("secret");
    let mut chain = crate::protocol::v1::chain::join(
        pair.engine.suite.hmac(),
        &secret,
        crate::protocol::v1::payload::ConversationSort::DirectMessage,
        &signing,
    )
    .expect("join");
    chain.packet_seq = crate::protocol::v1::PacketSeq::from_u64(7);
    {
        let chains = pair
            .ada
            .established_mut(pair.ada_ids.conversation_id)
            .expect("row");
        chains
            .send
            .insert(crate::protocol::v1::Actor::signing(signing), chain);
    }
    pair.bob = pair
        .engine
        .send_text(pair.bob, &pair.rng, pair.bob_ids, "from-bob", None)
        .expect("bob")
        .state;
    let writes = pair.engine.poll(&pair.bob).expect("bp").write_durable;
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    let epoch = pair
        .ada
        .established(pair.ada_ids.conversation_id)
        .and_then(|c| c.send.values().next())
        .map(|chain| chain.epoch.as_u64())
        .unwrap_or(0);
    assert_eq!(epoch, 1, "an XOR-ack that is the 8th durable packet mixes");
}

#[test]
fn poll_keeps_a_kicked_member_persist_tag_for_catch_up() {
    let (mut pair, gid) = group_live_pair();
    pair.bob = pair
        .engine
        .send_text(
            pair.bob,
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: gid,
            },
            "before-kick",
            None,
        )
        .expect("text")
        .state;
    let held = pair.engine.poll(&pair.bob).expect("t").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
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
    let poll = pair.engine.poll(&pair.ada).expect("poll");
    assert!(
        held.iter().all(|write| {
            poll.list
                .iter()
                .chain(poll.listen_durable.iter())
                .any(|loc| loc.tag == write.tag)
        }),
        "poll still lists a kicked member persist tag so catch-up can fetch pre-kick packets"
    );
    let _ = GroupQuery::GroupEstablished;
}
