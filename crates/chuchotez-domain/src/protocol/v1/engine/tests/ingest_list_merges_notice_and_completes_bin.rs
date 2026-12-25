use super::super::{ConversationRef, EngineState};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::{DurableBody, Hlc, TxPayload};
use crate::protocol::v1::{
    Actor, ConversationId, EngineError, IdentityId, Policy, UnixSeconds, UnlockSecret, UserId,
};

#[test]
fn ingest_list_merges_notice_and_completes_bin() {
    use super::super::super::chain::{join, mk, seal_packet, step};
    use super::super::super::codec::ticket_from_json;
    use super::super::super::payload::{
        ConversationSort, PacketPlain, PacketTxFragLast, PacketTxFragMore, PacketXorAck,
        TICKET_MAX_UNCOMPRESSED,
    };
    use super::super::{Conversation, FailedReason, Handshake, HandshakeInvitee, HandshakeInviter};
    use crate::protocol::v1::Tag;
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
    let (invited, cid) = engine
        .create_invite(created.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: cid,
    };
    let ticket_s = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let poll = engine.poll(&invited.state).expect("p");
    assert_eq!(poll.listen_durable.len(), 3);
    assert!(poll.listen_ephemeral.is_empty());
    assert!(poll.list.len() >= 3);
    for i in 1..poll.list.len() {
        let a = &poll.list[i - 1];
        let b = &poll.list[i];
        assert!(
            a.channel.kind().as_str() < b.channel.kind().as_str()
                || a.channel.kind().as_str() == b.channel.kind().as_str()
                    && (a.channel.address().as_str() < b.channel.address().as_str()
                        || a.channel.address().as_str() == b.channel.address().as_str()
                            && a.tag.as_bytes() <= b.tag.as_bytes())
        );
    }
    let w = &poll.write_durable[0];
    let bodies: Vec<Vec<u8>> = poll.write_durable.iter().map(|x| x.body.clone()).collect();
    let invitee_tick = engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("itick");
    let (received, placeholder) = engine
        .receive_ticket(invitee_tick.state, &rng, uid, iid, &ticket_s)
        .expect("recv");
    assert!(matches!(
        engine
            .get_conversation(&received.state, uid, iid, placeholder)
            .expect("q0"),
        Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::TicketReceived))
    ));
    let empty = engine
        .ingest_list(received.state.clone(), &rng, w.channel.clone(), w.tag, &[])
        .expect("empty");
    assert!(matches!(
        engine
            .get_conversation(&empty.state, uid, iid, placeholder)
            .expect("q1"),
        Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::TicketReceived))
    ));
    assert_eq!(
        engine
            .ingest_packet(
                empty.state.clone(),
                &rng,
                w.channel.clone(),
                crate::protocol::v1::Tag::from_bytes([0; 32]),
                &bodies[0]
            )
            .unwrap_err(),
        EngineError::UnknownTag
    );
    let ingested = engine
        .ingest_list(empty.state, &rng, w.channel.clone(), w.tag, &bodies)
        .expect("ing");
    assert!(!ingested.persist().is_empty());
    let rows = engine
        .list_conversations(&ingested.state, uid, iid)
        .expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].conversation_id, cid);
    assert!(matches!(
        rows[0].conversation,
        Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::InviteReceived {
            policy: Policy::Classic,
            ..
        }))
    ));
    assert!(ingested.state.recv_chain_seq(&cid).is_some());
    let again = engine
        .ingest_list(
            ingested.state.clone(),
            &rng,
            w.channel.clone(),
            w.tag,
            &bodies,
        )
        .expect("dup");
    assert!(again.persist().is_empty());
    let snap = engine.fold(ingested.state.clone()).expect("fold");
    let restored = engine.apply_folded(&snap.snapshot).expect("af");
    assert_eq!(
        restored.recv_chain_seq(&cid),
        ingested.state.recv_chain_seq(&cid)
    );
    assert!(matches!(
        engine
            .get_conversation(&restored, uid, iid, cid)
            .expect("qr"),
        Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::InviteReceived { .. }))
    ));
    let mut outside = ingested.state.clone();
    let extra = Tag::from_bytes([0x11; 32]);
    outside
        .insert_body(
            extra,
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
    outside.persist_log.insert(outside.next_seq, extra);
    outside.next_seq = outside.next_seq.saturating_add(1);
    assert_eq!(engine.fold(outside).unwrap_err(), EngineError::WrongPhase);
    let xor_match = PacketPlain::XorAck(PacketXorAck {
        actor_id: vec![9],
        packet_seq: ingested.state.recv_chain_seq(&cid).expect("rseq"),
        set_xor: super::super::super::chain::set_xor_for(ingested.state.body_pairs(), cid),
    });
    let packed_t = engine.suite.b64u().decode(&ticket_s).expect("dect");
    let canonical_t = engine
        .suite
        .compress()
        .decompress(&packed_t, TICKET_MAX_UNCOMPRESSED)
        .expect("zt");
    let json_t = engine
        .suite
        .canonical_json()
        .decode(&canonical_t)
        .expect("jt");
    let ticket_m = ticket_from_json(engine.suite.b64u(), &json_t).expect("ticketm");
    let mut ack_chain = join(
        engine.suite.hmac(),
        &ticket_m.secret,
        ConversationSort::HandshakeDm,
        &[],
    )
    .expect("joinm");
    for _ in 0..ingested.state.recv_chain_seq(&cid).expect("rseq2") {
        ack_chain = step(engine.suite.hmac(), &ack_chain);
    }
    let b_match = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &ack_chain),
        &xor_match,
    )
    .expect("smatch");
    let matched = engine
        .ingest_packet(
            ingested.state.clone(),
            &rng,
            w.channel.clone(),
            w.tag,
            &b_match,
        )
        .expect("xmatch");
    assert!(matched.state.has_last_acks());
    engine.fold(matched.state.clone()).expect("2ack");
    let eph = crate::protocol::v1::EphemeralChannel::new(
        crate::protocol::v1::Kind::try_from("webrtc").expect("ek"),
        crate::protocol::v1::Address::try_from("https://eph.example").expect("ea"),
    );
    assert_eq!(
        engine
            .ingest_ephemeral_packet(matched.state.clone(), &rng, eph, w.tag, &b_match)
            .unwrap_err(),
        EngineError::UnknownTag
    );
    let mut collide = ingested.state.clone();
    let notice_id = collide
        .body_pairs()
        .into_iter()
        .find(|(_, b)| matches!(b.payload, TxPayload::Notice(_)))
        .expect("nid")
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
    assert_eq!(
        engine
            .ingest_list(collide, &rng, w.channel.clone(), w.tag, &bodies)
            .unwrap_err(),
        EngineError::Equivocation
    );
    let mut listed = ingested.state.clone();
    let locators = engine.poll(&listed).expect("pl").list;
    for loc in locators {
        listed = engine
            .ingest_list(listed, &rng, loc.channel, loc.tag, &[])
            .expect("catch")
            .state;
    }
    assert_eq!(engine.poll(&listed).expect("pl2").list.len(), 3);
    listed = engine
        .ingest_list(listed, &rng, w.channel.clone(), w.tag, &[])
        .expect("againw")
        .state;
    let far = engine.tick(listed, 1_700_000_000 + 80 * 3600).expect("far");
    let fp = engine.poll(&far.state).expect("fpoll");
    assert!(fp.list.len() > 3);
    engine
        .ingest_list(
            far.state,
            &rng,
            fp.list[0].channel.clone(),
            fp.list[0].tag,
            &[],
        )
        .expect("prune");
    let packed = engine.suite.b64u().decode(&ticket_s).expect("dec");
    let canonical = engine
        .suite
        .compress()
        .decompress(&packed, TICKET_MAX_UNCOMPRESSED)
        .expect("z");
    let json = engine.suite.canonical_json().decode(&canonical).expect("j");
    let ticket = ticket_from_json(engine.suite.b64u(), &json).expect("ticket");
    let chain = join(
        engine.suite.hmac(),
        &ticket.secret,
        ConversationSort::HandshakeDm,
        &[],
    )
    .expect("join");
    let tx_id = notice_id;
    let more = PacketPlain::TxFragMore(PacketTxFragMore {
        actor_id: Vec::new(),
        packet_seq: 0,
        tx_id,
        frag_i: 0,
        frag: vec![1],
    });
    let last = PacketPlain::TxFragLast(PacketTxFragLast {
        actor_id: Vec::new(),
        packet_seq: 1,
        tx_id,
        frag_i: 1,
        frag: vec![2],
        set_xor: Tag::from_bytes([0; 32]),
    });
    let b_more =
        seal_packet(&engine.suite, &rng, &mk(engine.suite.hmac(), &chain), &more).expect("sm");
    let chain1 = step(engine.suite.hmac(), &chain);
    let b_last = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &chain1),
        &last,
    )
    .expect("sl");
    let invitee2 = engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("t2")
        .state;
    let (recv2, ph2) = engine
        .receive_ticket(invitee2, &rng, uid, iid, &ticket_s)
        .expect("r2");
    let partial = engine
        .ingest_packet(recv2.state, &rng, w.channel.clone(), w.tag, &b_more)
        .expect("more");
    assert!(matches!(
        engine
            .get_conversation(&partial.state, uid, iid, ph2)
            .expect("qp"),
        Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::TicketReceived))
    ));
    let fold_partial = engine.fold(partial.state.clone()).expect("fp");
    let restored_partial = engine.apply_folded(&fold_partial.snapshot).expect("afp");
    let skip_first = engine
        .ingest_packet(restored_partial, &rng, w.channel.clone(), w.tag, &b_last)
        .expect("last");
    assert!(matches!(
        engine
            .get_conversation(&skip_first.state, uid, iid, ph2)
            .expect("ql"),
        Conversation::HandshakeDm(Handshake::Failed(FailedReason::NoticeUnlockFailed))
    ));
    engine
        .apply_folded(&engine.fold(skip_first.state.clone()).expect("skf").snapshot)
        .expect("skaf");
    let xor = PacketPlain::XorAck(PacketXorAck {
        actor_id: Vec::new(),
        packet_seq: 0,
        set_xor: Tag::from_bytes([1; 32]),
    });
    let b_xor =
        seal_packet(&engine.suite, &rng, &mk(engine.suite.hmac(), &chain), &xor).expect("sx");
    let invitee3 = engine
        .receive_ticket(
            engine
                .tick(EngineState::new(), 1_700_000_000)
                .expect("t3")
                .state,
            &rng,
            uid,
            iid,
            &ticket_s,
        )
        .expect("r3");
    let skipped = engine
        .ingest_packet(invitee3.0.state, &rng, w.channel.clone(), w.tag, &b_xor)
        .expect("xor");
    assert!(matches!(
        engine
            .get_conversation(&skipped.state, uid, iid, invitee3.1)
            .expect("qx"),
        Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::TicketReceived))
    ));
    let bad_last = PacketPlain::TxFragLast(PacketTxFragLast {
        actor_id: Vec::new(),
        packet_seq: 0,
        tx_id: Tag::from_bytes([9; 32]),
        frag_i: 0,
        frag: b"not-json".to_vec(),
        set_xor: Tag::from_bytes([0; 32]),
    });
    let b_bad = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &chain),
        &bad_last,
    )
    .expect("sb");
    let bad = engine
        .ingest_packet(skipped.state, &rng, w.channel.clone(), w.tag, &b_bad)
        .expect("bad");
    assert!(matches!(
        engine
            .get_conversation(&bad.state, uid, iid, invitee3.1)
            .expect("qbad"),
        Conversation::HandshakeDm(Handshake::Failed(FailedReason::NoticeUnlockFailed))
    ));
    let (sync_ok, sid) = engine
        .create_sync_invite(
            invited.state.clone(),
            &rng,
            Policy::Classic,
            1_900_000_000,
            "phone",
            None,
        )
        .expect("sync");
    let sync_ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: sid,
    };
    let sync_ticket = engine
        .ticket_host_string(&sync_ok.state, &sync_ids)
        .expect("st");
    let sync_poll = engine.poll(&sync_ok.state).expect("sp");
    let dm_tags: Vec<_> = poll.write_durable.iter().map(|w| w.tag).collect();
    let sync_writes: Vec<_> = sync_poll
        .write_durable
        .iter()
        .filter(|w| !dm_tags.iter().any(|t| t == &w.tag))
        .cloned()
        .collect();
    let mut acked = sync_ok.state.clone();
    for write in &sync_poll.write_durable {
        acked = engine
            .write_ack(acked, write.channel.clone(), write.tag, &write.body)
            .expect("sack")
            .state;
    }
    assert!(matches!(
        engine.get_conversation(&acked, uid, iid, sid).expect("sq"),
        Conversation::HandshakeSync(Handshake::Inviter(HandshakeInviter::NoticePinned { .. }))
    ));
    let sync_invitee = engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("stt")
        .state;
    let (sync_recv, _) = engine
        .receive_sync_ticket(sync_invitee, &rng, &sync_ticket)
        .expect("srt");
    let sw = &sync_writes[0];
    let sync_bodies: Vec<Vec<u8>> = sync_writes.iter().map(|x| x.body.clone()).collect();
    let sync_ing = engine
        .ingest_list(
            sync_recv.state,
            &rng,
            sw.channel.clone(),
            sw.tag,
            &sync_bodies,
        )
        .expect("si");
    let sync_rows = engine
        .list_conversations(
            &sync_ing.state,
            UserId::from_bytes([0; 32]),
            IdentityId::from_bytes([0; 32]),
        )
        .expect("srows");
    assert!(matches!(
        sync_rows[0].conversation,
        Conversation::HandshakeSync(Handshake::Invitee(HandshakeInvitee::InviteReceived {
            policy: Policy::Classic,
            ..
        }))
    ));
    let mut leave_state = sync_ing.state.clone();
    leave_state.put_skipped(
        sid,
        Actor::handshake(),
        super::super::super::chain::CachedMk {
            mk: super::super::super::chain::MessageKey::from_bytes([2; 32]),
            expires_at: UnixSeconds::from_u64(u64::MAX),
            tx_id: None,
        },
    );
    engine.leave_sync(leave_state, &rng).expect("lsing");
    let disagree = PacketPlain::TxFragMore(PacketTxFragMore {
        actor_id: Vec::new(),
        packet_seq: 0,
        tx_id,
        frag_i: 0,
        frag: b"aaaa".to_vec(),
    });
    let b_dis = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &chain),
        &disagree,
    )
    .expect("sd");
    let (recv_dis, _) = engine
        .receive_ticket(
            engine
                .tick(EngineState::new(), 1_700_000_000)
                .expect("td")
                .state,
            &rng,
            uid,
            iid,
            &ticket_s,
        )
        .expect("rd");
    let first_dis = engine
        .ingest_packet(recv_dis.state, &rng, w.channel.clone(), w.tag, &b_more)
        .expect("d1");
    let disagree2 = PacketPlain::TxFragMore(PacketTxFragMore {
        actor_id: Vec::new(),
        packet_seq: 0,
        tx_id,
        frag_i: 0,
        frag: b"bbbb".to_vec(),
    });
    let b_dis2 = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &chain),
        &disagree2,
    )
    .expect("sd2");
    assert_eq!(
        engine
            .ingest_packet(first_dis.state, &rng, w.channel.clone(), w.tag, &b_dis2)
            .unwrap_err(),
        EngineError::Equivocation
    );
    let _ = b_dis;
    assert_eq!(
        engine
            .ingest_list(
                ingested.state.clone(),
                &rng,
                w.channel.clone(),
                crate::protocol::v1::Tag::from_bytes([2; 32]),
                &[]
            )
            .unwrap_err(),
        EngineError::UnknownTag
    );
    let other = crate::protocol::v1::DurableChannel::new(
        crate::protocol::v1::Kind::try_from("blossom").expect("k"),
        crate::protocol::v1::Address::try_from("https://blob.example").expect("a"),
    );
    assert_eq!(
        engine
            .ingest_list(ingested.state.clone(), &rng, other, w.tag, &[])
            .unwrap_err(),
        EngineError::UnknownTag
    );
    let last_hi = PacketPlain::TxFragLast(PacketTxFragLast {
        actor_id: Vec::new(),
        packet_seq: 0,
        tx_id,
        frag_i: 2,
        frag: vec![1],
        set_xor: Tag::from_bytes([0; 32]),
    });
    let last_hi2 = PacketPlain::TxFragLast(PacketTxFragLast {
        actor_id: Vec::new(),
        packet_seq: 0,
        tx_id,
        frag_i: 3,
        frag: vec![1],
        set_xor: Tag::from_bytes([0; 32]),
    });
    let b_hi = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &chain),
        &last_hi,
    )
    .expect("shi");
    let b_hi2 = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &chain),
        &last_hi2,
    )
    .expect("shi2");
    let (recv_hi, _) = engine
        .receive_ticket(
            engine
                .tick(EngineState::new(), 1_700_000_000)
                .expect("thi")
                .state,
            &rng,
            uid,
            iid,
            &ticket_s,
        )
        .expect("rhi");
    let partial_hi = engine
        .ingest_packet(recv_hi.state, &rng, w.channel.clone(), w.tag, &b_hi)
        .expect("hi");
    let _ = engine.fold(partial_hi.state.clone()).expect("fhi");
    engine
        .apply_folded(
            &engine
                .fold(partial_hi.state.clone())
                .expect("fhi2")
                .snapshot,
        )
        .expect("afhi");
    assert_eq!(
        engine
            .ingest_packet(partial_hi.state, &rng, w.channel.clone(), w.tag, &b_hi2)
            .unwrap_err(),
        EngineError::Equivocation
    );
    let too_big = PacketPlain::TxFragLast(PacketTxFragLast {
        actor_id: Vec::new(),
        packet_seq: 0,
        tx_id: Tag::from_bytes([7; 32]),
        frag_i: super::super::super::chain::MAX_FRAGS,
        frag: vec![1],
        set_xor: Tag::from_bytes([0; 32]),
    });
    let b_big = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &chain),
        &too_big,
    )
    .expect("sbig");
    let (recv_big, _) = engine
        .receive_ticket(
            engine
                .tick(EngineState::new(), 1_700_000_000)
                .expect("tbig")
                .state,
            &rng,
            uid,
            iid,
            &ticket_s,
        )
        .expect("rbig");
    engine
        .ingest_packet(recv_big.state, &rng, w.channel.clone(), w.tag, &b_big)
        .expect("big");
    let b_null = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &chain),
        &PacketPlain::TxFragLast(PacketTxFragLast {
            actor_id: Vec::new(),
            packet_seq: 0,
            tx_id: Tag::from_bytes([6; 32]),
            frag_i: 0,
            frag: b"null".to_vec(),
            set_xor: Tag::from_bytes([0; 32]),
        }),
    )
    .expect("snull");
    let (recv_null, _) = engine
        .receive_ticket(
            engine
                .tick(EngineState::new(), 1_700_000_000)
                .expect("tnull")
                .state,
            &rng,
            uid,
            iid,
            &ticket_s,
        )
        .expect("rnull");
    engine
        .ingest_packet(recv_null.state, &rng, w.channel.clone(), w.tag, &b_null)
        .expect("inull");
    let (recv_cache, phc) = engine
        .receive_ticket(
            engine
                .tick(EngineState::new(), 1_700_000_000)
                .expect("tc")
                .state,
            &rng,
            uid,
            iid,
            &ticket_s,
        )
        .expect("rc");
    let cached_first = engine
        .ingest_packet(recv_cache.state, &rng, w.channel.clone(), w.tag, &b_last)
        .expect("clast");
    let cached_second = engine
        .ingest_packet(cached_first.state, &rng, w.channel.clone(), w.tag, &b_more)
        .expect("cmore");
    assert!(matches!(
        engine
            .get_conversation(&cached_second.state, uid, iid, phc)
            .expect("qc"),
        Conversation::HandshakeDm(Handshake::Failed(FailedReason::NoticeUnlockFailed))
    ));
    engine
        .apply_folded(
            &engine
                .fold(cached_second.state.clone())
                .expect("cf")
                .snapshot,
        )
        .expect("caf");
    engine
        .tick(cached_second.state, 1_700_000_000 + 172_801)
        .expect("texp");
    let mut named = ingested.state.clone();
    let _ = named.insert_body(
        Tag::from_bytes([0; 32]),
        DurableBody {
            conversation_id: cid,
            hlc: Hlc {
                wall_ms: 0,
                counter: 0,
            },
            payload: TxPayload::EngineCreateUser { user_id: uid },
        },
    );
    assert!(matches!(
        engine.get_conversation(&named, uid, iid, cid).expect("qn"),
        Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::InviteReceived { .. }))
    ));
    let mut eph_state = ingested.state.clone();
    eph_state.eph_writes.push(super::super::EphemeralWrite {
        channel: crate::protocol::v1::EphemeralChannel::new(
            crate::protocol::v1::Kind::try_from("webrtc").expect("wk"),
            crate::protocol::v1::Address::try_from("https://eph.example").expect("wa"),
        ),
        tag: Tag::from_bytes([4; 32]),
        body: vec![0; crate::protocol::v1::PACKET_LEN],
    });
    eph_state.eph_writes.push(super::super::EphemeralWrite {
        channel: crate::protocol::v1::EphemeralChannel::new(
            crate::protocol::v1::Kind::try_from("webrtc").expect("wk2"),
            crate::protocol::v1::Address::try_from("wss://eph.example").expect("wa2"),
        ),
        tag: Tag::from_bytes([5; 32]),
        body: vec![0; crate::protocol::v1::PACKET_LEN],
    });
    eph_state.eph_writes.push(super::super::EphemeralWrite {
        channel: crate::protocol::v1::EphemeralChannel::new(
            crate::protocol::v1::Kind::try_from("webrtc").expect("wk3"),
            crate::protocol::v1::Address::try_from("https://eph.example").expect("wa3"),
        ),
        tag: Tag::from_bytes([6; 32]),
        body: vec![0; crate::protocol::v1::PACKET_LEN],
    });
    let _ = engine.poll(&eph_state).expect("peph");
    let mut drain = ingested.state.clone();
    for progress in drain.bin_progress.values_mut() {
        progress.watermark = Some(crate::protocol::v1::TimeBin::from_u64(472_220));
        progress
            .completed
            .insert(crate::protocol::v1::TimeBin::from_u64(472_221));
    }
    let drained = engine
        .ingest_list(drain, &rng, w.channel.clone(), w.tag, &[])
        .expect("drain");
    engine
        .apply_folded(&engine.fold(drained.state).expect("fdrain").snapshot)
        .expect("afdrain");
    assert_eq!(
        engine
            .reject_established(sync_ok.state.clone(), &rng, sync_ids)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let dummy_more = PacketPlain::TxFragMore(PacketTxFragMore {
        actor_id: Vec::new(),
        packet_seq: 1,
        tx_id: Tag::from_bytes([8; 32]),
        frag_i: 0,
        frag: vec![1],
    });
    let chain1 = step(engine.suite.hmac(), &chain);
    let b_dummy = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &chain1),
        &dummy_more,
    )
    .expect("sdummy");
    let (recv_rk, ph_rk) = engine
        .receive_ticket(
            engine
                .tick(EngineState::new(), 1_700_000_000)
                .expect("trk")
                .state,
            &rng,
            uid,
            iid,
            &ticket_s,
        )
        .expect("rrk");
    let with_frag = engine
        .ingest_packet(recv_rk.state, &rng, w.channel.clone(), w.tag, &b_dummy)
        .expect("idummy");
    assert!(!with_frag.state.frags.is_empty());
    let mut with_frag_state = with_frag.state;
    with_frag_state.frags.insert(
        Tag::from_bytes([9; 32]),
        super::super::state::FragSet {
            conversation_id: ConversationId::from_bytes([1; 32]),
            parts: std::collections::BTreeMap::new(),
            last_i: None,
        },
    );
    let _ = super::super::helpers::sort32(&[0; 32], &[1; 32]);
    let _ = super::super::helpers::sort32(&[1; 32], &[0; 32]);
    let _ = super::super::helpers::take_shared32(vec![1]);
    with_frag_state.put_skipped(
        ph_rk,
        Actor::handshake(),
        super::super::super::chain::CachedMk {
            mk: super::super::super::chain::MessageKey::from_bytes([3; 32]),
            expires_at: UnixSeconds::from_u64(u64::MAX),
            tx_id: None,
        },
    );
    with_frag_state.put_skipped(
        ph_rk,
        Actor::signing(vec![7; 8]),
        super::super::super::chain::CachedMk {
            mk: super::super::super::chain::MessageKey::from_bytes([6; 32]),
            expires_at: UnixSeconds::from_u64(u64::MAX),
            tx_id: None,
        },
    );
    let rekeyed = engine
        .ingest_list(with_frag_state, &rng, w.channel.clone(), w.tag, &bodies)
        .expect("rekeyfrag");
    let mut drop_state = invited.state.clone();
    drop_state.copy_chains_from(&rekeyed.state, cid);
    drop_state.frags = rekeyed.state.frags.clone();
    engine.delete_conversation(drop_state, ids).expect("deling");
    let eph_a = crate::protocol::v1::EphemeralChannel::new(
        crate::protocol::v1::Kind::try_from("webrtc").expect("ska"),
        crate::protocol::v1::Address::try_from("https://eph.example").expect("saa"),
    );
    let eph_b = crate::protocol::v1::EphemeralChannel::new(
        crate::protocol::v1::Kind::try_from("webrtc").expect("skb"),
        crate::protocol::v1::Address::try_from("wss://eph.example").expect("sab"),
    );
    let mut eph = vec![
        super::super::EphemeralWrite {
            channel: eph_a.clone(),
            tag: Tag::from_bytes([1; 32]),
            body: vec![0; crate::protocol::v1::PACKET_LEN],
        },
        super::super::EphemeralWrite {
            channel: eph_a,
            tag: Tag::from_bytes([2; 32]),
            body: vec![0; crate::protocol::v1::PACKET_LEN],
        },
        super::super::EphemeralWrite {
            channel: eph_b,
            tag: Tag::from_bytes([1; 32]),
            body: vec![0; crate::protocol::v1::PACKET_LEN],
        },
    ];
    super::super::helpers::sort_ephemeral_writes(&mut eph);
    engine.lock();
    assert_eq!(
        engine
            .ingest_list(ingested.state.clone(), &rng, w.channel.clone(), w.tag, &[])
            .unwrap_err(),
        EngineError::Locked
    );
}
