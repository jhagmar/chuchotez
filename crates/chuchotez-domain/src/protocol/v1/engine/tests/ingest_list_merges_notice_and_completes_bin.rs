use super::super::{ConversationRef, EngineState};
use super::support::bare_invitee;
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::{DurableBody, Hlc, TxPayload};
use crate::protocol::v1::{EngineError, Policy, UnlockSecret};

#[test]
fn ingest_list_merges_notice_and_completes_bin() {
    use super::super::super::chain::{join, mk, seal_packet, step};
    use super::super::super::codec::ticket_from_json;
    use super::super::super::payload::{
        ConversationSort, PacketPlain, PacketTxFragLast, PacketTxFragMore, PacketXorAck,
        TICKET_MAX_UNCOMPRESSED,
    };
    use super::super::{Conversation, FailedReason, Handshake, HandshakeInvitee};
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
    let (invitee, ie_uid, ie_iid) = bare_invitee(&engine, &rng, invitee_tick.state);
    let (received, placeholder) = engine
        .receive_ticket(invitee, &rng, ie_uid, ie_iid, &ticket_s)
        .expect("recv");
    assert!(matches!(
        engine
            .get_conversation(&received.state, ie_uid, ie_iid, placeholder)
            .expect("q0"),
        Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::TicketReceived))
    ));
    let empty = engine
        .ingest_list(received.state.clone(), &rng, w.channel.clone(), w.tag, &[])
        .expect("empty");
    assert!(matches!(
        engine
            .get_conversation(&empty.state, ie_uid, ie_iid, placeholder)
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
        .list_conversations(&ingested.state, ie_uid, ie_iid)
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
    assert!(!again.persist().is_empty());
    let snap = engine.fold(ingested.state.clone()).expect("fold");
    let restored = engine.apply_folded(&snap.snapshot).expect("af");
    assert_eq!(
        restored.recv_chain_seq(&cid),
        ingested.state.recv_chain_seq(&cid)
    );
    assert!(matches!(
        engine
            .get_conversation(&restored, ie_uid, ie_iid, cid)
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
        actor_id: Vec::new(),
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
    let failed = engine
        .ingest_list(collide, &rng, w.channel.clone(), w.tag, &bodies)
        .expect("equivocation stores Failed");
    assert!(failed.state.failed(cid).is_some());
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
    let (invitee2, ie_uid2, ie_iid2) = bare_invitee(&engine, &rng, invitee2);
    let (recv2, ph2) = engine
        .receive_ticket(invitee2, &rng, ie_uid2, ie_iid2, &ticket_s)
        .expect("r2");
    let partial = engine
        .ingest_packet(recv2.state, &rng, w.channel.clone(), w.tag, &b_more)
        .expect("more");
    assert!(matches!(
        engine
            .get_conversation(&partial.state, ie_uid2, ie_iid2, ph2)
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
            .get_conversation(&skip_first.state, ie_uid2, ie_iid2, ph2)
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
    let invitee3_tick = engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("t3")
        .state;
    let (invitee3_state, ie_uid3, ie_iid3) = bare_invitee(&engine, &rng, invitee3_tick);
    let invitee3 = engine
        .receive_ticket(invitee3_state, &rng, ie_uid3, ie_iid3, &ticket_s)
        .expect("r3");
    let skipped = engine
        .ingest_packet(invitee3.0.state, &rng, w.channel.clone(), w.tag, &b_xor)
        .expect("xor");
    assert!(matches!(
        engine
            .get_conversation(&skipped.state, ie_uid3, ie_iid3, invitee3.1)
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
            .get_conversation(&bad.state, ie_uid3, ie_iid3, invitee3.1)
            .expect("qbad"),
        Conversation::HandshakeDm(Handshake::Failed(FailedReason::NoticeUnlockFailed))
    ));
    engine.lock();
}

#[test]
fn ingest_list_of_an_empty_established_snapshot_completes_the_bin() {
    let mut pair = super::support::established_pair();
    let loc = pair
        .engine
        .poll(&pair.bob)
        .expect("poll")
        .list
        .into_iter()
        .next()
        .expect("list");
    pair.engine
        .ingest_list(pair.bob, &pair.rng, loc.channel, loc.tag, &[])
        .expect("an empty established list snapshot completes that bin");
}
