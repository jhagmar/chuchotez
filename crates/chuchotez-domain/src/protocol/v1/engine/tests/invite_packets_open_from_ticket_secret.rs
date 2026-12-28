use super::super::{ConversationRef, EngineState};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::{DurableBody, Hlc, TxPayload};
use crate::protocol::v1::{Actor, ConversationId, EngineError, Policy, UnixSeconds, UnlockSecret};

#[test]
fn invite_packets_open_from_ticket_secret() {
    use super::super::super::chain::{join, open_skip_ahead};
    use super::super::super::codec::ticket_from_json;
    use super::super::super::payload::{ConversationSort, PACKET_LEN, TICKET_MAX_UNCOMPRESSED};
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
    let poll = engine.poll(&invited.state).expect("p");
    assert_eq!(poll.write_durable[0].body.len(), PACKET_LEN);
    let opened = open_skip_ahead(
        &engine.suite,
        &chain,
        &[],
        1_700_000_000,
        &poll.write_durable[0].body,
    )
    .expect("open");
    assert!(!opened.from_cache);
    let tx_id = invited
        .state
        .body_pairs()
        .into_iter()
        .find(|(_, b)| b.conversation_id == cid)
        .expect("tx")
        .0;
    let mut state = invited.state.clone();
    let seq0 = state.send_chain_seq(&cid).expect("seq");
    engine
        .post_handshake_packets(&mut state, &rng, cid, &ticket.secret, tx_id)
        .expect("again");
    assert!(state.send_chain_seq(&cid).expect("seq2") > seq0);
    let mut fold_state = invited.state.clone();
    fold_state.cover_last_acks();
    let snap = engine.fold(fold_state).expect("fsnap");
    let restored = engine.apply_folded(&snap.snapshot).expect("rsnap");
    assert_eq!(
        restored.send_chain_seq(&cid),
        invited.state.send_chain_seq(&cid)
    );
    let mut with_recv = invited.state.clone();
    if let Some(chain) = with_recv
        .chains(cid)
        .and_then(|c| c.send.values().next().cloned())
    {
        with_recv.put_recv_chain(cid, Actor::handshake(), chain);
    }
    with_recv.cover_last_acks();
    let recv_snap = engine.fold(with_recv).expect("frsnap");
    assert!(
        engine
            .apply_folded(&recv_snap.snapshot)
            .expect("rrsnap")
            .recv_chain_seq(&cid)
            .is_some()
    );
    let mut sk = invited.state.clone();
    sk.put_skipped(
        cid,
        Actor::handshake(),
        super::super::super::chain::CachedMk {
            mk: super::super::super::chain::MessageKey::from_bytes([1; 32]),
            expires_at: UnixSeconds::from_u64(u64::MAX),
            tx_id: Some(crate::protocol::v1::Tag::from_bytes([2; 32])),
        },
    );
    sk.cover_last_acks();
    engine.fold(sk).expect("fskip");
    let mut acked = invited.state.clone();
    acked.put_last_ack(
        cid,
        Actor::handshake(),
        [crate::protocol::v1::Tag::from_bytes([3; 32])]
            .into_iter()
            .collect(),
    );
    acked.cover_last_acks();
    engine.fold(acked).expect("fack");
    let ch = ticket.persistents[0].clone();
    let tag_key =
        super::super::helpers::handshake_tag_key(engine.suite.hmac(), ticket.secret.as_bytes());
    let key = super::super::helpers::progress_key(&ch, &tag_key);
    let mut bins = invited.state.clone();
    bins.bin_progress.insert(
        key,
        super::super::state::BinProgress {
            channel: ch,
            tag_key,
            watermark: Some(crate::protocol::v1::TimeBin::from_u64(2)),
            completed: [crate::protocol::v1::TimeBin::from_u64(3)]
                .into_iter()
                .collect(),
        },
    );
    bins.cover_last_acks();
    engine.fold(bins).expect("fbins");
    assert_eq!(
        engine
            .post_handshake_packets(&mut EngineState::new(), &rng, cid, &ticket.secret, tx_id,)
            .unwrap_err(),
        EngineError::NotTicked
    );
    let mut unknown = invited.state.clone();
    assert_eq!(
        engine
            .post_handshake_packets(
                &mut unknown,
                &rng,
                crate::protocol::v1::ConversationId::from_bytes([0; 32]),
                &ticket.secret,
                tx_id,
            )
            .unwrap_err(),
        EngineError::UnknownIds
    );
    let mut missing_tx = invited.state.clone();
    assert_eq!(
        engine
            .post_handshake_packets(
                &mut missing_tx,
                &rng,
                cid,
                &ticket.secret,
                crate::protocol::v1::Tag::from_bytes([0; 32]),
            )
            .unwrap_err(),
        EngineError::UnknownIds
    );
    super::super::helpers::annotate_cached_mk(
        &mut EngineState::new(),
        cid,
        &Actor::handshake(),
        &super::super::super::chain::MessageKey::from_bytes([0; 32]),
        crate::protocol::v1::Tag::from_bytes([0; 32]),
    );
    let ghost_hit = super::super::state::HandshakeHit {
        cid: ConversationId::from_bytes([0xab; 32]),
        secret: ticket.secret,
        sort: ConversationSort::HandshakeDm,
        bin: crate::protocol::v1::TimeBin::from_u64(0),
        tag_key: crate::protocol::v1::TagKey::from_bytes([0; 32]),
    };
    let mut ghost = invited.state.clone();
    engine
        .open_and_merge(
            &mut ghost,
            &rng,
            &ghost_hit,
            UnixSeconds::from_u64(1_700_000_000),
            &poll.write_durable[0].body,
            true,
        )
        .expect("ghosthit");
    let mut huge = invited.state.clone();
    assert_eq!(
        huge.insert_body(
            tx_id,
            DurableBody {
                conversation_id: cid,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Text(crate::protocol::v1::TxText {
                    body: (0..400_000)
                        .map(|i| char::from(((i * 31) % 95 + 32) as u8))
                        .collect(),
                    reply_to: None,
                    expire_at: None,
                }),
            },
        )
        .unwrap_err(),
        EngineError::WrongPhase
    );
    let dropped = engine.delete_conversation(state, &rng, ids).expect("dc");
    assert!(dropped.state.send_chain_seq(&cid).is_none());
}
