use super::super::EngineState;
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::{DurableBody, Hlc, TxPayload};
use crate::protocol::v1::{
    Actor, ConversationId, IdentityId, Policy, Secret, UnixSeconds, UnlockSecret, UserId,
};

use super::support::{ack_all, bare_invitee};

#[test]
fn handshake_rekey_and_packet_codec() {
    use super::super::super::chain::{fragment_body, join, mk, packed_tx, seal_packet, step};
    use super::super::super::codec::ticket_from_json;
    use super::super::super::payload::{
        ConversationSort, PacketPlain, PacketTxFragLast, Ticket, TxNotice,
    };
    use super::super::{ConversationRef, FailedReason};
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
    let ticket_s = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let notice_writes: Vec<_> = engine
        .poll(&invited.state)
        .expect("p")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let inviter = ack_all(&engine, invited.state);
    let pinned = inviter.clone();
    let ie_tick = engine.tick(EngineState::new(), 1_700_000_000).expect("it");
    let (ie_user, ie_uid) = engine.create_user(ie_tick.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let (received, _) = engine
        .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket_s)
        .expect("recv");
    let (ch, tag, _) = notice_writes[0].clone();
    let bodies: Vec<Vec<u8>> = notice_writes.iter().map(|w| w.2.clone()).collect();
    let minted = engine
        .ingest_list(received.state, &rng, ch.clone(), tag, &bodies)
        .expect("ing");
    let intro_writes: Vec<_> = engine
        .poll(&minted.state)
        .expect("ip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let sent = ack_all(&engine, minted.state);
    let intro_bodies: Vec<Vec<u8>> = intro_writes.iter().map(|w| w.2.clone()).collect();
    let inv_minted = engine
        .ingest_list(
            inviter,
            &rng,
            intro_writes[0].0.clone(),
            intro_writes[0].1,
            &intro_bodies,
        )
        .expect("iing");
    let inv_intro_writes: Vec<_> = engine
        .poll(&inv_minted.state)
        .expect("iip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let inv_conf = ack_all(&engine, inv_minted.state);
    let delayed = engine.tick(EngineState::new(), 1_700_000_000).expect("dt");
    let (du, duid) = engine.create_user(delayed.state, &rng).expect("du");
    let (di, diid) = engine
        .create_identity(du.state, &rng, duid, Policy::Classic)
        .expect("di");
    let (drecv, _dcid) = engine
        .receive_ticket(di.state, &rng, duid, diid, &ticket_s)
        .expect("drecv");
    let got_notice = engine
        .ingest_list(drecv.state, &rng, ch.clone(), tag, &bodies)
        .expect("dn");
    let named_ie = engine
        .set_display_name(got_notice.state, &rng, duid, diid, "Cyd")
        .expect("setn");
    let packed = engine.suite.b64u().decode(&ticket_s).expect("dec");
    let canonical = engine
        .suite
        .compress()
        .decompress(
            &packed,
            super::super::super::payload::TICKET_MAX_UNCOMPRESSED,
        )
        .expect("z");
    let json = engine.suite.canonical_json().decode(&canonical).expect("j");
    let ticket = ticket_from_json(engine.suite.b64u(), &json).expect("tk");
    let other_notice = TxPayload::Notice(TxNotice {
        policy: Policy::Classic,
        intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![0; 32]),
        persistents: ticket.persistents.clone(),
        ephemerals: Vec::new(),
        expires: UnixSeconds::from_u64(1_800_000_001),
    });
    let _ = (sent, inv_intro_writes);
    let mut rk = EngineState::new();
    rk.put_dm_inviter(
        UserId::from_bytes([0; 32]),
        IdentityId::from_bytes([0; 32]),
        ConversationId::from_bytes([1; 32]),
        super::super::party::InviterPhase::Failed {
            ticket: Ticket {
                secret: Secret::from_bytes([0; 32]),
                persistents: Vec::new(),
                expires: UnixSeconds::from_u64(0),
            },
            list_from: crate::protocol::v1::TimeBin::from_u64(0),
            reason: super::super::party::HandshakeFailure::NoticeUnlockFailed,
        },
    );
    rk.put_skipped(
        ConversationId::from_bytes([1; 32]),
        Actor::handshake(),
        super::super::super::chain::CachedMk {
            mk: super::super::super::chain::MessageKey::from_bytes([2; 32]),
            expires_at: UnixSeconds::from_u64(9),
            tx_id: None,
        },
    );
    rk.frags.insert(
        Tag::from_bytes([4; 32]),
        super::super::state::FragSet {
            conversation_id: ConversationId::from_bytes([9; 32]),
            parts: Default::default(),
            last_i: None,
        },
    );
    let dummy = super::super::super::chain::SendChain {
        root: super::super::super::chain::ChainRoot::from_bytes([0; 32]),
        c: super::super::super::chain::ChainKey::from_bytes([0; 32]),
        epoch: crate::protocol::v1::PacketEpoch::from_u64(0),
        packet_seq: crate::protocol::v1::PacketSeq::from_u64(0),
    };
    rk.put_send_chain(
        ConversationId::from_bytes([1; 32]),
        Actor::handshake(),
        dummy.clone(),
    );
    rk.put_recv_chain(
        ConversationId::from_bytes([1; 32]),
        Actor::handshake(),
        dummy,
    );
    rk.put_last_ack(
        ConversationId::from_bytes([1; 32]),
        Actor::signing(vec![1]),
        std::collections::BTreeSet::new(),
    );
    super::super::helpers::rekey_conversation(
        &mut rk,
        ConversationId::from_bytes([1; 32]),
        ConversationId::from_bytes([2; 32]),
    );
    assert_eq!(
        rk.failed(ConversationId::from_bytes([2; 32])),
        Some(FailedReason::NoticeUnlockFailed)
    );
    assert!(rk.is_inviter(ConversationId::from_bytes([2; 32])));
    let parent = ConversationId::from_bytes([8; 32]);
    let child_rk = ConversationId::from_bytes([9; 32]);
    rk.put_dm_inviter(
        UserId::from_bytes([0; 32]),
        IdentityId::from_bytes([0; 32]),
        parent,
        super::super::party::InviterPhase::InviteCreated {
            ticket: ticket.clone(),
            intake: crate::protocol::v1::KeyPair::from_parts(vec![1; 32], vec![2; 32]),
            list_from: crate::protocol::v1::TimeBin::from_u64(0),
        },
    );
    rk.put_dm(
        UserId::from_bytes([0; 32]),
        IdentityId::from_bytes([0; 32]),
        child_rk,
        super::super::state::IdentityNode::direct(Secret::from_bytes([7; 32]), parent),
    );
    super::super::helpers::rekey_conversation(
        &mut rk,
        child_rk,
        ConversationId::from_bytes([10; 32]),
    );
    super::super::helpers::rekey_conversation(
        &mut rk,
        parent,
        ConversationId::from_bytes([11; 32]),
    );
    engine
        .handshake_ingest_gate(&mut pinned.clone(), cid, &TxPayload::Confirm)
        .expect("g8");
    engine
        .try_mint_inviter_intro(&mut inv_conf.clone(), &rng, cid)
        .expect("hasintro");
    let secret = ticket.secret;
    let mut chain = named_ie
        .state
        .chains(cid)
        .and_then(|c| c.recv.get(&Actor::handshake()).cloned())
        .expect("rc");
    let clash_body = DurableBody {
        conversation_id: cid,
        hlc: Hlc {
            wall_ms: 0,
            counter: 0,
        },
        payload: other_notice,
    };
    let packed_clash = packed_tx(&engine.suite, &clash_body);
    let clash_tx = engine.tx_id(&secret, &clash_body.payload);
    let pkts = fragment_body(
        &engine.suite,
        &packed_clash,
        clash_tx,
        Tag::from_bytes([0; 32]),
        chain.packet_seq.as_u64(),
        &[],
    )
    .expect("fr");
    let mut clash_ing = named_ie.state.clone();
    for pkt in pkts {
        let sealed =
            seal_packet(&engine.suite, &rng, &mk(engine.suite.hmac(), &chain), &pkt).expect("sl");
        clash_ing = engine
            .ingest_packet(clash_ing, &rng, ch.clone(), tag, &sealed)
            .expect("cling")
            .state;
        chain = step(engine.suite.hmac(), &chain);
    }
    assert_eq!(clash_ing.failed(cid), Some(FailedReason::NoticeConflict));
    let codec_chain = join(
        engine.suite.hmac(),
        &secret,
        ConversationSort::HandshakeDm,
        &[],
    )
    .expect("jnc");
    let b_codec = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &codec_chain),
        &PacketPlain::TxFragLast(PacketTxFragLast {
            actor_id: Vec::new(),
            packet_seq: 0,
            tx_id: Tag::from_bytes([0x55; 32]),
            frag_i: 0,
            frag: vec![0xfe, 0xfd, 1],
            set_xor: Tag::from_bytes([0; 32]),
        }),
    )
    .expect("scodec");
    let codec_tick = engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("tco")
        .state;
    let (codec_state, codec_uid, codec_iid) = bare_invitee(&engine, &rng, codec_tick);
    let (recv_codec, _) = engine
        .receive_ticket(codec_state, &rng, codec_uid, codec_iid, &ticket_s)
        .expect("rco");
    engine
        .ingest_packet(recv_codec.state, &rng, ch, tag, &b_codec)
        .expect("ico");
    engine.lock();
}
