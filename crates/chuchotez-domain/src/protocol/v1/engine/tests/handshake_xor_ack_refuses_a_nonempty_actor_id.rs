//! Handshake PacketXorAck carries empty actor_id.

use super::support::invitee_ready;
use crate::protocol::v1::EngineError;
use crate::protocol::v1::chain::{join, mk, seal_packet};
use crate::protocol::v1::payload::{ConversationSort, PacketPlain, PacketXorAck};

#[test]
fn handshake_xor_ack_refuses_a_nonempty_actor_id() {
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
    let packet = PacketPlain::XorAck(PacketXorAck {
        actor_id: vec![0xAB; 32],
        packet_seq: 0,
        set_xor: crate::protocol::v1::Tag::from_bytes([0; 32]),
    });
    let forged = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &chain),
        &packet,
    )
    .expect("seal");
    let channel = writes[0].0.clone();
    let tag = writes[0].1;
    assert_eq!(
        engine
            .ingest_packet(ingested.state, &rng, channel, tag, &forged)
            .unwrap_err(),
        EngineError::MalformedPayload,
        "handshake PacketXorAck carries empty actor_id"
    );
}
