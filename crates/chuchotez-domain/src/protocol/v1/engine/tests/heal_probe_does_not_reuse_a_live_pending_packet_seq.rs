//! A heal probe uses a packet_seq after the live pending send.

use super::support::{established_pair_with_ephemeral, open_eph_plain, signing_secret};
use crate::protocol::v1::payload::{ConversationSort, PacketPlain};

#[test]
fn heal_probe_does_not_reuse_a_live_pending_packet_seq() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "pending", None)
        .expect("text")
        .state;
    let pending = pair.ada.eph_writes.clone();
    let (_, ada_pk, _) = signing_secret(&pair.ada, pair.uid, pair.iid);
    let text_seq = pending
        .iter()
        .find_map(|write| {
            match open_eph_plain(
                &pair.engine,
                &pair.ada,
                pair.ada_ids.conversation_id,
                &ada_pk,
                &write.body,
            ) {
                PacketPlain::TxFragLast(last) => Some(last.packet_seq),
                PacketPlain::TxFragMore(more) => Some(more.packet_seq),
                _ => None,
            }
        })
        .expect("text seq");
    pair.engine
        .note_set_xor(
            &mut pair.ada,
            &pair.rng,
            pair.ada_ids.conversation_id,
            crate::protocol::v1::Tag::from_bytes([0x11; 32]),
        )
        .expect("heal");
    let secret = pair
        .ada
        .established_secret(pair.ada_ids.conversation_id)
        .expect("secret");
    let mut chain = crate::protocol::v1::chain::join(
        pair.engine.suite.hmac(),
        &secret,
        ConversationSort::DirectMessage,
        &ada_pk,
    )
    .expect("join");
    let mut heal_seq = None;
    for write in pair.engine.poll(&pair.ada).expect("p").write_durable {
        for _ in 0..8 {
            if let Ok(plain) = crate::protocol::v1::chain::open_plain(
                &pair.engine.suite,
                &crate::protocol::v1::chain::mk(pair.engine.suite.hmac(), &chain),
                &write.body,
            ) {
                if let PacketPlain::HealHalfXor(probe) = plain {
                    heal_seq = Some(probe.packet_seq);
                }
                break;
            }
            chain = crate::protocol::v1::chain::step(pair.engine.suite.hmac(), &chain);
        }
    }
    let heal_seq = heal_seq.expect("heal probe");
    assert_ne!(
        heal_seq, text_seq,
        "a heal probe uses a packet_seq after the live pending send"
    );
}
