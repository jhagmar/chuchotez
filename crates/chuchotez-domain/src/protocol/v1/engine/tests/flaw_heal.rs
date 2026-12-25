use super::support::established_pair;
use crate::protocol::v1::Tag;
use crate::protocol::v1::payload::{PacketHealWant, PacketPlain};

#[test]
fn heal_want_on_an_established_dm_does_not_panic() {
    let mut pair = established_pair();
    let plain = PacketPlain::HealWant(PacketHealWant {
        actor_id: Vec::new(),
        packet_seq: 0,
        lo: Tag::from_bytes([0; 32]),
        hi: Tag::from_bytes([0xff; 32]),
        ids: vec![Tag::from_bytes([9; 32])],
    });
    let mut bob = pair.bob.clone();
    pair.engine
        .on_heal_packet(&mut bob, &pair.rng, pair.bob_ids.conversation_id, &plain)
        .expect("established HealWant is a typed result");
}

#[test]
fn established_heal_posts_a_retransmit_without_a_ticket() {
    let mut pair = established_pair();
    let cid = pair.ada_ids.conversation_id;
    assert!(pair.ada.ticket(cid).is_none());
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "keep", None)
        .expect("send")
        .state;
    let writes_before = pair.ada.writes.len();
    if let Some(chains) = pair.ada.chains_mut(cid) {
        chains
            .heal
            .probes
            .push(super::super::state::HealProbe::Half {
                lo: Tag::from_bytes([0; 32]),
                hi: Tag::from_bytes([0xff; 32]),
            });
    }
    pair.engine
        .reseal_due(&mut pair.ada, &pair.rng)
        .expect("reseal");
    assert!(
        pair.ada.writes.len() > writes_before || !pair.ada.eph_writes.is_empty(),
        "established heal posts probe packets"
    );
}
