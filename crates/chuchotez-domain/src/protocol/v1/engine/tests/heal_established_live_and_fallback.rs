//! heal established live and fallback.

use super::support::{ack_all, established_pair, established_pair_with_ephemeral};
use crate::protocol::v1::Tag;
use crate::protocol::v1::chain::{
    eph_mk, join, open_plain, open_skip_ahead, seal_packet, set_xor_for, step,
};
use crate::protocol::v1::payload::{
    ConversationSort, PacketHealHalfXor, PacketHealWant, PacketPlain, TxPayload, time_bin,
};

#[test]
fn established_durable_heal_packets_are_applied() {
    use crate::protocol::v1::chain::{join, mk, seal_packet, set_xor_for};
    use crate::protocol::v1::payload::{ConversationSort, PacketPlain, PacketXorAck};
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "only-ada", None)
        .expect("text")
        .state;
    pair.ada = super::support::ack_all(&pair.engine, pair.ada);
    let bob_secret = pair
        .bob
        .established_secret(pair.bob_ids.conversation_id)
        .expect("sec");
    let (_, bob_pk, _) = super::support::signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let bob_chain = join(
        pair.engine.suite.hmac(),
        &bob_secret,
        ConversationSort::DirectMessage,
        &bob_pk,
    )
    .expect("join");
    let remote = set_xor_for(pair.bob.body_pairs(), pair.bob_ids.conversation_id);
    let ack = seal_packet(
        &pair.engine.suite,
        &pair.rng,
        &mk(pair.engine.suite.hmac(), &bob_chain),
        &PacketPlain::XorAck(PacketXorAck {
            actor_id: bob_pk.clone(),
            packet_seq: bob_chain.packet_seq.as_u64(),
            set_xor: remote,
        }),
    )
    .expect("ack");
    let parent = pair
        .ada
        .established_parent(pair.ada_ids.conversation_id)
        .expect("parent");
    let (send_tag_key, _) =
        super::super::live::intro_tag_keys(&pair.ada, parent, &bob_pk).expect("tags");
    let now = pair.ada.ticked.expect("tick");
    let tag = super::super::live::bin_tag(
        pair.engine.suite.hmac(),
        send_tag_key,
        ConversationSort::DirectMessage
            .persist_label()
            .expect("label"),
        crate::protocol::v1::payload::time_bin(now),
    );
    let channel = pair.engine.defaults().persistents()[0].clone();
    pair.ada = pair
        .engine
        .ingest_packet(pair.ada, &pair.rng, channel.clone(), tag, &ack)
        .expect("xor")
        .state;
    let heal_writes = pair.engine.poll(&pair.ada).expect("heal").write_durable;
    assert!(
        !heal_writes.is_empty(),
        "a durable set-XOR mismatch starts heal on the established DM"
    );
    let before = pair.bob.bodies().len();
    for write in heal_writes {
        if let Ok(ok) = pair.engine.ingest_packet(
            pair.bob.clone(),
            &pair.rng,
            write.channel,
            write.tag,
            &write.body,
        ) {
            pair.bob = ok.state;
        }
    }
    assert!(
        pair.bob.bodies().len() > before
            || pair
                .engine
                .poll(&pair.bob)
                .expect("bob heal")
                .write_durable
                .iter()
                .any(|_| true),
        "established durable ingest applies heal packets and answers the search"
    );
}

#[test]
fn live_heal_ephemeral_write_uses_the_ephemeral_tag() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "live", None)
        .expect("text")
        .state;
    let writes = pair.ada.eph_writes.clone();
    for write in writes {
        pair.bob = pair
            .engine
            .ingest_ephemeral_packet(pair.bob, &pair.rng, write.channel, write.tag, &write.body)
            .expect("in")
            .state;
    }
    let bob_secret = pair
        .bob
        .established_secret(pair.bob_ids.conversation_id)
        .expect("sec");
    let (_, bob_pk, _) = super::support::signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let bob_chain = join(
        pair.engine.suite.hmac(),
        &bob_secret,
        ConversationSort::DirectMessage,
        &bob_pk,
    )
    .expect("join");
    let remote = set_xor_for(pair.bob.body_pairs(), pair.bob_ids.conversation_id);
    let ack = seal_packet(
        &pair.engine.suite,
        &pair.rng,
        &eph_mk(pair.engine.suite.hmac(), &bob_chain),
        &PacketPlain::XorAck(crate::protocol::v1::PacketXorAck {
            actor_id: bob_pk.clone(),
            packet_seq: bob_chain.packet_seq.as_u64(),
            set_xor: remote,
        }),
    )
    .expect("ack");
    let parent = pair
        .ada
        .established_parent(pair.ada_ids.conversation_id)
        .expect("parent");
    let (_, eph_key) =
        super::super::live::intro_tag_keys(&pair.ada, parent, &bob_pk).expect("tags");
    let now = pair.ada.ticked.expect("tick");
    let eph_tag = super::super::live::bin_tag(
        pair.engine.suite.hmac(),
        eph_key,
        ConversationSort::DirectMessage.eph_label().expect("eph"),
        time_bin(now),
    );
    let channel = pair.ada.eph_writes[0].channel.clone();
    if let Ok(ok) =
        pair.engine
            .ingest_ephemeral_packet(pair.ada.clone(), &pair.rng, channel, eph_tag, &ack)
    {
        pair.ada = ok.state;
    }
    if let Some(chains) = pair.ada.established_mut(pair.ada_ids.conversation_id) {
        chains.live_until = Some(crate::protocol::v1::UnixSeconds::from_u64(1_700_000_030));
    }
    pair.ada.eph_writes.clear();
    pair.engine
        .note_set_xor(
            &mut pair.ada,
            &pair.rng,
            pair.ada_ids.conversation_id,
            Tag::from_bytes([9; 32]),
        )
        .expect("heal");
    let (_, ada_pk, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    let (_, ada_eph) =
        super::super::live::intro_tag_keys(&pair.ada, parent, &ada_pk).expect("ada tags");
    let ada_eph_tag = super::super::live::bin_tag(
        pair.engine.suite.hmac(),
        ada_eph,
        ConversationSort::DirectMessage.eph_label().expect("eph"),
        time_bin(now),
    );
    assert!(
        !pair.ada.eph_writes.is_empty(),
        "live heal posts ephemeral probes"
    );
    assert!(
        pair.ada
            .eph_writes
            .iter()
            .all(|write| write.tag == ada_eph_tag),
        "live heal posts on the ephemeral bin tag"
    );
}

#[test]
fn heal_retransmit_uses_the_local_signing_actor() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "keep", None)
        .expect("send")
        .state;
    pair.ada = ack_all(&pair.engine, pair.ada);
    if let Some(chains) = pair.ada.chains_mut(pair.ada_ids.conversation_id) {
        chains.send.clear();
    }
    let tx_id = pair
        .ada
        .bodies()
        .into_iter()
        .find(|tx| matches!(tx.payload, TxPayload::Text(_)))
        .map(|tx| {
            pair.engine.tx_id(
                &pair
                    .ada
                    .established_secret(pair.ada_ids.conversation_id)
                    .expect("sec"),
                &tx.payload,
            )
        })
        .expect("tx");
    pair.engine
        .retransmit(
            &mut pair.ada,
            &pair.rng,
            pair.ada_ids.conversation_id,
            &[tx_id],
        )
        .expect("retransmit");
    let write = pair.ada.writes.first().expect("write");
    let secret = pair
        .ada
        .established_secret(pair.ada_ids.conversation_id)
        .expect("sec");
    let (_, signing, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    let chain = join(
        pair.engine.suite.hmac(),
        &secret,
        ConversationSort::DirectMessage,
        &signing,
    )
    .expect("join");
    let empty = join(
        pair.engine.suite.hmac(),
        &secret,
        ConversationSort::DirectMessage,
        &[],
    )
    .expect("empty");
    let opened = open_skip_ahead(&pair.engine.suite, &chain, &[], 1_700_000_000, &write.body)
        .or_else(|_| open_skip_ahead(&pair.engine.suite, &empty, &[], 1_700_000_000, &write.body))
        .expect("open");
    let actor = match opened.packet {
        PacketPlain::TxFragLast(p) => p.actor_id,
        PacketPlain::TxFragMore(p) => p.actor_id,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        actor, signing,
        "heal retransmit mixes the local signing actor"
    );
    assert!(
        open_skip_ahead(&pair.engine.suite, &chain, &[], 1_700_000_000, &write.body).is_ok(),
        "heal retransmit seals with the signing-actor chain"
    );
}

#[test]
fn heal_ephemeral_probes_use_packet_seq_eph_mk() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "live", None)
        .expect("text")
        .state;
    if let Some(chains) = pair.ada.established_mut(pair.ada_ids.conversation_id) {
        chains.live_until = Some(crate::protocol::v1::UnixSeconds::from_u64(1_700_000_030));
        chains
            .heal
            .probes
            .push(super::super::chains::HealProbe::Half {
                lo: Tag::from_bytes([0; 32]),
                hi: Tag::from_bytes([0x7f; 32]),
            });
        chains
            .heal
            .probes
            .push(super::super::chains::HealProbe::Half {
                lo: Tag::from_bytes([0x80; 32]),
                hi: Tag::from_bytes([0xff; 32]),
            });
    }
    pair.ada.eph_writes.clear();
    pair.engine
        .reseal_due(&mut pair.ada, &pair.rng)
        .expect("reseal");
    assert!(pair.ada.eph_writes.len() >= 2);
    let secret = pair
        .ada
        .established_secret(pair.ada_ids.conversation_id)
        .expect("sec");
    let (_, signing, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    let mut origin = join(
        pair.engine.suite.hmac(),
        &secret,
        ConversationSort::DirectMessage,
        &signing,
    )
    .expect("join");
    for _ in 0..8 {
        if open_plain(
            &pair.engine.suite,
            &eph_mk(pair.engine.suite.hmac(), &origin),
            &pair.ada.eph_writes[0].body,
        )
        .is_ok()
        {
            break;
        }
        origin = step(pair.engine.suite.hmac(), &origin);
    }
    let first = open_plain(
        &pair.engine.suite,
        &eph_mk(pair.engine.suite.hmac(), &origin),
        &pair.ada.eph_writes[0].body,
    );
    let second_same_key = open_plain(
        &pair.engine.suite,
        &eph_mk(pair.engine.suite.hmac(), &origin),
        &pair.ada.eph_writes[1].body,
    );
    assert!(first.is_ok());
    assert!(
        second_same_key.is_err(),
        "each ephemeral heal probe uses eph_mk at its packet_seq"
    );
}

#[test]
fn heal_fallback_is_not_reset_by_a_silent_half() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "live", None)
        .expect("text")
        .state;
    if let Some(chains) = pair.ada.established_mut(pair.ada_ids.conversation_id) {
        chains.live_until = Some(crate::protocol::v1::UnixSeconds::from_u64(1_700_000_030));
    }
    pair.engine
        .note_set_xor(
            &mut pair.ada,
            &pair.rng,
            pair.ada_ids.conversation_id,
            Tag::from_bytes([9; 32]),
        )
        .expect("heal");
    let half = PacketPlain::HealHalfXor(PacketHealHalfXor {
        actor_id: super::support::signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid).1,
        packet_seq: 0,
        lo: Tag::from_bytes([0; 32]),
        hi: Tag::from_bytes([0xff; 32]),
        xor: crate::protocol::v1::chain::set_xor_for(
            pair.ada.body_pairs(),
            pair.ada_ids.conversation_id,
        ),
    });
    pair.ada = pair
        .engine
        .tick(pair.ada, 1_700_000_002)
        .expect("mid")
        .state;
    pair.engine
        .on_heal_packet(
            &mut pair.ada,
            &pair.rng,
            pair.ada_ids.conversation_id,
            &half,
        )
        .expect("half");
    pair.ada = pair
        .engine
        .tick(pair.ada, 1_700_000_003)
        .expect("fallback")
        .state;
    assert!(
        pair.ada
            .chains(pair.ada_ids.conversation_id)
            .is_some_and(|c| c.heal.fell_back),
        "3 ticked seconds without a heal answer continues on Persistent"
    );
}

#[test]
fn heal_want_on_an_established_dm_does_not_panic() {
    let pair = established_pair();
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
