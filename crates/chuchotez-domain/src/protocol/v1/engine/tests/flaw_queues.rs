use super::support::established_pair;
use crate::protocol::v1::payload::{PacketPlain, PacketTxFragMore};
use crate::protocol::v1::{EngineError, FragIndex, Tag};

#[test]
fn poll_does_not_keep_ephemeral_writes_after_they_are_acked() {
    use crate::protocol::v1::fixtures::{sample_durable, test_engine};
    use crate::protocol::v1::{Address, Defaults, EphemeralChannel, Kind, NotificationPrivacy};
    let eph = EphemeralChannel::new(
        Kind::try_from("webrtc").expect("k"),
        Address::try_from("https://eph.example").expect("a"),
    );
    let defaults = Defaults::try_new(
        vec![sample_durable()],
        vec![eph],
        true,
        true,
        true,
        None,
        false,
        NotificationPrivacy::Name,
    )
    .expect("def");
    let mut pair = super::support::established_pair_with(super::super::Engine::new(
        test_engine().suite.clone(),
        defaults,
    ));
    let sent = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "live", None)
        .expect("send");
    pair.ada = sent.state;
    let poll = pair.engine.poll(&pair.ada).expect("poll");
    if poll.write_ephemeral.is_empty() {
        assert!(
            pair.ada.eph_writes.is_empty(),
            "no ephemeral path on this defaults set"
        );
        return;
    }
    let n = pair.ada.eph_writes.len();
    assert!(n > 0);
    for i in 0..20 {
        pair.ada = pair
            .engine
            .send_typing(pair.ada, &pair.rng, pair.ada_ids, true)
            .unwrap_or_else(|_| panic!("typing {i}"))
            .state;
    }
    let pending: Vec<_> = pair.ada.eph_writes.clone();
    for w in pending {
        pair.ada = pair
            .engine
            .write_ack(
                pair.ada,
                {
                    crate::protocol::v1::DurableChannel::new(
                        w.channel.kind().clone(),
                        w.channel.address().clone(),
                    )
                },
                w.tag,
                &w.body,
            )
            .expect("eph ack")
            .state;
    }
    assert!(
        pair.ada.eph_writes.is_empty(),
        "write_ack drains ephemeral writes"
    );
}

#[test]
fn incomplete_fragments_are_capped_per_conversation() {
    let mut pair = established_pair();
    let cid = pair.ada_ids.conversation_id;
    for i in 0..40u8 {
        let mut id = [0u8; 32];
        id[0] = i;
        pair.ada.frags.insert(
            Tag::from_bytes(id),
            super::super::state::FragSet {
                conversation_id: cid,
                parts: std::collections::BTreeMap::new(),
                last_i: None,
            },
        );
    }
    pair.ada.cover_last_acks();
    let folded = pair.engine.fold(pair.ada.clone());
    assert!(
        folded.is_ok(),
        "fold succeeds because incomplete fragment sets are capped"
    );
    let restored = pair
        .engine
        .apply_folded(&folded.expect("fold").snapshot)
        .expect("restore");
    assert!(restored.frags.len() <= 32);
    let _ = (
        PacketPlain::TxFragMore(PacketTxFragMore {
            actor_id: vec![1; 32],
            packet_seq: 0,
            tx_id: Tag::from_bytes([1; 32]),
            frag_i: 0,
            frag: vec![1],
        }),
        FragIndex::from_u64(0),
        EngineError::BodyTooLarge,
    );
}

#[test]
fn wrap_json_includes_advertise_tx() {
    let pair = established_pair();
    let json = crate::protocol::v1::codec::payload_to_json(
        pair.engine.suite.b64u(),
        &crate::protocol::v1::payload::TxPayload::Wrap {
            advertise_tx: crate::protocol::v1::Tag::from_bytes([0; 32]),
            kem_ct: vec![1, 2, 3],
        },
    );
    let crate::protocol::v1::Json::Object(members) = json else {
        panic!("obj");
    };
    assert!(members.iter().any(|(k, _)| k == "advertise_tx"));
}

#[test]
fn group_wrap_json_includes_advertise_tx() {
    let pair = established_pair();
    let json = crate::protocol::v1::codec::payload_to_json(
        pair.engine.suite.b64u(),
        &crate::protocol::v1::payload::TxPayload::GroupWrap(
            crate::protocol::v1::payload::TxGroupWrap {
                to: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
                from: crate::protocol::v1::SigningPublicKey::from_bytes(vec![2; 32]),
                kem_ct: vec![1, 2, 3],
                advertise_tx: Tag::from_bytes([0; 32]),
            },
        ),
    );
    let crate::protocol::v1::Json::Object(members) = json else {
        panic!("obj");
    };
    assert!(members.iter().any(|(k, _)| k == "advertise_tx"));
}
