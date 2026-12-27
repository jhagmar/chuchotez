//! live path ack presence and skip.

use super::support::{established_pair, established_pair_with_ephemeral, open_eph_plain};
use crate::protocol::v1::chain::{
    eph_mk, join, mk, next_fragment, open_plain, open_skip_ahead, packed_tx, seal_packet,
    set_xor_for, step,
};
use crate::protocol::v1::payload::{
    ConversationSort, DurableBody, Hlc, PacketPlain, TxPayload, time_bin,
};
use crate::protocol::v1::{ConversationPrefs, EngineError, NotificationPrivacy};

#[test]
fn live_ingest_mints_an_ephemeral_xor_ack() {
    let mut pair = established_pair_with_ephemeral();
    let sent = pair
        .engine
        .send_text(pair.ada.clone(), &pair.rng, pair.ada_ids, "live", None)
        .expect("text");
    pair.ada = sent.state;
    let writes = pair.ada.eph_writes.clone();
    assert!(!writes.is_empty());
    for write in writes {
        pair.bob = pair
            .engine
            .ingest_ephemeral_packet(pair.bob, &pair.rng, write.channel, write.tag, &write.body)
            .expect("in")
            .state;
    }
    assert!(
        !pair.bob.eph_writes.is_empty(),
        "ingest of a live durable tx mints PacketXorAck on Ephemeral"
    );
}

#[test]
fn two_live_sends_use_the_next_packet_seq() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "one", None)
        .expect("one")
        .state;
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "two", None)
        .expect("two")
        .state;
    let (_, signing, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    let seqs: Vec<u64> = pair
        .ada
        .eph_writes
        .iter()
        .filter_map(|write| {
            match open_eph_plain(
                &pair.engine,
                &pair.ada,
                pair.ada_ids.conversation_id,
                &signing,
                &write.body,
            ) {
                crate::protocol::v1::PacketPlain::TxFragLast(p) => Some(p.packet_seq),
                crate::protocol::v1::PacketPlain::TxFragMore(p) => Some(p.packet_seq),
                _ => None,
            }
        })
        .collect();
    assert!(seqs.len() >= 2);
    assert_eq!(seqs.len() % 2, 0);
    let mid = seqs.len() / 2;
    assert_eq!(
        seqs[mid],
        seqs[mid - 1] + 1,
        "a later live send uses the next packet_seq after the pending send"
    );
}

#[test]
fn two_live_fallbacks_both_open_on_the_peer() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "one", None)
        .expect("one")
        .state;
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "two", None)
        .expect("two")
        .state;
    pair.ada = pair
        .engine
        .tick(pair.ada, 1_700_000_003)
        .expect("fallback")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("poll").write_durable;
    assert!(
        !writes.is_empty(),
        "tick after 3 seconds posts the live durable copies"
    );
    for write in writes {
        pair.bob = pair
            .engine
            .ingest_packet(pair.bob, &pair.rng, write.channel, write.tag, &write.body)
            .expect("both live fallbacks open on Persistent")
            .state;
    }
    match pair
        .engine
        .get_conversation(
            &pair.bob,
            pair.ie_uid,
            pair.ie_iid,
            pair.bob_ids.conversation_id,
        )
        .expect("dm")
    {
        crate::protocol::v1::Conversation::DirectMessage(dm) => {
            assert!(dm.messages.iter().any(|item| {
                matches!(&item.item, crate::protocol::v1::ChatItem::Text(text) if text.body == "one")
            }));
            assert!(dm.messages.iter().any(|item| {
                matches!(&item.item, crate::protocol::v1::ChatItem::Text(text) if text.body == "two")
            }));
        }
        other => panic!("dm, got {other:?}"),
    }
}

#[test]
fn first_live_send_presence_follows_conversation_online_visible() {
    let mut pair = established_pair_with_ephemeral();
    let prefs = ConversationPrefs {
        read_receipts: true,
        online_visible: false,
        send_typing: true,
        disappear_after: None,
        notification_privacy: NotificationPrivacy::Name,
        wake: None,
    };
    pair.ada = pair
        .engine
        .set_conversation_prefs(pair.ada, &pair.rng, pair.ada_ids, prefs)
        .expect("prefs")
        .state;
    pair.ada = super::support::ack_all(&pair.engine, pair.ada);
    pair.ada.eph_writes.clear();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "quiet", None)
        .expect("text")
        .state;
    let (_, signing, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    let first = pair.ada.eph_writes.first().expect("eph");
    let plain = open_eph_plain(
        &pair.engine,
        &pair.ada,
        pair.ada_ids.conversation_id,
        &signing,
        &first.body,
    );
    assert!(
        matches!(plain, crate::protocol::v1::PacketPlain::Presence(_)),
        "the first live send posts PacketPresence when conversation online_visible is off"
    );
}

#[test]
fn presence_probe_returns_after_idle() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "first", None)
        .expect("first")
        .state;
    pair.ada.eph_writes.clear();
    pair.ada = pair
        .engine
        .tick(pair.ada, 1_700_000_040)
        .expect("idle")
        .state;
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "after", None)
        .expect("after")
        .state;
    let secret = pair
        .ada
        .established_secret(pair.ada_ids.conversation_id)
        .expect("sec");
    let (_, signing, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    assert!(
        !pair.ada.eph_writes.is_empty(),
        "the send after idle still posts ephemeral packets"
    );
    let opened = pair.ada.eph_writes.iter().any(|write| {
        let mut chain = join(
            pair.engine.suite.hmac(),
            &secret,
            ConversationSort::DirectMessage,
            &signing,
        )
        .expect("join");
        for _ in 0..8 {
            if let Ok(plain) = open_plain(
                &pair.engine.suite,
                &eph_mk(pair.engine.suite.hmac(), &chain),
                &write.body,
            ) {
                return matches!(
                    plain,
                    PacketPlain::Presence(_) | PacketPlain::PresenceActive(_)
                );
            }
            chain = step(pair.engine.suite.hmac(), &chain);
        }
        false
    });
    assert!(
        opened,
        "the first durable send after idle posts a presence probe"
    );
}

#[test]
fn ephemeral_open_stops_at_skip_ahead_fifty() {
    let mut pair = established_pair_with_ephemeral();
    let secret = pair
        .ada
        .established_secret(pair.ada_ids.conversation_id)
        .expect("sec");
    let (_, signing, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    let mut chain = join(
        pair.engine.suite.hmac(),
        &secret,
        ConversationSort::DirectMessage,
        &signing,
    )
    .expect("join");
    for _ in 0..51 {
        chain = step(pair.engine.suite.hmac(), &chain);
    }
    let body = DurableBody {
        conversation_id: pair.ada_ids.conversation_id,
        hlc: Hlc {
            wall_ms: 1,
            counter: 0,
        },
        payload: TxPayload::Text(crate::protocol::v1::TxText {
            body: "late".into(),
            reply_to: None,
            expire_at: None,
        }),
    };
    let packed = packed_tx(&pair.engine.suite, &body);
    let tx_id = pair.engine.tx_id(&secret, &body.payload);
    let (plain, _) = next_fragment(
        &pair.engine.suite,
        &packed,
        tx_id,
        set_xor_for(pair.ada.body_pairs(), pair.ada_ids.conversation_id),
        chain.packet_seq.as_u64(),
        0,
        &signing,
    )
    .expect("frag");
    let sealed = seal_packet(
        &pair.engine.suite,
        &pair.rng,
        &eph_mk(pair.engine.suite.hmac(), &chain),
        &plain,
    )
    .expect("seal");
    let parent = pair
        .bob
        .established_parent(pair.bob_ids.conversation_id)
        .expect("parent");
    let (_, eph_key) =
        super::super::live::intro_tag_keys(&pair.bob, parent, &signing).expect("tags");
    let now = pair.bob.ticked.expect("tick");
    let tag = super::super::live::bin_tag(
        pair.engine.suite.hmac(),
        eph_key,
        ConversationSort::DirectMessage.eph_label().expect("eph"),
        time_bin(now),
    );
    let channel = pair
        .engine
        .defaults()
        .ephemerals()
        .first()
        .cloned()
        .expect("eph");
    assert!(
        pair.engine
            .ingest_ephemeral_packet(pair.bob, &pair.rng, channel, tag, &sealed)
            .is_err(),
        "ephemeral receive tries packet_seq+1 through +50"
    );
}

#[test]
fn established_fragment_overwrite_is_equivocation() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "one", None)
        .expect("text")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    let first = writes[0].clone();
    pair.bob = pair
        .engine
        .ingest_packet(
            pair.bob,
            &pair.rng,
            first.channel.clone(),
            first.tag,
            &first.body,
        )
        .expect("first")
        .state;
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
    let opened =
        open_skip_ahead(&pair.engine.suite, &chain, &[], 1_700_000_000, &first.body).expect("open");
    let mut plain = opened.packet;
    match &mut plain {
        PacketPlain::TxFragLast(p) => p.frag[0] ^= 1,
        PacketPlain::TxFragMore(p) => p.frag[0] ^= 1,
        other => panic!("{other:?}"),
    }
    let resealed = seal_packet(
        &pair.engine.suite,
        &pair.rng,
        &mk(pair.engine.suite.hmac(), &opened.chain),
        &plain,
    )
    .expect("seal");
    assert_eq!(
        pair.engine
            .ingest_packet(pair.bob, &pair.rng, first.channel, first.tag, &resealed)
            .unwrap_err(),
        EngineError::Equivocation
    );
}
