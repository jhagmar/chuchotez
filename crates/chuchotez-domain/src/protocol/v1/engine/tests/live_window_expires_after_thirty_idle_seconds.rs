//! Live lasts until 30 ticked seconds with no Ephemeral packet.

use super::support::established_pair_with_ephemeral;

#[test]
fn live_window_expires_after_thirty_idle_seconds() {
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
    let acks = pair.bob.eph_writes.clone();
    for write in acks {
        pair.ada = pair
            .engine
            .ingest_ephemeral_packet(pair.ada, &pair.rng, write.channel, write.tag, &write.body)
            .expect("ack")
            .state;
    }
    pair.ada = pair
        .engine
        .tick(pair.ada, 1_700_000_031)
        .expect("idle")
        .state;
    pair.bob = pair
        .engine
        .tick(pair.bob, 1_700_000_031)
        .expect("idle-b")
        .state;
    pair.bob.eph_writes.clear();
    pair.bob = pair
        .engine
        .send_typing(pair.bob, &pair.rng, pair.bob_ids, true)
        .expect("typing")
        .state;
    let writes = pair.bob.eph_writes.clone();
    for write in writes {
        if let Ok(ok) = pair.engine.ingest_ephemeral_packet(
            pair.ada.clone(),
            &pair.rng,
            write.channel,
            write.tag,
            &write.body,
        ) {
            pair.ada = ok.state;
        }
    }
    let live_until = pair
        .ada
        .established(pair.ada_ids.conversation_id)
        .and_then(|c| c.live_until);
    assert!(
        live_until.is_none_or(|until| until.as_u64() <= 1_700_000_031),
        "live lasts until 30 ticked seconds with no Ephemeral packet from the peer"
    );
}
