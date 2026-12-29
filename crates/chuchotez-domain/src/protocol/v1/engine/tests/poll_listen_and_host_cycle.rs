//! poll listen and host cycle.

use super::support::{established_pair, established_pair_with_ephemeral};
use crate::protocol::v1::{Address, EngineError, Kind, MediaDraft};

#[test]
fn established_dm_poll_listen_durable_includes_the_peer_write_tag() {
    let mut pair = established_pair();
    let sent = pair
        .engine
        .send_text(pair.ada.clone(), &pair.rng, pair.ada_ids, "hello", None)
        .expect("text");
    pair.ada = sent.state;
    let writes = pair.engine.poll(&pair.ada).expect("ada poll").write_durable;
    assert!(!writes.is_empty());
    let bob_listen = pair
        .engine
        .poll(&pair.bob)
        .expect("bob poll")
        .listen_durable;
    assert!(
        writes.iter().any(|write| {
            bob_listen
                .iter()
                .any(|locator| locator.channel == write.channel && locator.tag == write.tag)
        }),
        "poll.listen_durable on an established DM lists the persist bins a host must listen on"
    );
}

#[test]
fn established_dm_poll_listen_ephemeral_is_nonempty_when_ephemerals_exist() {
    let pair = established_pair_with_ephemeral();
    let poll = pair.engine.poll(&pair.ada).expect("poll");
    assert!(
        !poll.listen_ephemeral.is_empty(),
        "poll.listen_ephemeral lists [W-1, W, W+1] on an established DM so a live send can land"
    );
}

#[test]
fn ingest_list_accepts_an_established_persist_snapshot() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "persist", None)
        .expect("text")
        .state;
    pair.ada = pair
        .engine
        .tick(pair.ada, 1_700_000_004)
        .expect("fallback")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    assert!(!writes.is_empty());
    let bodies: Vec<Vec<u8>> = writes.iter().map(|w| w.body.clone()).collect();
    pair.engine
        .ingest_list(
            pair.bob,
            &pair.rng,
            writes[0].channel.clone(),
            writes[0].tag,
            &bodies,
        )
        .expect("ingest_list of an established persist snapshot");
}

#[test]
fn write_ack_matches_the_ephemeral_channel() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_typing(pair.ada, &pair.rng, pair.ada_ids, true)
        .expect("type")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_ephemeral;
    assert!(!writes.is_empty());
    let other = crate::protocol::v1::DurableChannel::new(
        Kind::try_from("webrtc").expect("k"),
        Address::try_from("https://other-eph.example").expect("a"),
    );
    assert_eq!(
        pair.engine
            .write_ack(pair.ada, other, writes[0].tag, &writes[0].body)
            .unwrap_err(),
        EngineError::UnknownWrite
    );
}

#[test]
fn blob_get_omits_this_device_own_media() {
    let pair = established_pair();
    let draft = MediaDraft {
        media_bytes: b"blob".to_vec(),
        mime: "a".into(),
        filename: "b".into(),
        kind: Kind::try_from("blossom").expect("k"),
        address: Address::try_from("https://blob.example").expect("a"),
    };
    let sent = pair
        .engine
        .send_media(pair.ada, &pair.rng, pair.ada_ids, &[draft], None, None)
        .expect("media");
    let put = sent.state.blob_puts[0].clone();
    let acked = pair
        .engine
        .write_blob_ack(sent.state, put.kind, put.address, put.tag, &put.body)
        .expect("ack");
    let poll = pair.engine.poll(&acked.state).expect("poll");
    assert!(
        poll.blob_get.iter().all(|get| get.tag != put.tag),
        "poll.blob_get lists other TxMedia locators"
    );
}
