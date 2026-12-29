//! Defaults, peer Wake, and watermark before a Persistent ack.

use super::support::{established_pair, ingest_durable};
use crate::protocol::v1::fixtures::sample_durable;
use crate::protocol::v1::{ConversationPrefs, Defaults, EngineError, NotificationPrivacy, Wake};

#[test]
fn get_defaults_returns_the_last_set_defaults() {
    let pair = established_pair();
    let next = Defaults::try_new(
        vec![sample_durable()],
        Vec::new(),
        false,
        true,
        true,
        None,
        false,
        NotificationPrivacy::Name,
    )
    .expect("defaults");
    let ok = pair
        .engine
        .set_defaults(pair.ada.clone(), &pair.rng, next)
        .expect("set");
    let got = pair.engine.get_defaults(&ok.state).expect("get");
    assert!(
        !got.read_receipts(),
        "get_defaults returns the last TxEngineSetDefaults"
    );
}

#[test]
fn durable_dm_ping_uses_the_latest_peer_wake() {
    let mut pair = established_pair();
    let wake = Wake::try_new("https://push.example/wake", &[4; 65], &[5; 16], None).expect("wake");
    let prefs = ConversationPrefs {
        read_receipts: true,
        online_visible: true,
        send_typing: true,
        disappear_after: None,
        notification_privacy: NotificationPrivacy::Name,
        wake: Some(wake),
    };
    let set = pair
        .engine
        .set_conversation_prefs(pair.bob.clone(), &pair.rng, pair.bob_ids, prefs)
        .expect("prefs");
    pair.bob = set.state;
    let writes = pair.engine.poll(&pair.bob).expect("p").write_durable;
    pair.bob = super::support::ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    let sent = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "hi", None)
        .expect("send");
    assert!(
        sent.pings()
            .iter()
            .any(|p| p.endpoint == "https://push.example/wake"),
        "a durable DM tx pings the peer Wake from the latest TxPrefs"
    );
}

#[test]
fn fold_is_wrong_phase_before_any_persistent_ack() {
    let pair = established_pair();
    let sent = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "hi", None)
        .expect("send");
    let err = pair.engine.fold(sent.state).unwrap_err();
    assert_eq!(
        err,
        EngineError::WrongPhase,
        "fold is WrongPhase when a persist seq's tx is outside the watermark"
    );
}

#[test]
fn poll_list_includes_established_dm_catch_up_tags() {
    let mut pair = established_pair();
    let sent = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "hi", None)
        .expect("send");
    pair.ada = sent.state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    let list = pair.engine.poll(&pair.bob).expect("poll").list;
    assert!(
        writes
            .iter()
            .any(|write| list.iter().any(|loc| loc.tag == write.tag)),
        "poll.list catch-up includes established DM persist tags"
    );
}

#[test]
fn poll_list_keeps_an_established_bin_from_two_hours_ago() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "old", None)
        .expect("send")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    let old_tag = writes[0].tag;
    pair.bob = pair
        .engine
        .tick(pair.bob, 1_700_007_200)
        .expect("later")
        .state;
    let list = pair.engine.poll(&pair.bob).expect("poll").list;
    assert!(
        list.iter().any(|loc| loc.tag == old_tag),
        "poll.list catch-up still names an incomplete established bin from two hours ago"
    );
}

#[test]
fn ingest_packet_opens_an_established_catch_up_tag_after_two_hours() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "old", None)
        .expect("send")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    pair.bob = pair
        .engine
        .tick(pair.bob, 1_700_007_200)
        .expect("later")
        .state;
    pair.engine
        .ingest_packet(
            pair.bob,
            &pair.rng,
            writes[0].channel.clone(),
            writes[0].tag,
            &writes[0].body,
        )
        .expect("ingest of a catch-up persist tag opens the established packet");
}
