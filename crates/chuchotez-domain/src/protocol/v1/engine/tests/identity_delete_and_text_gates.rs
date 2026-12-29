//! identity delete and text gates.

use super::support::{established_pair, ingest_durable};
use crate::protocol::v1::payload::TxPayload;
use crate::protocol::v1::{Conversation, ConversationPrefs, Engine, NotificationPrivacy, Wake};

#[test]
fn delete_identity_posts_group_leave() {
    let mut pair = established_pair();
    let (grouped, gid) = pair
        .engine
        .create_group(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id],
            "Team",
            None,
        )
        .expect("group");
    pair.ada = grouped.state;
    let writes_before = pair
        .engine
        .poll(&pair.ada)
        .expect("before")
        .write_durable
        .len();
    let deleted = pair
        .engine
        .delete_identity(pair.ada, &pair.rng, pair.uid, pair.iid)
        .expect("delete");
    let writes_after = pair
        .engine
        .poll(&deleted.state)
        .expect("after")
        .write_durable
        .len();
    assert!(
        writes_after > writes_before
            || deleted.state.bodies().iter().any(|tx| {
                matches!(tx.payload, TxPayload::GroupLeave) && tx.conversation_id == gid
            }),
        "delete_identity posts TxGroupLeave on every group that identity is in"
    );
}

#[test]
fn chat_body_accepts_nfc_hebrew_with_a_combining_mark() {
    let pair = established_pair();
    pair.engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "\u{05D0}\u{05BF}", None)
        .expect("NFC Hebrew with rafe is a legal chat body");
}

#[test]
fn display_name_refuses_non_nfc() {
    assert!(
        Engine::try_new_display_name("\u{212B}").is_err(),
        "DisplayName is NFC; U+212B is not NFC"
    );
}

#[test]
fn display_name_refuses_unlisted_combining_marks() {
    assert!(
        Engine::try_new_display_name("\u{304B}\u{3099}").is_err(),
        "DisplayName refuses combining marks, including U+3099"
    );
    assert!(
        Engine::try_new_display_name("\u{0E01}\u{0E34}").is_err(),
        "DisplayName refuses combining marks, including U+0E34"
    );
}

#[test]
fn dm_set_conversation_prefs_pings_the_peer_wake() {
    let mut pair = established_pair();
    let wake = Wake::try_new("https://push.example/x", &[4; 65], &[5; 16], None).expect("wake");
    let prefs = ConversationPrefs {
        read_receipts: true,
        online_visible: true,
        send_typing: true,
        disappear_after: None,
        notification_privacy: NotificationPrivacy::Name,
        wake: Some(wake),
    };
    pair.ada.edit_bodies(|txs| {
        for tx in txs.values_mut() {
            if let TxPayload::InviteeIntro(intro) = &mut tx.payload {
                intro.prefs.wake = prefs.wake.clone();
            }
        }
    });
    let text = pair
        .engine
        .send_text(pair.ada.clone(), &pair.rng, pair.ada_ids, "ping", None)
        .expect("text");
    assert!(
        !text.pings().is_empty(),
        "peer Wake is visible on the handshake intro"
    );
    let ok = pair
        .engine
        .set_conversation_prefs(pair.ada, &pair.rng, pair.ada_ids, prefs)
        .expect("ada prefs");
    assert!(
        !ok.pings().is_empty(),
        "a durable DM tx pings the peer Wake when set"
    );
}

#[test]
fn dm_tx_name_updates_the_peer_query_name() {
    let mut pair = established_pair();
    let named = pair
        .engine
        .set_conversation_name(pair.bob.clone(), &pair.rng, pair.bob_ids, "Bobby")
        .expect("name");
    pair.bob = named.state;
    let writes = pair.engine.poll(&pair.bob).expect("p").write_durable;
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id)
        .expect("dm")
    {
        Conversation::DirectMessage(dm) => {
            assert_eq!(dm.name.as_str(), "Bobby");
        }
        other => panic!("dm, got {other:?}"),
    }
}

#[test]
fn dm_tx_photo_updates_the_peer_query_photo() {
    let mut pair = established_pair();
    let mut webp = vec![0u8; 16];
    webp[0..4].copy_from_slice(b"RIFF");
    webp[8..12].copy_from_slice(b"WEBP");
    let pictured = pair
        .engine
        .set_conversation_photo(pair.bob.clone(), &pair.rng, pair.bob_ids, Some(&webp))
        .expect("photo");
    pair.bob = pictured.state;
    let writes = pair.engine.poll(&pair.bob).expect("p").write_durable;
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id)
        .expect("dm")
    {
        Conversation::DirectMessage(dm) => {
            assert!(dm.profile_pic.is_some());
        }
        other => panic!("dm, got {other:?}"),
    }
    pair.engine
        .set_conversation_photo(pair.ada, &pair.rng, pair.ada_ids, None)
        .expect("clear");
}

#[test]
fn second_text_in_the_same_second_increments_the_hlc_counter() {
    let mut pair = established_pair();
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
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id)
        .expect("dm")
    {
        Conversation::DirectMessage(dm) => {
            let one = dm
                .messages
                .iter()
                .find(|item| {
                    matches!(&item.item, crate::protocol::v1::ChatItem::Text(text) if text.body == "one")
                })
                .expect("one");
            let two = dm
                .messages
                .iter()
                .find(|item| {
                    matches!(&item.item, crate::protocol::v1::ChatItem::Text(text) if text.body == "two")
                })
                .expect("two");
            assert_eq!(one.hlc.wall_ms, two.hlc.wall_ms);
            assert!(
                two.hlc.counter > one.hlc.counter,
                "a second mint in the same wall increments the HLC counter"
            );
        }
        other => panic!("dm, got {other:?}"),
    }
}

#[test]
fn set_conversation_name_on_a_group_is_wrong_phase() {
    let (pair, gid) = super::support::group_live_pair();
    let err = pair
        .engine
        .set_conversation_name(
            pair.ada,
            &pair.rng,
            crate::protocol::v1::ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
            "Nope",
        )
        .unwrap_err();
    assert_eq!(err, crate::protocol::v1::EngineError::WrongPhase);
}
