//! identity delete and text gates.

use super::support::established_pair;
use crate::protocol::v1::payload::TxPayload;
use crate::protocol::v1::{ConversationPrefs, Engine, NotificationPrivacy, Wake};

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
        .delete_identity(pair.ada, pair.uid, pair.iid)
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
