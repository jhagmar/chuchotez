//! send_typing uses local online_visible.

use super::support::{
    ack_all, established_pair_with_ephemeral, ingest_durable, open_eph_plain, signing_secret,
};
use crate::protocol::v1::payload::PacketPlain;
use crate::protocol::v1::{ConversationPrefs, NotificationPrivacy};

#[test]
fn send_typing_uses_local_online_visible() {
    let mut pair = established_pair_with_ephemeral();
    pair.bob = pair
        .engine
        .set_conversation_prefs(
            pair.bob,
            &pair.rng,
            pair.bob_ids,
            ConversationPrefs {
                read_receipts: true,
                online_visible: false,
                send_typing: true,
                disappear_after: None,
                notification_privacy: NotificationPrivacy::Name,
                wake: None,
            },
        )
        .expect("bob prefs")
        .state;
    pair.ada = pair
        .engine
        .set_conversation_prefs(
            pair.ada,
            &pair.rng,
            pair.ada_ids,
            ConversationPrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: None,
                notification_privacy: NotificationPrivacy::Name,
                wake: None,
            },
        )
        .expect("ada prefs")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    pair.bob.eph_writes.clear();
    pair.bob = pair
        .engine
        .send_typing(pair.bob, &pair.rng, pair.bob_ids, true)
        .expect("typing")
        .state;
    let write = pair.bob.eph_writes.first().expect("eph");
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let plain = open_eph_plain(
        &pair.engine,
        &pair.bob,
        pair.bob_ids.conversation_id,
        &bob_pk,
        &write.body,
    );
    assert!(
        matches!(plain, PacketPlain::Typing(_)),
        "sendTyping uses local online_visible"
    );
}
