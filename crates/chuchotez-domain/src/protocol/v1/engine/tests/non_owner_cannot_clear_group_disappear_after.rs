//! Group disappear_after is owner-only, including clearing it.

use super::support::{ack_all, group_live_pair, ingest_durable};
use crate::protocol::v1::{ConversationPrefs, ConversationRef, EngineError, NotificationPrivacy};

#[test]
fn non_owner_cannot_clear_group_disappear_after() {
    let (mut pair, gid) = group_live_pair();
    let owner_ids = ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: gid,
    };
    let member_ids = ConversationRef {
        user_id: pair.ie_uid,
        identity_id: pair.ie_iid,
        conversation_id: gid,
    };
    pair.ada = pair
        .engine
        .set_conversation_prefs(
            pair.ada,
            &pair.rng,
            owner_ids,
            ConversationPrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: Some(60),
                notification_privacy: NotificationPrivacy::Name,
                wake: None,
            },
        )
        .expect("owner prefs")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let err = pair.engine.set_conversation_prefs(
        pair.bob,
        &pair.rng,
        member_ids,
        ConversationPrefs {
            read_receipts: true,
            online_visible: true,
            send_typing: true,
            disappear_after: None,
            notification_privacy: NotificationPrivacy::Name,
            wake: None,
        },
    );
    assert_eq!(
        err.unwrap_err(),
        EngineError::NotOwner,
        "group disappear_after is owner-only, including clearing it"
    );
}
