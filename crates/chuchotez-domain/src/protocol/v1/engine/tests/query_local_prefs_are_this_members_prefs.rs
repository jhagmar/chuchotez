//! Query local prefs are this member's prefs.

use super::support::{ack_all, established_pair, ingest_durable};
use crate::protocol::v1::{Conversation, ConversationPrefs, NotificationPrivacy};

#[test]
fn query_local_prefs_are_this_members_prefs() {
    let mut pair = established_pair();
    let prefs = ConversationPrefs {
        read_receipts: false,
        online_visible: true,
        send_typing: true,
        disappear_after: None,
        notification_privacy: NotificationPrivacy::Name,
        wake: None,
    };
    pair.bob = pair
        .engine
        .set_conversation_prefs(pair.bob, &pair.rng, pair.bob_ids, prefs)
        .expect("prefs")
        .state;
    let writes = pair.engine.poll(&pair.bob).expect("p").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id)
        .expect("q")
    {
        Conversation::DirectMessage(dm) => {
            assert!(
                dm.local_prefs.read_receipts,
                "QueryLocalPrefs is this member's prefs"
            );
            assert!(
                !dm.peer_prefs.read_receipts,
                "QueryPeerPrefs is the peer's prefs"
            );
        }
        other => panic!("{other:?}"),
    }
    let local = ConversationPrefs {
        read_receipts: false,
        online_visible: true,
        send_typing: true,
        disappear_after: None,
        notification_privacy: NotificationPrivacy::Name,
        wake: None,
    };
    pair.ada = pair
        .engine
        .set_conversation_prefs(pair.ada, &pair.rng, pair.ada_ids, local)
        .expect("local")
        .state;
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id)
        .expect("q2")
    {
        Conversation::DirectMessage(dm) => {
            assert!(
                !dm.local_prefs.read_receipts,
                "QueryLocalPrefs follows this member's TxPrefs"
            );
        }
        other => panic!("{other:?}"),
    }
}
