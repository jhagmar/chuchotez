//! query ownership lists and prefs.

use super::support::{established_pair, unlock_tick};
use crate::protocol::v1::{
    Conversation, ConversationPrefs, EngineError, NotificationPrivacy, Policy,
};

#[test]
fn get_conversation_refuses_ids_that_do_not_own_the_row() {
    let pair = established_pair();
    assert_eq!(
        pair.engine
            .get_conversation(
                &pair.ada,
                pair.ie_uid,
                pair.ie_iid,
                pair.ada_ids.conversation_id,
            )
            .unwrap_err(),
        EngineError::UnknownIds
    );
}

#[test]
fn list_users_omits_a_deleted_user() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let deleted = engine.delete_user(created.state, uid).expect("delete");
    assert!(
        engine.list_users(&deleted.state).expect("list").is_empty(),
        "list_users follows the live user set after delete_user"
    );
}

#[test]
fn list_identities_omits_a_deleted_identity() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let deleted = engine
        .delete_identity(created.state, &rng, uid, iid)
        .expect("delete");
    assert!(
        engine
            .list_identities(&deleted.state, uid)
            .expect("list")
            .is_empty(),
        "list_identities follows the live identity set after delete_identity"
    );
}

#[test]
fn query_local_prefs_keep_notification_privacy() {
    let pair = established_pair();
    let prefs = ConversationPrefs {
        read_receipts: true,
        online_visible: true,
        send_typing: true,
        disappear_after: None,
        notification_privacy: NotificationPrivacy::Silent,
        wake: None,
    };
    let ok = pair
        .engine
        .set_conversation_prefs(pair.ada, &pair.rng, pair.ada_ids, prefs)
        .expect("prefs");
    match pair
        .engine
        .get_conversation(&ok.state, pair.uid, pair.iid, pair.ada_ids.conversation_id)
        .expect("dm")
    {
        Conversation::DirectMessage(dm) => {
            assert_eq!(
                dm.local_prefs.notification_privacy,
                NotificationPrivacy::Silent
            );
        }
        other => panic!("{other:?}"),
    }
}
