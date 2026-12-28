//! Reload after kick keeps pre-kick group history.

use super::support::{group_live_pair, signing_secret};
use crate::protocol::v1::{ChatItem, Conversation, ConversationRef, GroupQuery};

#[test]
fn fold_reload_after_kick_keeps_pre_kick_history() {
    let (mut pair, gid) = group_live_pair();
    let group_ids = ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: gid,
    };
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, group_ids, "before-kick", None)
        .expect("text")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    pair.ada = super::support::ack_all(&pair.engine, pair.ada);
    pair.bob = super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let bob_acks = pair.engine.poll(&pair.bob).expect("acks").write_durable;
    pair.bob = super::support::ack_all(&pair.engine, pair.bob);
    pair.ada = super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &bob_acks);
    let mut before_kick = pair.ada.clone();
    before_kick.persist_log.clear();
    before_kick.cover_last_acks();
    let pre = pair.engine.fold(before_kick).expect("fold before kick");
    let pre_restored = pair.engine.apply_folded(&pre.snapshot).expect("pre reload");
    match pair
        .engine
        .get_conversation(&pre_restored, pair.uid, pair.iid, gid)
        .expect("preq")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            assert!(
                view.messages.iter().any(|item| matches!(
                    &item.item,
                    ChatItem::Text(text) if text.body == "before-kick"
                )),
                "fold before kick keeps history"
            );
        }
        other => panic!("{other:?}"),
    }
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    pair.ada = pair
        .engine
        .kick_group_member(pair.ada, &pair.rng, group_ids, &bob_pk)
        .expect("kick")
        .state;
    pair.ada.persist_log.clear();
    pair.ada.cover_last_acks();
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid)
        .expect("pre")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            assert!(
                view.messages.iter().any(|item| matches!(
                    &item.item,
                    ChatItem::Text(text) if text.body == "before-kick"
                )),
                "pre-fold still has before-kick"
            );
        }
        other => panic!("{other:?}"),
    }
    let folded = pair.engine.fold(pair.ada.clone()).expect("fold after kick");
    let restored = pair
        .engine
        .apply_folded(&folded.snapshot)
        .expect("reload after kick");
    match pair
        .engine
        .get_conversation(&restored, pair.uid, pair.iid, gid)
        .expect("q")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            assert!(
                view.messages.iter().any(|item| matches!(
                    &item.item,
                    ChatItem::Text(text) if text.body == "before-kick"
                )),
                "reload after kick keeps pre-kick group history"
            );
        }
        other => panic!("{other:?}"),
    }
}
