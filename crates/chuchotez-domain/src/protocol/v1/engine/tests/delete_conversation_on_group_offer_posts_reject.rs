//! deleteConversation on a GroupOffer posts TxGroupReject.

use super::support::{established_pair, ingest_durable};
use crate::protocol::v1::{Conversation, ConversationRef, GroupQuery};

#[test]
fn delete_conversation_on_a_group_offer_posts_tx_group_reject() {
    let mut pair = established_pair();
    let (grouped, _) = pair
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
    let invite_writes = pair.engine.poll(&pair.ada).expect("i").write_durable;
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &invite_writes);
    let offer = pair
        .engine
        .list_conversations(&pair.bob, pair.ie_uid, pair.ie_iid)
        .expect("list")
        .into_iter()
        .find(|row| {
            matches!(
                row.conversation,
                Conversation::Group(GroupQuery::GroupOffer(_))
            )
        })
        .expect("offer");
    let rejected = pair
        .engine
        .delete_conversation(
            pair.bob,
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: offer.conversation_id,
            },
        )
        .expect("del");
    assert!(
        !rejected.persist().is_empty(),
        "deleteConversation on GroupOffer is rejectGroup and posts TxGroupReject"
    );
}
