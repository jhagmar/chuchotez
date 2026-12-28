//! Owner opens a member send posted after accept and before roster ingest.

use super::support::{ack_all, established_pair, ingest_durable};
use crate::protocol::v1::{ChatItem, Conversation, ConversationRef, GroupQuery};

#[test]
fn accept_group_send_before_roster_opens_on_the_owner() {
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
    let invite_writes = pair.engine.poll(&pair.ada).expect("i").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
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
    pair.bob = pair
        .engine
        .accept_group(
            pair.bob,
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: offer.conversation_id,
            },
        )
        .expect("acc")
        .state;
    let sent = pair
        .engine
        .send_text(
            pair.bob.clone(),
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: offer.conversation_id,
            },
            "early",
            None,
        )
        .expect("early");
    pair.bob = sent.state;
    let writes = pair.engine.poll(&pair.bob).expect("p").write_durable;
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid)
        .expect("q")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            assert!(
                view.messages.iter().any(|row| matches!(
                    &row.item,
                    ChatItem::Text(text) if text.body == "early"
                )),
                "owner opens a member send posted after acceptGroup and before roster ingest"
            );
        }
        other => panic!("{other:?}"),
    }
}
