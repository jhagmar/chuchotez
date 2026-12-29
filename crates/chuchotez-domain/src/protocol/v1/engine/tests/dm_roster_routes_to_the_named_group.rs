//! A roster posted on a DM updates the group named in that roster.

use super::support::{ack_all, established_pair, ingest_durable};
use crate::protocol::v1::{Conversation, ConversationRef, GroupQuery};

fn dm_writes(
    engine: &crate::protocol::v1::Engine,
    state: &crate::protocol::v1::EngineState,
    ids: ConversationRef,
) -> Vec<crate::protocol::v1::DurableWrite> {
    let Conversation::DirectMessage(dm) = engine
        .get_conversation(state, ids.user_id, ids.identity_id, ids.conversation_id)
        .expect("dm")
    else {
        panic!("dm");
    };
    engine
        .poll(state)
        .expect("poll")
        .write_durable
        .into_iter()
        .filter(|write| dm.persistents.contains(&write.channel))
        .collect()
}

fn member_count(
    engine: &crate::protocol::v1::Engine,
    state: &crate::protocol::v1::EngineState,
    ids: ConversationRef,
) -> usize {
    match engine
        .get_conversation(state, ids.user_id, ids.identity_id, ids.conversation_id)
        .expect("group")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => view.members.len(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn dm_roster_updates_the_named_group_when_two_groups_share_an_owner() {
    let mut pair = established_pair();
    let (first, gid_one) = pair
        .engine
        .create_group(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id],
            "One",
            None,
        )
        .expect("one");
    pair.ada = first.state;
    let (second, gid_two) = pair
        .engine
        .create_group(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id],
            "Two",
            None,
        )
        .expect("two");
    pair.ada = second.state;
    let invite_writes = dm_writes(&pair.engine, &pair.ada, pair.ada_ids);
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &invite_writes);

    let offers: Vec<_> = pair
        .engine
        .list_conversations(&pair.bob, pair.ie_uid, pair.ie_iid)
        .expect("list")
        .into_iter()
        .filter(|row| {
            matches!(
                row.conversation,
                Conversation::Group(GroupQuery::GroupOffer(_))
            )
        })
        .map(|row| row.conversation_id)
        .collect();
    assert_eq!(offers.len(), 2);

    for conversation_id in offers {
        let accepted = pair
            .engine
            .accept_group(
                pair.bob.clone(),
                &pair.rng,
                ConversationRef {
                    user_id: pair.ie_uid,
                    identity_id: pair.ie_iid,
                    conversation_id,
                },
            )
            .expect("acc");
        pair.bob = accepted.state;
    }
    let accept_writes = dm_writes(&pair.engine, &pair.bob, pair.bob_ids);
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &accept_writes);

    let roster_writes = dm_writes(&pair.engine, &pair.ada, pair.ada_ids);
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &roster_writes);

    let bob_one = ConversationRef {
        user_id: pair.ie_uid,
        identity_id: pair.ie_iid,
        conversation_id: gid_one,
    };
    let bob_two = ConversationRef {
        user_id: pair.ie_uid,
        identity_id: pair.ie_iid,
        conversation_id: gid_two,
    };
    assert_eq!(member_count(&pair.engine, &pair.bob, bob_one), 2);
    assert_eq!(member_count(&pair.engine, &pair.bob, bob_two), 2);
}
