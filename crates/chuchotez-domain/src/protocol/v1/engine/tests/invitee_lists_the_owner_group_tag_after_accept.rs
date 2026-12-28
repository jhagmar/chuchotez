//! After accept, the invitee lists the owner group persist tag.

use super::support::{ack_all, established_pair, ingest_durable};
use crate::protocol::v1::{Conversation, ConversationRef, GroupQuery};

#[test]
fn invitee_lists_the_owner_group_tag_after_accept() {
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
    pair.bob = pair
        .engine
        .accept_group(
            pair.bob,
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: gid,
            },
        )
        .expect("accept")
        .state;
    match pair
        .engine
        .get_conversation(&pair.bob, pair.ie_uid, pair.ie_iid, gid)
        .expect("live")
    {
        Conversation::Group(GroupQuery::GroupEstablished(_)) => {}
        other => panic!("{other:?}"),
    }
    let owner_listen = pair.engine.poll(&pair.ada).expect("op").listen_durable;
    let invitee_listen = pair.engine.poll(&pair.bob).expect("bp").listen_durable;
    let owner_group: Vec<_> = owner_listen
        .iter()
        .filter(|loc| loc.channel == pair.engine.defaults().persistents()[0])
        .cloned()
        .collect();
    assert!(
        owner_group
            .iter()
            .any(|loc| invitee_listen.iter().any(|got| got.tag == loc.tag)),
        "after accept the invitee lists the owner group persist tag"
    );
}
