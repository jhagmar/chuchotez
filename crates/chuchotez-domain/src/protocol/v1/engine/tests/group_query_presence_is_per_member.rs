//! Group query presence is per member.

use super::support::group_live_pair;
use crate::protocol::v1::{Conversation, GroupQuery};

#[test]
fn group_query_presence_is_per_member() {
    let (mut pair, gid) = group_live_pair();
    let now = pair.bob.ticked.expect("tick");
    pair.engine.note_presence(&mut pair.bob, gid, now);
    match pair
        .engine
        .get_conversation(&pair.bob, pair.ie_uid, pair.ie_iid, gid)
        .expect("q")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            let present: Vec<_> = view
                .members
                .iter()
                .filter(|m| m.presence.is_some())
                .collect();
            assert_eq!(present.len(), 1, "GroupMemberQuery.presence is per member");
        }
        other => panic!("{other:?}"),
    }
}
