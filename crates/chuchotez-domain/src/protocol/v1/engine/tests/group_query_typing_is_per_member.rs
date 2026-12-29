//! Group query typing is per member.

use super::support::group_live_pair;
use crate::protocol::v1::{Conversation, GroupQuery};

#[test]
fn group_query_typing_is_per_member() {
    let (mut pair, gid) = group_live_pair();
    let now = pair.bob.ticked.expect("tick");
    let (actor, _) =
        super::super::live::local_material(&pair.engine, &pair.bob, gid).expect("actor");
    pair.engine
        .note_typing(&mut pair.bob, gid, actor, true, now);
    match pair
        .engine
        .get_conversation(&pair.bob, pair.ie_uid, pair.ie_iid, gid)
        .expect("q")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            let typing: Vec<_> = view.members.iter().filter(|m| m.typing.is_some()).collect();
            assert_eq!(
                typing.len(),
                1,
                "GroupMemberQuery.typing is per member, not copied onto every member"
            );
        }
        other => panic!("{other:?}"),
    }
}
