//! create_group copies the current Defaults persistents.

use super::support::established_pair;
use crate::protocol::v1::{
    Address, Conversation, Defaults, DurableChannel, GroupQuery, Kind, NotificationPrivacy,
};

#[test]
fn create_group_copies_current_defaults() {
    let mut pair = established_pair();
    let channel = DurableChannel::new(
        Kind::try_from("https").expect("k"),
        Address::try_from("https://relay.example/g").expect("a"),
    );
    let defaults = Defaults::try_new(
        vec![channel.clone()],
        Vec::new(),
        true,
        true,
        true,
        None,
        false,
        NotificationPrivacy::Name,
    )
    .expect("d");
    pair.ada = pair
        .engine
        .set_defaults(pair.ada, &pair.rng, defaults)
        .expect("set")
        .state;
    let (grouped, gid) = pair
        .engine
        .create_group(
            pair.ada,
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id],
            "Team",
            None,
        )
        .expect("group");
    match pair
        .engine
        .get_conversation(&grouped.state, pair.uid, pair.iid, gid)
        .expect("q")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            assert_eq!(view.persistents, vec![channel]);
        }
        other => panic!("{other:?}"),
    }
}
