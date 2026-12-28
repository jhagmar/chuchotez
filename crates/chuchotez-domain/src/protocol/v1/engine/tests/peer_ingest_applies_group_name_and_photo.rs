//! Peer ingest applies group name and photo.

use super::support::group_live_pair;
use crate::protocol::v1::{Conversation, ConversationRef, GroupQuery, ProfilePic};

fn webp() -> ProfilePic {
    let mut bytes = vec![0u8; 12];
    bytes[0..4].copy_from_slice(b"RIFF");
    bytes[8..12].copy_from_slice(b"WEBP");
    ProfilePic::try_from(bytes.as_slice()).expect("webp")
}

#[test]
fn peer_ingest_applies_group_name_and_photo() {
    let (mut pair, gid) = group_live_pair();
    let group_ids = ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: gid,
    };
    pair.ada = pair
        .engine
        .set_group_name(pair.ada, &pair.rng, group_ids, "Team2")
        .expect("name")
        .state;
    pair.ada = pair
        .engine
        .set_group_photo(pair.ada, &pair.rng, group_ids, Some(webp().as_bytes()))
        .expect("photo")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    pair.ada = super::support::ack_all(&pair.engine, pair.ada);
    pair.bob = super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    match pair
        .engine
        .get_conversation(&pair.bob, pair.ie_uid, pair.ie_iid, gid)
        .expect("q")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            assert_eq!(view.name.as_str(), "Team2");
            assert!(view.photo.is_some(), "peer query carries the group photo");
        }
        other => panic!("{other:?}"),
    }
}
