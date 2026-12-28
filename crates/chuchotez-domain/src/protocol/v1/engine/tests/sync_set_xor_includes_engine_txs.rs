//! Synchronization set_xor covers the engine set as well as the Sync row.

use super::support::sync_after_user;
use crate::protocol::v1::chain::{join, open_skip_ahead, set_xor_for};
use crate::protocol::v1::payload::{ConversationSort, PacketPlain};
use crate::protocol::v1::{Conversation, IdentityId, UserId};

#[test]
fn sync_packet_set_xor_includes_engine_transactions() {
    let (engine, rng, phone, _, _) = sync_after_user();
    let zeros = UserId::from_bytes([0; 32]);
    let zid = IdentityId::from_bytes([0; 32]);
    let cid = engine
        .list_conversations(&phone, zeros, zid)
        .expect("list")
        .into_iter()
        .find_map(|row| match row.conversation {
            Conversation::Synchronization(_) => Some(row.conversation_id),
            _ => None,
        })
        .expect("sync");
    let named = engine.set_device_name(phone, &rng, "desk").expect("name");
    let writes = engine.poll(&named.state).expect("poll").write_durable;
    let secret = named.state.established_secret(cid).expect("secret");
    let (actor, _) = super::super::live::local_material(&engine, &named.state, cid).expect("actor");
    let start = join(
        engine.suite.hmac(),
        &secret,
        ConversationSort::Synchronization,
        actor.as_bytes(),
    )
    .expect("join");
    let mut set_xor = None;
    for write in writes {
        if let Ok(opened) = open_skip_ahead(&engine.suite, &start, &[], 1_700_000_000, &write.body)
            && let PacketPlain::TxFragLast(last) = opened.packet
        {
            set_xor = Some(last.set_xor);
            break;
        }
    }
    let set_xor = set_xor.expect("last fragment");
    let sync_only = set_xor_for(named.state.body_pairs(), cid);
    let full = super::super::helpers::set_xor_on(&named.state, cid);
    assert_ne!(
        sync_only, full,
        "engine transactions change the Synchronization set"
    );
    assert_eq!(set_xor, full);
}
