#[test]
fn actor_sort_and_watermark_edges() {
    use super::super::super::payload::ConversationSort;
    use super::super::helpers::{actor_for, watermark_of};
    use super::super::party::{GroupPhase, IdentityConversation};
    use super::super::state::{DeviceNode, IdentityNode};
    use crate::protocol::v1::{ConversationId, IdentityId, Secret, Tag, UserId};
    assert!(actor_for(ConversationSort::Engine, &[1]).is_none());
    assert!(actor_for(ConversationSort::DirectMessage, &[]).is_none());
    assert!(actor_for(ConversationSort::Synchronization, &[9; 32]).is_some());
    let mut state = super::super::state::EngineState::new();
    let cid = ConversationId::from_bytes([1; 32]);
    assert!(state.sort_of(cid).is_none());
    let tx = Tag::from_bytes([2; 32]);
    let user = UserId::from_bytes([3; 32]);
    state.ensure_identity(user, IdentityId::from_bytes([0; 32]));
    state.put_dm(
        user,
        IdentityId::from_bytes([4; 32]),
        cid,
        IdentityNode::direct(
            Secret::from_bytes([5; 32]),
            ConversationId::from_bytes([6; 32]),
        ),
    );
    assert_eq!(state.sort_of(cid), Some(ConversationSort::DirectMessage));
    let gid = ConversationId::from_bytes([7; 32]);
    state.put_dm(
        user,
        IdentityId::from_bytes([4; 32]),
        gid,
        IdentityNode {
            kind: IdentityConversation::Group(GroupPhase::Failed(
                super::super::query::GroupEnd::Left,
            )),
        },
    );
    assert_eq!(state.sort_of(gid), Some(ConversationSort::Group));
    assert!(state.chains(gid).is_none());
    assert!(state.chains_mut(gid).is_none());
    let sid = ConversationId::from_bytes([8; 32]);
    state.put_sync(
        sid,
        DeviceNode::sync(
            Secret::from_bytes([9; 32]),
            ConversationId::from_bytes([10; 32]),
            crate::protocol::v1::DeviceId::from_bytes([0; 32]),
        ),
    );
    assert_eq!(state.sort_of(sid), Some(ConversationSort::Synchronization));
    assert!(
        watermark_of(&state, cid).is_empty(),
        "watermark stays empty until a Persistent ack"
    );
    assert!(
        watermark_of(&state, ConversationId::from_bytes([99; 32])).is_empty(),
        "a conversation with no txs has an empty watermark"
    );
    state.put_last_ack(
        cid,
        super::super::super::Actor::signing(vec![1]),
        [tx].into(),
    );
    state.put_last_ack(
        cid,
        super::super::super::Actor::signing(vec![2]),
        [tx].into(),
    );
    assert!(watermark_of(&state, cid).contains(&tx));
}
