//! Apply of a local TxConfirm restores the spawned child.

use super::support::confirming_pair;
use crate::protocol::v1::Conversation;

#[test]
fn apply_of_local_confirm_restores_the_spawned_child() {
    let (mut engine, rng, inv, _ie, ids, _ie_ids) = confirming_pair();
    let mut confirming = inv.clone();
    confirming.cover_last_acks();
    let folded = engine.fold(confirming).expect("fold");
    let confirmed = engine.confirm_established(inv, &rng, ids).expect("confirm");
    let persist = confirmed.persist()[0].clone();
    let child = engine
        .list_conversations(&confirmed.state, ids.user_id, ids.identity_id)
        .expect("list")
        .into_iter()
        .find(|row| matches!(row.conversation, Conversation::DirectMessage(_)))
        .expect("child")
        .conversation_id;
    let restored = engine.apply_folded(&folded.snapshot).expect("reload");
    let applied = engine.apply(restored, &persist).expect("apply confirm");
    assert!(
        applied.established_secret(child).is_some(),
        "apply of the local TxConfirm restores the spawned child"
    );
}
