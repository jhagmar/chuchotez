//! deleteIdentity drops DMs and the identity row.

use super::support::established_pair;
use crate::protocol::v1::EngineError;

#[test]
fn delete_identity_drops_direct_messages_and_the_identity_row() {
    let pair = established_pair();
    let deleted = pair
        .engine
        .delete_identity(pair.ada.clone(), &pair.rng, pair.uid, pair.iid)
        .expect("del");
    assert!(
        pair.engine
            .list_conversations(&deleted.state, pair.uid, pair.iid)
            .expect("list")
            .is_empty(),
        "deleteIdentity drops DMs and the identity"
    );
    assert_eq!(
        pair.engine
            .send_text(deleted.state, &pair.rng, pair.ada_ids, "hi", None)
            .unwrap_err(),
        EngineError::UnknownIds
    );
}
