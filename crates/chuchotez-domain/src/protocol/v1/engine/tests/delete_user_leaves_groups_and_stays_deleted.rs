//! deleteUser leaves groups and stays deleted.

use super::support::group_live_pair;
use crate::protocol::v1::Policy;

#[test]
fn delete_user_leaves_groups_and_stays_deleted() {
    let (pair, _) = group_live_pair();
    let deleted = pair
        .engine
        .delete_user(pair.ada.clone(), &pair.rng, pair.uid)
        .expect("del");
    assert!(
        pair.engine
            .create_identity(deleted.state.clone(), &pair.rng, pair.uid, Policy::Classic)
            .is_err(),
        "deleteUser drops the user so createIdentity is UnknownIds"
    );
    assert!(
        deleted.persist().len() > 1,
        "deleteUser posts TxGroupLeave on every group that identity is in"
    );
}
