//! poll.blocked lists live identities missing DisplayName.

use super::support::unlock_tick;
use crate::protocol::v1::Policy;

#[test]
fn poll_blocked_omits_a_deleted_identity() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let deleted = engine
        .delete_identity(created.state, &rng, uid, iid)
        .expect("del");
    let blocked = engine.poll(&deleted.state).expect("poll").blocked;
    assert!(
        blocked.iter().all(|row| row.identity_id != iid),
        "poll.blocked lists live identities missing DisplayName"
    );
}
