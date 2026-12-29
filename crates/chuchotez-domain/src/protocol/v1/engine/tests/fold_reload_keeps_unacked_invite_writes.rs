//! Fold reload keeps unacked invite writes.

use super::support::unlock_tick;
use crate::protocol::v1::Policy;

#[test]
fn fold_reload_keeps_unacked_invite_writes() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let invited = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let mut fold_state = invited.0.state;
    fold_state.cover_last_acks();
    let folded = engine.fold(fold_state).expect("fold");
    let restored = engine.apply_folded(&folded.snapshot).expect("reload");
    let ticked = engine.tick(restored, 1_700_000_000).expect("tick");
    assert!(
        !engine
            .poll(&ticked.state)
            .expect("poll")
            .write_durable
            .is_empty(),
        "reload keeps unacked poll.write_durable packets"
    );
}
