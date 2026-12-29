//! create_invite copies the current Defaults persistents.

use super::support::unlock_tick;
use crate::protocol::v1::{Address, Defaults, DurableChannel, Kind, NotificationPrivacy, Policy};

#[test]
fn create_invite_copies_current_defaults() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let defaults = Defaults::try_new(
        vec![DurableChannel::new(
            Kind::try_from("https").expect("k"),
            Address::try_from("https://relay.example/next").expect("a"),
        )],
        Vec::new(),
        true,
        true,
        true,
        None,
        false,
        NotificationPrivacy::Name,
    )
    .expect("d");
    let channel = defaults.persistents()[0].clone();
    let updated = engine
        .set_defaults(named.state, &rng, defaults)
        .expect("set");
    let (invited, cid) = engine
        .create_invite(updated.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let ticket = invited.state.ticket(cid).expect("ticket");
    assert_eq!(
        ticket.persistents,
        vec![channel],
        "createInvite omitted persistents copies current Defaults.persistents"
    );
}
