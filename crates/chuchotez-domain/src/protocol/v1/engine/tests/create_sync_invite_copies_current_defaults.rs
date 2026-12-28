//! create_sync_invite copies the current Defaults persistents.

use super::support::unlock_tick;
use crate::protocol::v1::{Address, Defaults, DurableChannel, Kind, NotificationPrivacy, Policy};

#[test]
fn create_sync_invite_copies_current_defaults() {
    let (engine, rng, state) = unlock_tick();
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
    let updated = engine.set_defaults(state, &rng, defaults).expect("set");
    let (invited, cid) = engine
        .create_sync_invite(
            updated.state,
            &rng,
            Policy::Classic,
            1_800_000_000,
            "phone",
            None,
        )
        .expect("sinv");
    let ticket = invited.state.ticket(cid).expect("ticket");
    assert_eq!(
        ticket.persistents,
        vec![channel],
        "createSyncInvite omitted persistents copies current Defaults.persistents"
    );
}
