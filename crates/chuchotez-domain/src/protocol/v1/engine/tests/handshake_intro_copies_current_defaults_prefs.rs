//! Handshake intros copy current Defaults prefs.

use super::support::{ack_all, unlock_tick};
use crate::protocol::v1::payload::TxPayload;
use crate::protocol::v1::{
    Address, ConversationRef, Defaults, DurableChannel, EngineState, Kind, NotificationPrivacy,
    Policy,
};

#[test]
fn handshake_intro_copies_current_defaults_prefs() {
    let (mut engine, rng, state) = unlock_tick();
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
        false,
        true,
        Some(60),
        false,
        NotificationPrivacy::Name,
    )
    .expect("d");
    let updated = engine
        .set_defaults(named.state, &rng, defaults.clone())
        .expect("set");
    let (invited, cid) = engine
        .create_invite(updated.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: cid,
    };
    let ticket = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let notice = engine.poll(&invited.state).expect("p").write_durable;
    let _inviter = ack_all(&engine, invited.state);
    let ie = engine.tick(EngineState::new(), 1_700_000_000).expect("t");
    let (ie_user, ie_uid) = engine.create_user(ie.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let ie_set = engine
        .set_defaults(ie_named.state, &rng, defaults)
        .expect("ieset");
    let (received, _) = engine
        .receive_ticket(ie_set.state, &rng, ie_uid, ie_iid, &ticket)
        .expect("recv");
    let minted = engine
        .ingest_list(
            received.state,
            &rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("notice");
    let intro = minted
        .state
        .bodies()
        .into_iter()
        .find_map(|body| match body.payload {
            TxPayload::InviteeIntro(intro) => Some(intro),
            _ => None,
        })
        .expect("intro");
    assert!(
        !intro.prefs.online_visible,
        "handshake intro prefs copy current Defaults"
    );
    assert_eq!(intro.prefs.disappear_after, Some(60));
}
