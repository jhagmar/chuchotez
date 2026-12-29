//! An invitee who receives the ticket in a later hour still opens the notice.

use super::support::{ack_all, unlock_tick};
use crate::protocol::v1::{
    Conversation, ConversationRef, EngineState, Handshake, HandshakeInvitee, Policy,
};

#[test]
fn invite_tag_hour_rollover_still_delivers_the_notice() {
    let (mut engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, cid) = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: cid,
    };
    let ticket = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let inviter = ack_all(&engine, invited.state);
    let later = 1_700_000_000 + 3600;
    let inviter = engine.tick(inviter, later).expect("roll").state;
    let ie = engine.tick(EngineState::new(), later).expect("it");
    let (ie_user, ie_uid) = engine.create_user(ie.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let (received, _) = engine
        .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket)
        .expect("recv");
    let writes = engine.poll(&inviter).expect("p").write_durable;
    let mut invitee = received.state;
    if writes.is_empty() {
        for locator in engine.poll(&invitee).expect("list").list {
            invitee = engine
                .ingest_list(invitee, &rng, locator.channel, locator.tag, &[])
                .expect("empty")
                .state;
        }
    } else {
        invitee = engine
            .ingest_list(
                invitee,
                &rng,
                writes[0].channel.clone(),
                writes[0].tag,
                &writes.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
            )
            .expect("notice")
            .state;
    }
    let opened = engine
        .list_conversations(&invitee, ie_uid, ie_iid)
        .expect("list")
        .into_iter()
        .any(|row| {
            matches!(
                row.conversation,
                Conversation::HandshakeDm(Handshake::Invitee(
                    HandshakeInvitee::InviteReceived { .. }
                        | HandshakeInvitee::IntroductionMinted { .. }
                ))
            )
        });
    assert!(
        opened,
        "an invitee who receives the ticket in a later hour still opens the notice"
    );
}
