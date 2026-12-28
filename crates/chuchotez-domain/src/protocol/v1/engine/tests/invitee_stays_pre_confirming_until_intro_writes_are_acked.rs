//! Invitee Confirming waits for writeAck of the intro set.

use super::support::{ack_all, unlock_tick};
use crate::protocol::v1::{
    Conversation, ConversationRef, EngineState, Handshake, HandshakeInvitee, Policy,
};

#[test]
fn invitee_stays_pre_confirming_until_intro_writes_are_acked() {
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
    let notice = engine.poll(&invited.state).expect("p").write_durable;
    let inviter = ack_all(&engine, invited.state);
    let ie = engine.tick(EngineState::new(), 1_700_000_000).expect("t");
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
    let minted = engine
        .ingest_list(
            received.state,
            &rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("notice");
    let intro = engine.poll(&minted.state).expect("ip").write_durable;
    let inv_minted = engine
        .ingest_list(
            inviter,
            &rng,
            intro[0].channel.clone(),
            intro[0].tag,
            &intro.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("intro");
    let inv_intro = engine.poll(&inv_minted.state).expect("iip").write_durable;
    let ie_ids = ConversationRef {
        user_id: ie_uid,
        identity_id: ie_iid,
        conversation_id: cid,
    };
    let ingested = engine
        .ingest_list(
            minted.state,
            &rng,
            inv_intro[0].channel.clone(),
            inv_intro[0].tag,
            &inv_intro.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("inviter intro");
    assert!(
        !matches!(
            engine
                .get_conversation(
                    &ingested.state,
                    ie_ids.user_id,
                    ie_ids.identity_id,
                    ie_ids.conversation_id
                )
                .expect("hs"),
            Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::Confirming { .. }))
        ),
        "Invitee Confirming waits for writeAck of the intro set"
    );
}
