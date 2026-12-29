//! Apply of a local invitee intro restores IntroductionMinted.

use super::support::unlock_tick;
use crate::protocol::v1::{
    Conversation, ConversationRef, Engine, EngineState, Handshake, HandshakeInvitee, Policy,
};

fn handshake_of(engine: &Engine, state: &EngineState, ids: ConversationRef) -> Handshake {
    match engine
        .get_conversation(state, ids.user_id, ids.identity_id, ids.conversation_id)
        .expect("hs")
    {
        Conversation::HandshakeDm(hs) => hs,
        other => panic!("{other:?}"),
    }
}

#[test]
fn apply_of_invitee_intro_restores_introduction_minted() {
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
    let ie = engine.tick(EngineState::new(), 1_700_000_000).expect("t");
    let (ie_user, ie_uid) = engine.create_user(ie.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let received = engine
        .receive_ticket(ie_id.state, &rng, ie_uid, ie_iid, &ticket)
        .expect("recv");
    let ingested = engine
        .ingest_list(
            received.0.state,
            &rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("notice");
    let ie_ids = ConversationRef {
        user_id: ie_uid,
        identity_id: ie_iid,
        conversation_id: cid,
    };
    assert!(matches!(
        handshake_of(&engine, &ingested.state, ie_ids),
        Handshake::Invitee(HandshakeInvitee::InviteReceived { .. })
    ));
    let folded = engine.fold(ingested.state);
    let Ok(folded) = folded else {
        panic!("fold InviteReceived");
    };
    let named = engine
        .set_display_name(folded.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("name");
    let intro_rec = named.persist().last().cloned().expect("intro persist");
    let restored = engine.apply_folded(&folded.snapshot).expect("reload");
    let applied = engine.apply(restored, &intro_rec).expect("apply intro");
    assert!(
        matches!(
            handshake_of(&engine, &applied, ie_ids),
            Handshake::Invitee(HandshakeInvitee::IntroductionMinted { .. })
        ),
        "apply of the local invitee intro restores IntroductionMinted"
    );
}
