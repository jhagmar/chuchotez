//! A Confirming handshake still lists PersistTag locators.

use super::support::confirming_pair;
use crate::protocol::v1::{Conversation, Handshake, HandshakeInvitee};

#[test]
fn confirming_handshake_keeps_persist_locators() {
    let (engine, _rng, _inv, ie, _ids, ie_ids) = confirming_pair();
    match engine
        .get_conversation(
            &ie,
            ie_ids.user_id,
            ie_ids.identity_id,
            ie_ids.conversation_id,
        )
        .expect("hs")
    {
        Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::Confirming { .. })) => {}
        other => panic!("{other:?}"),
    }
    let poll = engine.poll(&ie).expect("poll");
    assert!(
        !poll.list.is_empty() || !poll.listen_durable.is_empty(),
        "a Confirming handshake still lists locators so TxConfirm can arrive"
    );
}
