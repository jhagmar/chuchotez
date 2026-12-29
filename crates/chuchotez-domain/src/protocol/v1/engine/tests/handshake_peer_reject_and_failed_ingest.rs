//! Peer reject and ingest on a failed handshake.

use super::support::{ack_all, confirming_pair};
use crate::protocol::v1::{Conversation, EngineError, FailedReason, Handshake};

#[test]
fn peer_ingest_of_reject_stores_confirmation_rejected() {
    let (mut engine, rng, inviter, invitee, ids, ie_ids) = confirming_pair();
    let rejected = engine
        .reject_established(invitee, &rng, ie_ids)
        .expect("reject");
    let writes: Vec<_> = engine.poll(&rejected.state).expect("poll").write_durable;
    let _ = ack_all(&engine, rejected.state);
    let bodies: Vec<Vec<u8>> = writes.iter().map(|w| w.body.clone()).collect();
    let ingested = engine
        .ingest_list(
            inviter,
            &rng,
            writes[0].channel.clone(),
            writes[0].tag,
            &bodies,
        )
        .expect("ingest reject");
    match engine
        .get_conversation(
            &ingested.state,
            ids.user_id,
            ids.identity_id,
            ids.conversation_id,
        )
        .expect("row")
    {
        Conversation::HandshakeDm(Handshake::Failed(FailedReason::ConfirmationRejected)) => {}
        other => panic!("peer ingest of TxReject stores ConfirmationRejected, got {other:?}"),
    }
}

#[test]
fn ingest_on_a_rejected_handshake_is_wrong_phase() {
    let (mut engine, rng, inviter, invitee, ids, ie_ids) = confirming_pair();
    let rejected = engine
        .reject_established(invitee, &rng, ie_ids)
        .expect("reject");
    let writes: Vec<_> = engine.poll(&rejected.state).expect("poll").write_durable;
    let inviter = engine
        .reject_established(inviter, &rng, ids)
        .expect("local reject")
        .state;
    let err = engine
        .ingest_list(
            inviter,
            &rng,
            writes[0].channel.clone(),
            writes[0].tag,
            &writes.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .unwrap_err();
    assert_eq!(
        err,
        EngineError::WrongPhase,
        "later ingest on a failed handshake is WrongPhase"
    );
}
