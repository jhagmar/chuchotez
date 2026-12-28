//! Proofs for protocol and engine flaws found in the audit.

use super::support::{established_pair, invitee_ready};
use crate::protocol::v1::{ConversationRef, EngineError, Policy};

#[test]
fn ticket_host_string_refuses_ids_that_do_not_own_the_row() {
    let pair = established_pair();
    let (created, iid_b) = pair
        .engine
        .create_identity(pair.ada.clone(), &pair.rng, pair.uid, Policy::Classic)
        .expect("idb");
    let named = pair
        .engine
        .set_display_name(created.state, &pair.rng, pair.uid, iid_b, "Other")
        .expect("name");
    let (invited, cid) = pair
        .engine
        .create_invite(
            named.state,
            &pair.rng,
            pair.uid,
            pair.iid,
            1_800_000_000,
            None,
        )
        .expect("inv");
    let wrong = ConversationRef {
        user_id: pair.uid,
        identity_id: iid_b,
        conversation_id: cid,
    };
    assert_eq!(
        pair.engine
            .ticket_host_string(&invited.state, &wrong)
            .unwrap_err(),
        EngineError::UnknownIds
    );
}

#[test]
fn ingest_packet_requires_an_unlocked_engine() {
    let (mut engine, rng, invitee, writes, _) = invitee_ready();
    engine.lock();
    assert_eq!(
        engine
            .ingest_packet(
                invitee,
                &rng,
                writes[0].0.clone(),
                writes[0].1,
                &writes[0].2,
            )
            .unwrap_err(),
        EngineError::Locked
    );
}
