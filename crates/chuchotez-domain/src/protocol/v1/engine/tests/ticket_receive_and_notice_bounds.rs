//! ticket receive and notice bounds.

use super::support::unlock_tick;
use crate::protocol::v1::codec::{parse_durable_list, parse_ephemeral_list};
use crate::protocol::v1::fixtures::{sample_durable, test_engine};
use crate::protocol::v1::{
    ConversationRef, EngineError, EngineState, IdentityId, Json, Policy, UnlockSecret, UserId,
};

#[test]
fn receive_ticket_refuses_unknown_identity() {
    let (engine, rng, state) = unlock_tick();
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
    let ticket = engine
        .ticket_host_string(
            &invited.state,
            &ConversationRef {
                user_id: uid,
                identity_id: iid,
                conversation_id: cid,
            },
        )
        .expect("ticket");
    assert_eq!(
        engine
            .receive_ticket(
                invited.state,
                &rng,
                UserId::from_bytes([9; 32]),
                IdentityId::from_bytes([8; 32]),
                &ticket,
            )
            .unwrap_err(),
        EngineError::UnknownIds
    );
}

#[test]
fn receive_ticket_refuses_an_expired_ticket() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, cid) = engine
        .create_invite(named.state, &rng, uid, iid, 1_700_000_100, None)
        .expect("inv");
    let ticket = engine
        .ticket_host_string(
            &invited.state,
            &ConversationRef {
                user_id: uid,
                identity_id: iid,
                conversation_id: cid,
            },
        )
        .expect("ticket");
    let later = engine.tick(invited.state, 1_700_000_200).expect("later");
    let (bob, bob_uid) = engine.create_user(later.state, &rng).expect("bob");
    let (bob, bob_iid) = engine
        .create_identity(bob.state, &rng, bob_uid, Policy::Classic)
        .expect("bob-id");
    assert!(
        engine
            .receive_ticket(bob.state, &rng, bob_uid, bob_iid, &ticket)
            .is_err(),
        "receive_ticket refuses a ticket whose expires is not after ticked now"
    );
}

#[test]
fn receive_sync_ticket_refuses_an_expired_ticket() {
    let mut engine = test_engine();
    let rng = crate::protocol::v1::fixtures::CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let ticked = engine.tick(wrapped.state, 1_700_000_000).expect("tick");
    let (invited, sid) = engine
        .create_sync_invite(
            ticked.state,
            &rng,
            Policy::Classic,
            1_700_000_100,
            "phone",
            None,
        )
        .expect("sinv");
    let ticket = engine
        .ticket_host_string(
            &invited.state,
            &ConversationRef {
                user_id: UserId::from_bytes([0; 32]),
                identity_id: IdentityId::from_bytes([0; 32]),
                conversation_id: sid,
            },
        )
        .expect("ticket");
    let later_wrap = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("ie-wrap");
    let later = engine.tick(later_wrap.state, 1_700_000_200).expect("later");
    assert_eq!(
        engine
            .receive_sync_ticket(later.state, &rng, &ticket)
            .unwrap_err(),
        EngineError::MalformedTicket,
        "receive_sync_ticket refuses a ticket whose expires is not after ticked now"
    );
}

#[test]
fn receive_ticket_refuses_duplicate_persistents() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let dup = sample_durable();
    let ticket_value = crate::protocol::v1::Ticket {
        secret: crate::protocol::v1::Secret::from_bytes([7; 32]),
        persistents: vec![dup.clone(), dup],
        expires: crate::protocol::v1::UnixSeconds::from_u64(1_800_000_000),
    };
    let packed = engine
        .suite
        .compress()
        .compress(&engine.suite.canonical_json().encode(
            &crate::protocol::v1::codec::ticket_to_json(engine.suite.b64u(), &ticket_value),
        ));
    let ticket = engine.suite.b64u().encode(&packed);
    let (bob, bob_uid) = engine.create_user(named.state, &rng).expect("bob");
    let (bob, bob_iid) = engine
        .create_identity(bob.state, &rng, bob_uid, Policy::Classic)
        .expect("bob-id");
    assert_eq!(
        engine
            .receive_ticket(bob.state, &rng, bob_uid, bob_iid, &ticket)
            .unwrap_err(),
        EngineError::MalformedTicket
    );
}

#[test]
fn notice_parse_refuses_empty_or_duplicate_persistents() {
    let ch = Json::Object(vec![
        ("kind".into(), Json::String("nostr".into())),
        ("address".into(), Json::String("wss://relay.example".into())),
    ]);
    assert!(parse_durable_list(&Json::Array(Vec::new())).is_err());
    assert!(parse_durable_list(&Json::Array(vec![ch.clone(), ch])).is_err());
    assert!(
        parse_ephemeral_list(&Json::Array(vec![
            Json::Object(vec![
                ("kind".into(), Json::String("webrtc".into())),
                ("address".into(), Json::String("https://eph.example".into())),
            ]),
            Json::Object(vec![
                ("kind".into(), Json::String("webrtc".into())),
                ("address".into(), Json::String("https://eph.example".into())),
            ]),
        ]))
        .is_err()
    );
}

#[test]
fn receive_ticket_refuses_an_oversize_host_string() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let huge = "A".repeat(9000);
    assert_eq!(
        engine
            .receive_ticket(created.state, &rng, uid, iid, &huge)
            .unwrap_err(),
        EngineError::MalformedTicket
    );
}
