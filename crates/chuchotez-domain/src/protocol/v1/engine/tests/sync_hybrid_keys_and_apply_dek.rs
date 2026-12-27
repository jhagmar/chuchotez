//! Hybrid sync device keys.

use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::{
    ConversationRef, EngineState, IdentityId, Policy, UnlockSecret, UserId, kem_pk_len,
};

#[test]
fn hybrid_sync_mints_device_keys_for_the_sync_policy() {
    let mut engine = test_engine();
    let rng = CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let ticked = engine.tick(wrapped.state, 1_700_000_000).expect("tick");
    let (created, uid) = engine.create_user(ticked.state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Hybrid)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, sid) = engine
        .create_sync_invite(
            named.state,
            &rng,
            Policy::Hybrid,
            1_800_000_000,
            "phone",
            None,
        )
        .expect("sinv");
    let inviter_pk = invited
        .state
        .device
        .keys
        .as_ref()
        .expect("inviter keys")
        .enc
        .public_bytes()
        .len();
    assert_eq!(
        inviter_pk,
        kem_pk_len(Policy::Hybrid),
        "create_sync_invite mints device keys for the Sync Policy"
    );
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
    let ie_tick = engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("itick");
    let (received, _) = engine
        .receive_sync_ticket(ie_tick.state, &rng, &ticket)
        .expect("recv");
    let notice: Vec<_> = engine.poll(&invited.state).expect("notice").write_durable;
    let ingested = engine
        .ingest_list(
            received.state,
            &rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("ingest");
    let invitee_pk = ingested
        .state
        .device
        .keys
        .as_ref()
        .expect("invitee keys")
        .enc
        .public_bytes()
        .len();
    assert_eq!(
        invitee_pk,
        kem_pk_len(Policy::Hybrid),
        "receive_sync_ticket mints device keys for the Sync Policy"
    );
}

#[test]
fn hybrid_device_keys_survive_a_later_ingest() {
    let mut engine = test_engine();
    let rng = CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let ticked = engine.tick(wrapped.state, 1_700_000_000).expect("tick");
    let (created, uid) = engine.create_user(ticked.state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Hybrid)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, sid) = engine
        .create_sync_invite(
            named.state,
            &rng,
            Policy::Hybrid,
            1_800_000_000,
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
    let ie_tick = engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("itick");
    let (received, _) = engine
        .receive_sync_ticket(ie_tick.state, &rng, &ticket)
        .expect("recv");
    let notice: Vec<_> = engine.poll(&invited.state).expect("notice").write_durable;
    let ingested = engine
        .ingest_list(
            received.state,
            &rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("ingest");
    let after = engine
        .ingest_packet(
            ingested.state,
            &rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice[0].body,
        )
        .expect("later ingest");
    let invitee_pk = after
        .state
        .device
        .keys
        .as_ref()
        .expect("invitee keys")
        .enc
        .public_bytes()
        .len();
    assert_eq!(
        invitee_pk,
        kem_pk_len(Policy::Hybrid),
        "a later ingest keeps Hybrid device keys"
    );
}

#[test]
fn sync_notice_policy_mismatch_stores_policy_not_accepted() {
    let mut engine = test_engine();
    let rng = CounterRng::new();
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
            Policy::Hybrid,
            1_800_000_000,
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
    let ie_wrap = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("tablet-p".into()),
        )
        .expect("ie-wrap");
    let ie_tick = engine.tick(ie_wrap.state, 1_700_000_000).expect("ie-tick");
    let (received, _) = engine
        .receive_sync_ticket(ie_tick.state, &rng, &ticket)
        .expect("recv");
    let notice: Vec<_> = engine.poll(&invited.state).expect("notice").write_durable;
    let ingested = engine
        .ingest_list(
            received.state,
            &rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("ingest");
    assert!(
        matches!(
            engine
                .get_conversation(
                    &ingested.state,
                    UserId::from_bytes([0; 32]),
                    IdentityId::from_bytes([0; 32]),
                    sid
                )
                .expect("hs"),
            crate::protocol::v1::Conversation::HandshakeSync(
                crate::protocol::v1::Handshake::Failed(
                    crate::protocol::v1::FailedReason::PolicyNotAccepted {
                        policy: Policy::Hybrid
                    }
                )
            )
        ),
        "a Sync TxNotice.policy that differs from the Sync Policy stores PolicyNotAccepted"
    );
}
