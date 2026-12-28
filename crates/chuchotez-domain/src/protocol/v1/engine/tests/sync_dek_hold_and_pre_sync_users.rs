//! sync dek hold and pre sync users.

use super::support::{ack_all, sync_after_user, unlock_tick};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::{
    ConversationRef, EngineError, EngineState, IdentityId, Policy, UnlockSecret, UserId,
};

#[test]
fn open_sync_dek_is_wrong_phase_when_a_dek_is_already_held() {
    let (mut engine, rng, state) = unlock_tick();
    let (invited, _) = engine
        .create_sync_invite(state, &rng, Policy::Classic, 1_800_000_000, "phone", None)
        .expect("sync");
    assert_eq!(
        engine.open_sync_dek(&invited.state, &[0; 64]).unwrap_err(),
        EngineError::WrongPhase
    );
}

#[test]
fn linked_device_lists_users_created_before_the_sync() {
    let (engine, _, phone, tablet, uid) = sync_after_user();
    assert!(engine.list_users(&phone).expect("phone").contains(&uid));
    assert!(
        engine.list_users(&tablet).expect("tablet").contains(&uid),
        "Synchronization copies users that already existed on the inviting device"
    );
}

#[test]
fn invitee_engine_holds_the_synced_dek_on_its_own_handle() {
    let mut inviter = test_engine();
    let mut invitee = test_engine();
    let rng = CounterRng::new();
    let wrapped = inviter
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let ticked = inviter.tick(wrapped.state, 1_700_000_000).expect("tick");
    let (invited, sid) = inviter
        .create_sync_invite(
            ticked.state,
            &rng,
            Policy::Classic,
            1_800_000_000,
            "phone",
            None,
        )
        .expect("sinv");
    let zeros = UserId::from_bytes([0; 32]);
    let zid = IdentityId::from_bytes([0; 32]);
    let ids = ConversationRef {
        user_id: zeros,
        identity_id: zid,
        conversation_id: sid,
    };
    let ticket = inviter
        .ticket_host_string(&invited.state, &ids)
        .expect("ticket");
    let notice_writes: Vec<_> = inviter
        .poll(&invited.state)
        .expect("p")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let mut phone = ack_all(&inviter, invited.state);

    let ie_wrapped = invitee
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("tablet-pass".into()),
        )
        .expect("ie wrap");
    let ie_tick = invitee
        .tick(ie_wrapped.state, 1_700_000_000)
        .expect("ie tick");
    let (received, _) = invitee
        .receive_sync_ticket(ie_tick.state, &rng, &ticket)
        .expect("recv");
    let named = invitee
        .set_device_name(received.state, &rng, "tablet")
        .expect("dn");
    let bodies: Vec<Vec<u8>> = notice_writes.iter().map(|w| w.2.clone()).collect();
    let minted = invitee
        .ingest_list(
            named.state,
            &rng,
            notice_writes[0].0.clone(),
            notice_writes[0].1,
            &bodies,
        )
        .expect("ing");
    let intro_writes: Vec<_> = invitee
        .poll(&minted.state)
        .expect("ip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let mut tablet = ack_all(&invitee, minted.state);
    let intro_bodies: Vec<Vec<u8>> = intro_writes.iter().map(|w| w.2.clone()).collect();
    let inv_minted = inviter
        .ingest_list(
            phone,
            &rng,
            intro_writes[0].0.clone(),
            intro_writes[0].1,
            &intro_bodies,
        )
        .expect("iing");
    let inv_intro_writes: Vec<_> = inviter
        .poll(&inv_minted.state)
        .expect("iip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    phone = ack_all(&inviter, inv_minted.state);
    tablet = invitee
        .ingest_list(
            tablet,
            &rng,
            inv_intro_writes[0].0.clone(),
            inv_intro_writes[0].1,
            &inv_intro_writes
                .iter()
                .map(|w| w.2.clone())
                .collect::<Vec<_>>(),
        )
        .expect("ieing")
        .state;
    tablet = invitee
        .confirm_established(tablet, &rng, ids)
        .expect("ieconf")
        .state;
    let confirmed = inviter.confirm_established(phone, &rng, ids).expect("conf");
    let dek_writes = confirmed.state.writes.clone();
    for write in dek_writes {
        tablet = invitee
            .ingest_packet(tablet, &rng, write.channel, write.tag, &write.body)
            .expect("invitee ingest of TxSyncDek stores the wrap")
            .state;
    }
    let ct = tablet
        .bodies()
        .into_iter()
        .find_map(|body| match body.payload {
            crate::protocol::v1::payload::TxPayload::SyncDek { ct } => Some(ct),
            _ => None,
        })
        .expect("sync dek wrap");
    invitee.lock();
    invitee
        .open_sync_dek(&tablet, &ct)
        .expect("openSyncDek holds the inviter DEK after lock");
    invitee
        .list_users(&tablet)
        .expect("invitee holds the synced DEK after ingest");
}

#[test]
fn apply_of_tx_sync_dek_holds_the_synced_key() {
    let mut inviter = test_engine();
    let mut invitee = test_engine();
    let rng = CounterRng::new();
    let wrapped = inviter
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let ticked = inviter.tick(wrapped.state, 1_700_000_000).expect("tick");
    let (created, uid) = inviter.create_user(ticked.state, &rng).expect("user");
    let (created, iid) = inviter
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = inviter
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, sid) = inviter
        .create_sync_invite(
            named.state,
            &rng,
            Policy::Classic,
            1_800_000_000,
            "phone",
            None,
        )
        .expect("sinv");
    let zeros = UserId::from_bytes([0; 32]);
    let zid = IdentityId::from_bytes([0; 32]);
    let ids = ConversationRef {
        user_id: zeros,
        identity_id: zid,
        conversation_id: sid,
    };
    let ticket = inviter
        .ticket_host_string(&invited.state, &ids)
        .expect("ticket");
    let notice_writes: Vec<_> = inviter
        .poll(&invited.state)
        .expect("p")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let mut phone = ack_all(&inviter, invited.state);
    let ie_wrapped = invitee
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("tablet-pass".into()),
        )
        .expect("ie wrap");
    let ie_tick = invitee
        .tick(ie_wrapped.state, 1_700_000_000)
        .expect("ie tick");
    let (received, _) = invitee
        .receive_sync_ticket(ie_tick.state, &rng, &ticket)
        .expect("recv");
    let named_ie = invitee
        .set_device_name(received.state, &rng, "tablet")
        .expect("dn");
    let minted = invitee
        .ingest_list(
            named_ie.state,
            &rng,
            notice_writes[0].0.clone(),
            notice_writes[0].1,
            &notice_writes
                .iter()
                .map(|w| w.2.clone())
                .collect::<Vec<_>>(),
        )
        .expect("ing");
    let intro_writes: Vec<_> = invitee
        .poll(&minted.state)
        .expect("ip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let mut tablet = ack_all(&invitee, minted.state);
    phone = inviter
        .ingest_list(
            phone,
            &rng,
            intro_writes[0].0.clone(),
            intro_writes[0].1,
            &intro_writes.iter().map(|w| w.2.clone()).collect::<Vec<_>>(),
        )
        .expect("iing")
        .state;
    let inv_intro: Vec<_> = inviter
        .poll(&phone)
        .expect("iip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    phone = ack_all(&inviter, phone);
    tablet = invitee
        .ingest_list(
            tablet,
            &rng,
            inv_intro[0].0.clone(),
            inv_intro[0].1,
            &inv_intro.iter().map(|w| w.2.clone()).collect::<Vec<_>>(),
        )
        .expect("ieing")
        .state;
    tablet = invitee
        .confirm_established(tablet, &rng, ids)
        .expect("ieconf")
        .state;
    let confirmed = inviter.confirm_established(phone, &rng, ids).expect("conf");
    let dek_writes = confirmed.state.writes.clone();
    let mut persist = Vec::new();
    for write in &dek_writes {
        let ok = invitee
            .ingest_packet(tablet, &rng, write.channel.clone(), write.tag, &write.body)
            .expect("ingest dek wrap");
        persist.extend(ok.persist().iter().cloned());
        tablet = ok.state;
        if tablet.bodies().iter().any(|body| {
            matches!(
                body.payload,
                crate::protocol::v1::payload::TxPayload::SyncDek { .. }
            )
        }) {
            break;
        }
    }
    let mut applied = tablet.clone();
    for rec in persist {
        applied = invitee.apply(applied, &rec).expect("apply SyncDek");
    }
    let ct = applied
        .bodies()
        .into_iter()
        .find_map(|body| match body.payload {
            crate::protocol::v1::payload::TxPayload::SyncDek { ct } => Some(ct),
            _ => None,
        })
        .expect("sync dek wrap");
    invitee.lock();
    invitee
        .open_sync_dek(&applied, &ct)
        .expect("openSyncDek holds the synced key");
    invitee
        .list_users(&applied)
        .expect("apply of TxSyncDek holds the synced DEK");
}
