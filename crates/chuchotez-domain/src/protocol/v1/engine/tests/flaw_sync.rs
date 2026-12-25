use super::support::ack_all;
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::TxPayload;
use crate::protocol::v1::{
    Conversation, ConversationRef, EngineState, IdentityId, Policy, UnlockSecret, UserId,
};

fn established_sync() -> (
    super::super::Engine,
    CounterRng,
    EngineState,
    EngineState,
    ConversationRef,
    ConversationRef,
) {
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
    let ticket_s = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let notice_writes: Vec<_> = engine
        .poll(&invited.state)
        .expect("p")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let inviter = ack_all(&engine, invited.state);
    let ie_tick = engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("it")
        .state;
    let (received, _) = engine
        .receive_sync_ticket(ie_tick, &rng, &ticket_s)
        .expect("recv");
    let named_ie = engine
        .set_device_name(received.state, &rng, "tablet")
        .expect("dn");
    let bodies: Vec<Vec<u8>> = notice_writes.iter().map(|w| w.2.clone()).collect();
    let minted = engine
        .ingest_list(
            named_ie.state,
            &rng,
            notice_writes[0].0.clone(),
            notice_writes[0].1,
            &bodies,
        )
        .expect("ing");
    let intro_writes: Vec<_> = engine
        .poll(&minted.state)
        .expect("ip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let sent = ack_all(&engine, minted.state);
    let intro_bodies: Vec<Vec<u8>> = intro_writes.iter().map(|w| w.2.clone()).collect();
    let inv_minted = engine
        .ingest_list(
            inviter,
            &rng,
            intro_writes[0].0.clone(),
            intro_writes[0].1,
            &intro_bodies,
        )
        .expect("iing");
    let inv_intro_writes: Vec<_> = engine
        .poll(&inv_minted.state)
        .expect("iip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let inv_conf = ack_all(&engine, inv_minted.state);
    let ie_conf = engine
        .ingest_list(
            sent,
            &rng,
            inv_intro_writes[0].0.clone(),
            inv_intro_writes[0].1,
            &inv_intro_writes
                .iter()
                .map(|w| w.2.clone())
                .collect::<Vec<_>>(),
        )
        .expect("ieing");
    let ie_ok = engine
        .confirm_established(ie_conf.state, &rng, ids)
        .expect("ieconf");
    let inv_ok = engine
        .confirm_established(inv_conf, &rng, ids)
        .expect("conf");
    let child = engine
        .list_conversations(&inv_ok.state, zeros, zid)
        .expect("list")
        .into_iter()
        .find_map(|r| match r.conversation {
            Conversation::Synchronization(_) => Some(r.conversation_id),
            _ => None,
        })
        .expect("child");
    let ie_child = engine
        .list_conversations(&ie_ok.state, zeros, zid)
        .expect("ielist")
        .into_iter()
        .find_map(|r| match r.conversation {
            Conversation::Synchronization(_) => Some(r.conversation_id),
            _ => None,
        })
        .expect("iechild");
    (
        engine,
        rng,
        inv_ok.state,
        ie_ok.state,
        ConversationRef {
            user_id: zeros,
            identity_id: zid,
            conversation_id: child,
        },
        ConversationRef {
            user_id: zeros,
            identity_id: zid,
            conversation_id: ie_child,
        },
    )
}

#[test]
fn sync_send_mints_ratchet_advertise_when_owed() {
    let (engine, rng, mut ada, _, ada_ids, _) = established_sync();
    for _ in 0..50 {
        ada = engine
            .send_presence(ada, &rng, ada_ids)
            .expect("presence")
            .state;
    }
    let advertised = ada.bodies().iter().any(|b| {
        b.conversation_id == ada_ids.conversation_id
            && matches!(b.payload, TxPayload::Advertise { .. })
    });
    assert!(advertised, "established Sync mints TxAdvertise when owed");
}

#[test]
fn hold_sync_dek_on_a_direct_message_is_wrong_phase() {
    let pair = super::support::established_pair();
    let (sync, _) = pair
        .engine
        .create_sync_invite(
            pair.ada.clone(),
            &pair.rng,
            Policy::Classic,
            1_800_000_000,
            "phone",
            None,
        )
        .expect("sync");
    let mut engine = pair.engine;
    assert_eq!(
        engine.hold_sync_dek(&sync.state, &[0; 32]).unwrap_err(),
        crate::protocol::v1::EngineError::WrongPhase
    );
}

#[test]
fn fold_restores_kicked_devices_and_apply_notes_the_kick() {
    let (engine, rng, ada, _, _, _) = established_sync();
    let peer = ada
        .device
        .conversations
        .values()
        .find_map(|n| match &n.kind {
            super::super::party::DeviceConversation::Synchronization { peer, .. } => Some(*peer),
            _ => None,
        })
        .expect("peer");
    let kicked = engine.kick_device(ada, &rng, peer).expect("kick");
    assert!(kicked.state.device.kicked.contains(&peer));
    let mut fold_state = kicked.state.clone();
    fold_state.persist_log.clear();
    fold_state.cover_last_acks();
    let folded = engine.fold(fold_state).expect("fold");
    let restored = engine.apply_folded(&folded.snapshot).expect("restore");
    assert!(
        restored.device.kicked.contains(&peer),
        "fold restores device.kicked"
    );
    let applied = engine
        .apply(restored, kicked.persist().first().expect("persist"))
        .expect("apply");
    assert!(applied.device.kicked.contains(&peer));
}

#[test]
fn linked_devices_do_not_reuse_a_persist_nonce() {
    let (engine, rng, ada, bob, _, _) = established_sync();
    let (ada_user, _) = engine.create_user(ada, &rng).expect("ada user");
    let bob_ready = engine.tick(bob, 1_700_000_001).expect("bob tick").state;
    let (bob_user, _) = engine.create_user(bob_ready, &rng).expect("bob user");
    let a = &ada_user.persist()[0];
    let b = &bob_user.persist()[0];
    let an = if a.len() > 44 { &a[32..44] } else { &a[..12] };
    let bn = if b.len() > 44 { &b[32..44] } else { &b[..12] };
    assert_ne!(
        an, bn,
        "linked devices seal persist records under distinct nonces"
    );
}
