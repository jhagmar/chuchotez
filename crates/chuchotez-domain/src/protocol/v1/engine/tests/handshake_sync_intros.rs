use super::super::EngineState;
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::TxPayload;
use crate::protocol::v1::{EngineError, IdentityId, Policy, UnlockSecret, UserId};

use super::support::ack_all;

#[test]
fn handshake_sync_intros() {
    use super::super::{
        Conversation, ConversationRef, FailedReason, Handshake, HandshakeInvitee, HandshakeInviter,
    };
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
    assert!(matches!(
        engine
            .get_conversation(&minted.state, zeros, zid, sid)
            .expect("ir"),
        Conversation::HandshakeSync(Handshake::Invitee(
            HandshakeInvitee::IntroductionMinted { .. }
        ))
    ));
    let intro_writes: Vec<_> = engine
        .poll(&minted.state)
        .expect("ip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let sent = ack_all(&engine, minted.state);
    assert!(matches!(
        engine.get_conversation(&sent, zeros, zid, sid).expect("is"),
        Conversation::HandshakeSync(Handshake::Invitee(
            HandshakeInvitee::IntroductionSent { .. }
        ))
    ));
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
    assert!(matches!(
        engine
            .get_conversation(&inv_minted.state, zeros, zid, sid)
            .expect("im"),
        Conversation::HandshakeSync(Handshake::Inviter(
            HandshakeInviter::IntroductionMinted { .. }
        ))
    ));
    let inv_intro_writes: Vec<_> = engine
        .poll(&inv_minted.state)
        .expect("iip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let inv_conf = ack_all(&engine, inv_minted.state);
    assert!(matches!(
        engine
            .get_conversation(&inv_conf, zeros, zid, sid)
            .expect("ic"),
        Conversation::HandshakeSync(Handshake::Inviter(HandshakeInviter::Confirming {
            confirmation_digest: ref d,
            ..
        })) if !d.is_empty()
    ));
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
    assert!(matches!(
        engine
            .get_conversation(&ie_conf.state, zeros, zid, sid)
            .expect("iec"),
        Conversation::HandshakeSync(Handshake::Invitee(HandshakeInvitee::Confirming {
            confirmation_digest: ref d,
            ..
        })) if !d.is_empty()
    ));
    let mut missing_sync = ie_conf.state.clone();
    missing_sync.retain_bodies(|_, body| {
        !matches!(
            body.payload,
            TxPayload::InviterIntro(_)
                | TxPayload::InviteeIntro(_)
                | TxPayload::SyncInviterIntro(_)
                | TxPayload::SyncInviteeIntro(_)
        )
    });
    assert_eq!(
        engine
            .confirm_established(missing_sync, &rng, ids)
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    let rejected = engine
        .reject_established(inv_conf.clone(), &rng, ids)
        .expect("rej");
    assert!(matches!(
        engine
            .get_conversation(&rejected.state, zeros, zid, sid)
            .expect("rejq"),
        Conversation::HandshakeSync(Handshake::Failed(FailedReason::ConfirmationRejected))
    ));
    let confirmed = engine
        .confirm_established(ie_conf.state, &rng, ids)
        .expect("conf");
    assert!(matches!(
        engine
            .get_conversation(&confirmed.state, zeros, zid, sid)
            .expect("est"),
        Conversation::HandshakeSync(Handshake::Invitee(HandshakeInvitee::Confirming { .. }))
    ));
    let rows = engine
        .list_conversations(&confirmed.state, zeros, zid)
        .expect("slist");
    assert_eq!(rows.len(), 2);
    let child = rows
        .iter()
        .find_map(|r| match r.conversation {
            Conversation::Synchronization(_) => Some(r.conversation_id),
            _ => None,
        })
        .expect("schild");
    assert!(matches!(
        engine
            .get_conversation(&confirmed.state, zeros, zid, child)
            .expect("schq"),
        Conversation::Synchronization(_)
    ));
    let mut fold_s = confirmed.state.clone();
    fold_s.cover_last_acks();
    let snap_s = engine.fold(fold_s).expect("sfoldc");
    let restored_s = engine.apply_folded(&snap_s.snapshot).expect("safc");
    assert!(restored_s.is_sync_established(child));
    let mut child_ids = ids;
    child_ids.conversation_id = child;
    engine
        .delete_conversation(confirmed.state.clone(), &rng, child_ids)
        .expect("delschild");
    engine
        .leave_sync(confirmed.state.clone(), &rng)
        .expect("lsync");
    let expired = engine.tick(inv_conf, 1_900_000_000).expect("exp");
    assert!(matches!(
        engine
            .get_conversation(&expired.state, zeros, zid, sid)
            .expect("exq"),
        Conversation::HandshakeSync(Handshake::Failed(FailedReason::InviteExpired { .. }))
    ));
    let _ = format!("{engine:?}");
    let _ = confirmed.persist();
    let _ = confirmed.pings();
    let _ = confirmed.state.tx_count();
    let _ = engine.defaults();
    let mut fold_e = expired.state.clone();
    fold_e.cover_last_acks();
    let snap = engine.fold(fold_e).expect("foldp");
    let _ = snap.persist();
    let _ = snap.pings();
    engine.lock();
}
