use super::super::EngineState;
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::TxPayload;
use crate::protocol::v1::{EngineError, Policy, UnlockSecret};

use super::support::ack_all;

#[test]
fn handshake_intros_confirming_and_failures() {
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
    let (created, uid) = engine.create_user(ticked.state, &rng).expect("user");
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
    let ticket_s = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let notice_writes: Vec<_> = engine
        .poll(&invited.state)
        .expect("p")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let _pending_inviter = invited.state.clone();
    let inviter = ack_all(&engine, invited.state);
    assert!(matches!(
        engine.get_conversation(&inviter, uid, iid, cid).expect("q"),
        Conversation::HandshakeDm(Handshake::Inviter(HandshakeInviter::NoticePinned { .. }))
    ));
    let ie_tick = engine.tick(EngineState::new(), 1_700_000_000).expect("it");
    let (ie_user, ie_uid) = engine.create_user(ie_tick.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let (received, _ie_cid) = engine
        .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket_s)
        .expect("recv");
    let _ticket_recv = received.state.clone();
    let (ch, tag, _) = notice_writes[0].clone();
    let bodies: Vec<Vec<u8>> = notice_writes.iter().map(|w| w.2.clone()).collect();
    let minted = engine
        .ingest_list(received.state, &rng, ch.clone(), tag, &bodies)
        .expect("ing");
    assert!(matches!(
        engine
            .get_conversation(&minted.state, ie_uid, ie_iid, cid)
            .expect("ir"),
        Conversation::HandshakeDm(Handshake::Invitee(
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
    let _sent_gate = sent.clone();
    assert!(matches!(
        engine
            .get_conversation(&sent, ie_uid, ie_iid, cid)
            .expect("is"),
        Conversation::HandshakeDm(Handshake::Invitee(
            HandshakeInvitee::IntroductionSent { .. }
        ))
    ));
    let intro_bodies: Vec<Vec<u8>> = intro_writes.iter().map(|w| w.2.clone()).collect();
    let _pinned = inviter.clone();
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
            .get_conversation(&inv_minted.state, uid, iid, cid)
            .expect("im"),
        Conversation::HandshakeDm(Handshake::Inviter(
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
    let _intro_payload = inv_minted
        .state
        .bodies()
        .iter()
        .find(|body| matches!(body.payload, TxPayload::InviterIntro(_)))
        .expect("minted intro")
        .payload
        .clone();
    let inv_conf = ack_all(&engine, inv_minted.state);
    assert!(matches!(
        engine
            .get_conversation(&inv_conf, uid, iid, cid)
            .expect("ic"),
        Conversation::HandshakeDm(Handshake::Inviter(HandshakeInviter::Confirming {
            confirmation_digest: ref d,
            ..
        })) if !d.is_empty()
    ));
    let inv_digest = engine.confirmation_digest(&inv_conf, &ids).expect("invcd");
    let mut swapped = inv_conf.clone();
    swapped.edit_bodies(|txs| {
        for tx in txs.values_mut() {
            match &mut tx.payload {
                TxPayload::InviterIntro(i) => {
                    i.signing_pk = crate::protocol::v1::SigningPublicKey::from_bytes(vec![
                    0xff;
                    i.signing_pk
                        .len()
                ])
                }
                TxPayload::InviteeIntro(i) => {
                    i.signing_pk = crate::protocol::v1::SigningPublicKey::from_bytes(vec![
                    0x00;
                    i.signing_pk
                        .len()
                ])
                }
                _ => {}
            }
        }
    });
    let _ = engine.confirmation_digest(&swapped, &ids).expect("swap");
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
            .get_conversation(&ie_conf.state, ie_uid, ie_iid, cid)
            .expect("iec"),
        Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::Confirming {
            confirmation_digest: ref d,
            ..
        })) if d == &inv_digest
    ));
    let ie_ids = ConversationRef {
        user_id: ie_uid,
        identity_id: ie_iid,
        conversation_id: cid,
    };
    let confirmed_ie = engine
        .confirm_established(ie_conf.state.clone(), &rng, ie_ids)
        .expect("ieconf");
    let rows_ie = engine
        .list_conversations(&confirmed_ie.state, ie_uid, ie_iid)
        .expect("ielist");
    assert_eq!(rows_ie.len(), 2);
    let child_ie = rows_ie
        .iter()
        .find_map(|r| match r.conversation {
            Conversation::DirectMessage(_) => Some(r.conversation_id),
            _ => None,
        })
        .expect("iechild");
    assert!(matches!(
        engine
            .get_conversation(&confirmed_ie.state, ie_uid, ie_iid, cid)
            .expect("ieh"),
        Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::Confirming { .. }))
    ));
    assert_eq!(
        engine
            .confirm_established(confirmed_ie.state.clone(), &rng, ie_ids)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let mut child_ids = ie_ids;
    child_ids.conversation_id = child_ie;
    engine
        .delete_conversation(confirmed_ie.state.clone(), &rng, child_ids)
        .expect("delchild");
    let rejected = engine
        .reject_established(ie_conf.state.clone(), &rng, ie_ids)
        .expect("rej");
    assert!(matches!(
        engine
            .get_conversation(&rejected.state, ie_uid, ie_iid, cid)
            .expect("rejq"),
        Conversation::HandshakeDm(Handshake::Failed(FailedReason::ConfirmationRejected))
    ));
    let confirmed = engine
        .confirm_established(inv_conf.clone(), &rng, ids)
        .expect("conf");
    assert!(matches!(
        engine
            .get_conversation(&confirmed.state, uid, iid, cid)
            .expect("est"),
        Conversation::HandshakeDm(Handshake::Inviter(HandshakeInviter::Confirming { .. }))
    ));
    let rows = engine
        .list_conversations(&confirmed.state, uid, iid)
        .expect("list");
    assert_eq!(rows.len(), 2);
    let child = rows
        .iter()
        .find_map(|r| match r.conversation {
            Conversation::DirectMessage(_) => Some(r.conversation_id),
            _ => None,
        })
        .expect("child");
    assert_eq!(child, child_ie);
    assert!(matches!(
        engine
            .get_conversation(&confirmed.state, uid, iid, child)
            .expect("chq"),
        Conversation::DirectMessage(_)
    ));
    assert!(confirmed.state.party(child).is_none());
    let mut spawned = confirmed.state.clone();
    engine.spawn_child(&mut spawned, cid).expect("idemp");
    engine
        .delete_conversation(
            spawned,
            &rng,
            ConversationRef {
                user_id: uid,
                identity_id: iid,
                conversation_id: cid,
            },
        )
        .expect("delhs");
    assert_eq!(
        engine
            .confirm_established(confirmed.state.clone(), &rng, ids)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let mut fold_c = confirmed.state.clone();
    fold_c.cover_last_acks();
    let snap_c = engine.fold(fold_c).expect("cfold");
    let restored_c = engine.apply_folded(&snap_c.snapshot).expect("caf");
    assert!(matches!(
        engine
            .get_conversation(&restored_c, uid, iid, child)
            .expect("chf"),
        Conversation::DirectMessage(_)
    ));
    let mut no_map = confirmed.state.clone();
    no_map.cover_last_acks();
    let _ = engine.fold(no_map).expect("nfold");
    let persist = confirmed.persist()[0].clone();
    let applied = engine.apply(inv_conf.clone(), &persist).expect("applyc");
    assert!(applied.established_secret(child).is_none());
    let confirmed_from_apply = engine
        .confirm_established(applied, &rng, ids)
        .expect("local confirm after apply of TxConfirm");
    assert!(
        confirmed_from_apply
            .state
            .established_secret(child)
            .is_some()
    );
    let _ = engine
        .apply(confirmed_from_apply.state, &persist)
        .expect("applyc2");
    let mut missing = inv_conf.clone();
    missing.retain_bodies(|_, body| {
        !matches!(
            body.payload,
            TxPayload::InviterIntro(_) | TxPayload::InviteeIntro(_)
        )
    });
    assert_eq!(
        engine.confirm_established(missing, &rng, ids).unwrap_err(),
        EngineError::MalformedPayload
    );
    let expired = engine.tick(inv_conf.clone(), 1_900_000_000).expect("exp");
    assert!(matches!(
        engine
            .get_conversation(&expired.state, uid, iid, cid)
            .expect("exq"),
        Conversation::HandshakeDm(Handshake::Failed(FailedReason::InviteExpired { .. }))
    ));
    assert_eq!(
        engine
            .confirm_established(expired.state.clone(), &rng, ids)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let epoll = engine.poll(&expired.state).expect("ep");
    assert_eq!(
        engine
            .ingest_packet(
                expired.state,
                &rng,
                epoll.list[0].channel.clone(),
                epoll.list[0].tag,
                &bodies[0]
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );

    let delayed = engine.tick(EngineState::new(), 1_700_000_000).expect("dt");
    let (du, duid) = engine.create_user(delayed.state, &rng).expect("du");
    let (di, diid) = engine
        .create_identity(du.state, &rng, duid, Policy::Classic)
        .expect("di");
    let (drecv, _dcid) = engine
        .receive_ticket(di.state, &rng, duid, diid, &ticket_s)
        .expect("drecv");
    let blocked = engine.poll(&drecv.state).expect("blk");
    assert!(blocked.blocked.iter().any(|b| b.identity_id == diid));
    let got_notice = engine
        .ingest_list(drecv.state, &rng, ch.clone(), tag, &bodies)
        .expect("dn");
    assert!(matches!(
        engine
            .get_conversation(&got_notice.state, duid, diid, cid)
            .expect("dnr"),
        Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::InviteReceived { .. }))
    ));
    let _invitee_notice = got_notice.state.clone();
    let named_ie = engine
        .set_display_name(got_notice.state, &rng, duid, diid, "Cyd")
        .expect("setn");
    assert!(matches!(
        engine
            .get_conversation(&named_ie.state, duid, diid, cid)
            .expect("dnm"),
        Conversation::HandshakeDm(Handshake::Invitee(
            HandshakeInvitee::IntroductionMinted { .. }
        ))
    ));
    engine.lock();
}
