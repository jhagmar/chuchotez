//! handshake ingest confirm and reject.

use super::support::{confirming_inviter, confirming_pair, invitee_ready, reseal_handshake};
use crate::protocol::v1::chain::{join, mk, seal_packet};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::{
    ConversationSort, PacketPlain, PacketTxFragMore, TxPayload, time_bin,
};
use crate::protocol::v1::{
    Conversation, ConversationRef, EngineState, Handshake, HandshakeInvitee, HandshakeInviter,
    IdentityId, Policy, Tag, UnlockSecret, UserId,
};

#[test]
fn handshake_ingest_refuses_a_packet_tx_id_that_does_not_match_the_payload() {
    let (mut engine, rng, invitee, writes, secret) = invitee_ready();
    let bodies: Vec<Vec<u8>> = writes
        .iter()
        .map(|w| {
            reseal_handshake(&engine, &rng, &secret, &w.2, |plain| {
                if let PacketPlain::TxFragLast(p) = plain {
                    p.tx_id = Tag::from_bytes([0x5a; 32]);
                } else if let PacketPlain::TxFragMore(p) = plain {
                    p.tx_id = Tag::from_bytes([0x5a; 32]);
                }
            })
        })
        .collect();
    assert!(
        engine
            .ingest_list(invitee, &rng, writes[0].0.clone(), writes[0].1, &bodies)
            .is_err(),
        "handshake ingest recomputes tx_id and refuses a mismatch"
    );
}

#[test]
fn handshake_ingest_refuses_a_nonempty_actor_id() {
    let (mut engine, rng, invitee, writes, secret) = invitee_ready();
    let chain = join(
        engine.suite.hmac(),
        &secret,
        ConversationSort::HandshakeDm,
        &[],
    )
    .expect("join");
    let sealed = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &chain),
        &PacketPlain::TxFragMore(PacketTxFragMore {
            actor_id: vec![9],
            packet_seq: 0,
            tx_id: Tag::from_bytes([3; 32]),
            frag_i: 0,
            frag: b"frag".to_vec(),
        }),
    )
    .expect("seal");
    assert!(
        engine
            .ingest_packet(invitee, &rng, writes[0].0.clone(), writes[0].1, &sealed)
            .is_err(),
        "HandshakeDm packets carry empty actor_id"
    );
}

#[test]
fn handshake_intro_writes_use_persist_tag() {
    let (engine, rng, confirming, ids, _) = confirming_inviter();
    let confirmed = engine
        .confirm_established(confirming.clone(), &rng, ids)
        .expect("conf");
    let writes = engine.poll(&confirmed.state).expect("poll").write_durable;
    assert!(!writes.is_empty(), "confirm posts handshake packets");
    let intro = confirming
        .bodies()
        .into_iter()
        .find_map(|tx| match tx.payload {
            TxPayload::InviterIntro(intro) if tx.conversation_id == ids.conversation_id => {
                Some(intro)
            }
            _ => None,
        })
        .expect("intro");
    let now = confirming.ticked.expect("tick");
    let persist = super::super::live::bin_tag(
        engine.suite.hmac(),
        intro.send_tag_key,
        ConversationSort::HandshakeDm
            .persist_label()
            .expect("label"),
        time_bin(now),
    );
    assert!(
        writes.iter().all(|w| w.tag == persist),
        "after intros, handshake packets post at PersistTag"
    );
}

#[test]
fn inviter_mints_intro_after_notice_ack_when_intro_arrived_first() {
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
    let now = 1_700_000_000;
    let ticked = engine.tick(wrapped.state, now).expect("tick");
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
    let inviter = invited.state;
    let ie_tick = engine.tick(EngineState::new(), now).expect("it");
    let (ie_user, ie_uid) = engine.create_user(ie_tick.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let (received, _) = engine
        .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket_s)
        .expect("recv");
    let bodies: Vec<Vec<u8>> = notice_writes.iter().map(|w| w.2.clone()).collect();
    let minted = engine
        .ingest_list(
            received.state,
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
    let intro_bodies: Vec<Vec<u8>> = intro_writes.iter().map(|w| w.2.clone()).collect();
    let ingested = engine
        .ingest_list(
            inviter,
            &rng,
            intro_writes[0].0.clone(),
            intro_writes[0].1,
            &intro_bodies,
        )
        .expect("intro-before-ack");
    let mut acked = ingested.state;
    for write in notice_writes {
        acked = engine
            .write_ack(acked, write.0, write.1, &write.2)
            .expect("notice-ack")
            .state;
    }
    assert!(
        matches!(
            engine.get_conversation(&acked, uid, iid, cid).expect("hs"),
            Conversation::HandshakeDm(Handshake::Inviter(
                HandshakeInviter::IntroductionMinted { .. }
            ))
        ),
        "write_ack of the notice set remints TxInviterIntro when the invitee intro already arrived"
    );
    assert!(
        !engine.poll(&acked).expect("poll").write_durable.is_empty(),
        "the reminted inviter intro is posted"
    );
}

#[test]
fn confirm_established_posts_tx_confirm() {
    let (engine, rng, inv_conf, _, ids, _) = confirming_pair();
    let confirmed = engine
        .confirm_established(inv_conf, &rng, ids)
        .expect("conf");
    assert!(
        !engine
            .poll(&confirmed.state)
            .expect("poll")
            .write_durable
            .is_empty(),
        "confirmEstablished posts TxConfirm on the handshake durable path"
    );
}

#[test]
fn reject_established_posts_tx_reject() {
    let (engine, rng, confirming, ids, _) = confirming_inviter();
    let rejected = engine
        .reject_established(confirming, &rng, ids)
        .expect("rej");
    assert!(
        !engine
            .poll(&rejected.state)
            .expect("poll")
            .write_durable
            .is_empty(),
        "rejectEstablished posts TxReject on the handshake durable path"
    );
}

#[test]
fn peer_confirm_ingest_does_not_block_local_confirm_established() {
    let (mut engine, rng, inv_conf, ie_conf, ids, ie_ids) = confirming_pair();
    let confirmed = engine
        .confirm_established(inv_conf, &rng, ids)
        .expect("inv-conf");
    let writes: Vec<_> = engine
        .poll(&confirmed.state)
        .expect("writes")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let mut invitee = ie_conf;
    for write in &writes {
        invitee = engine
            .ingest_packet(invitee, &rng, write.0.clone(), write.1, &write.2)
            .expect("ingest-peer-confirm")
            .state;
    }
    assert!(
        matches!(
            engine
                .get_conversation(
                    &invitee,
                    ie_ids.user_id,
                    ie_ids.identity_id,
                    ie_ids.conversation_id
                )
                .expect("hs"),
            Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::Confirming { .. }))
        ),
        "ingesting the peer TxConfirm leaves the local handshake in Confirming"
    );
    engine
        .confirm_established(invitee, &rng, ie_ids)
        .expect("local confirmEstablished stays legal after the peer TxConfirm arrives");
}

#[test]
fn apply_of_peer_confirm_does_not_spawn_before_local_confirm() {
    let (mut engine, rng, inv_conf, ie_conf, ids, ie_ids) = confirming_pair();
    let confirmed = engine
        .confirm_established(inv_conf, &rng, ids)
        .expect("inv-conf");
    let writes: Vec<_> = engine
        .poll(&confirmed.state)
        .expect("writes")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let mut persist = Vec::new();
    let mut ingested_state = ie_conf.clone();
    for write in &writes {
        let ok = engine
            .ingest_packet(ingested_state, &rng, write.0.clone(), write.1, &write.2)
            .expect("ingest");
        persist.extend(ok.persist);
        ingested_state = ok.state;
    }
    let mut replayed = ie_conf;
    for rec in &persist {
        replayed = engine.apply(replayed, rec).expect("apply");
    }
    let rows = engine
        .list_conversations(&replayed, ie_ids.user_id, ie_ids.identity_id)
        .expect("list");
    assert!(
        rows.iter()
            .all(|row| !matches!(row.conversation, Conversation::DirectMessage(_))),
        "apply of a peer TxConfirm does not spawn the child before local confirmEstablished"
    );
}

#[test]
fn tick_past_expires_after_peer_confirm_stores_invite_expired() {
    let (mut engine, rng, inv_conf, ie_conf, ids, ie_ids) = confirming_pair();
    let confirmed = engine
        .confirm_established(inv_conf, &rng, ids)
        .expect("inv-conf");
    let writes: Vec<_> = engine
        .poll(&confirmed.state)
        .expect("writes")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let mut invitee = ie_conf;
    for write in &writes {
        invitee = engine
            .ingest_packet(invitee, &rng, write.0.clone(), write.1, &write.2)
            .expect("ingest-peer-confirm")
            .state;
    }
    let later = engine.tick(invitee, 1_900_000_000).expect("later");
    assert!(
        matches!(
            engine
                .get_conversation(
                    &later.state,
                    ie_ids.user_id,
                    ie_ids.identity_id,
                    ie_ids.conversation_id
                )
                .expect("hs"),
            Conversation::HandshakeDm(Handshake::Failed(
                crate::protocol::v1::FailedReason::InviteExpired { .. }
            ))
        ),
        "tick past expires stores InviteExpired while the local user has not confirmed"
    );
}

#[test]
fn sync_confirm_and_reject_post_handshake_packets() {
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
    let (invited, sid) = engine
        .create_sync_invite(
            named.state,
            &rng,
            Policy::Classic,
            1_800_000_000,
            "phone",
            None,
        )
        .expect("sinv");
    let ids = ConversationRef {
        user_id: UserId::from_bytes([0; 32]),
        identity_id: IdentityId::from_bytes([0; 32]),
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
    let inviter = super::support::ack_all(&engine, invited.state);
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
    let minted = engine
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
    let intro_writes: Vec<_> = engine
        .poll(&minted.state)
        .expect("ip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let sent = super::support::ack_all(&engine, minted.state);
    let inv_minted = engine
        .ingest_list(
            inviter,
            &rng,
            intro_writes[0].0.clone(),
            intro_writes[0].1,
            &intro_writes.iter().map(|w| w.2.clone()).collect::<Vec<_>>(),
        )
        .expect("iing");
    let inv_intro_writes: Vec<_> = engine
        .poll(&inv_minted.state)
        .expect("iip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let inv_conf = super::support::ack_all(&engine, inv_minted.state);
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
    let ie_confirmed = engine
        .confirm_established(ie_conf.state, &rng, ids)
        .expect("ie-conf");
    assert!(
        ie_confirmed
            .state
            .bodies()
            .iter()
            .any(|tx| matches!(tx.payload, TxPayload::Confirm) && tx.conversation_id == sid),
        "invitee confirmEstablished mints TxConfirm"
    );
    assert!(
        !engine
            .poll(&ie_confirmed.state)
            .expect("ie-poll")
            .write_durable
            .is_empty(),
        "sync confirmEstablished posts TxConfirm on the handshake durable path"
    );
    let rejected = engine.reject_established(inv_conf, &rng, ids).expect("rej");
    assert!(
        !engine
            .poll(&rejected.state)
            .expect("rej-poll")
            .write_durable
            .is_empty(),
        "sync rejectEstablished posts TxReject on the handshake durable path"
    );
}

#[test]
fn confirm_established_refuses_ids_that_do_not_own_the_row() {
    let (engine, rng, inv_conf, _ie_conf, ids, _ie_ids) = confirming_pair();
    let (created, iid_b) = engine
        .create_identity(inv_conf, &rng, ids.user_id, Policy::Classic)
        .expect("idb");
    let named = engine
        .set_display_name(created.state, &rng, ids.user_id, iid_b, "Bea")
        .expect("name-b");
    let wrong = ConversationRef {
        user_id: ids.user_id,
        identity_id: iid_b,
        conversation_id: ids.conversation_id,
    };
    assert_eq!(
        engine
            .confirm_established(named.state.clone(), &rng, wrong)
            .unwrap_err(),
        crate::protocol::v1::EngineError::UnknownIds,
        "confirmEstablished refuses a ConversationRef whose identity does not own the handshake"
    );
    assert_eq!(
        engine
            .reject_established(named.state.clone(), &rng, wrong)
            .unwrap_err(),
        crate::protocol::v1::EngineError::UnknownIds,
        "rejectEstablished refuses a ConversationRef whose identity does not own the handshake"
    );
    assert_eq!(
        engine
            .delete_conversation(named.state, &rng, wrong)
            .unwrap_err(),
        crate::protocol::v1::EngineError::UnknownIds,
        "deleteConversation refuses a ConversationRef whose identity does not own the handshake"
    );
}
