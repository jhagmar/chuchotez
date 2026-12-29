use super::super::{Engine, EngineState};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::TxPayload;
use crate::protocol::v1::{EngineError, Policy, UnlockSecret};

use super::support::ack_all;

#[test]
fn live_path_sync_uses_device_actor() {
    use super::super::{Conversation, ConversationRef};
    use crate::protocol::v1::fixtures::sample_durable;
    use crate::protocol::v1::{
        Address, Defaults, EphemeralChannel, IdentityId, Kind, NotificationPrivacy, UserId,
    };
    let now = 1_700_000_000;
    let eph = EphemeralChannel::new(
        Kind::try_from("webrtc").expect("k"),
        Address::try_from("https://eph.example").expect("a"),
    );
    let defaults = Defaults::try_new(
        vec![sample_durable()],
        vec![eph],
        true,
        true,
        true,
        None,
        false,
        NotificationPrivacy::Name,
    )
    .expect("def");
    let mut engine = Engine::new(test_engine().suite.clone(), defaults);
    let rng = CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let ticked = engine.tick(wrapped.state, now).expect("tick");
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
    let ie_tick = engine.tick(EngineState::new(), now).expect("it").state;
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
    let writes_before = inv_conf.writes.len();
    let confirmed = engine
        .confirm_established(inv_conf, &rng, ids)
        .expect("conf");
    let ie_state = ie_conf.state.clone();
    let ie_confirmed = engine
        .confirm_established(ie_conf.state, &rng, ids)
        .expect("ieconf");
    assert!(engine.open_sync_dek(&ie_state, &[]).is_err());
    let before_dek = *engine.dek.as_ref().expect("dek").as_bytes();
    let posted = engine.poll(&confirmed.state).expect("dek-poll");
    assert!(posted.write_durable.len() > writes_before);
    let mut held = ie_confirmed.state;
    for write in confirmed.state.writes.iter().skip(writes_before) {
        held = engine
            .ingest_packet(held, &rng, write.channel.clone(), write.tag, &write.body)
            .expect("dek-body")
            .state;
    }
    let ct = held
        .bodies()
        .into_iter()
        .find_map(|body| match body.payload {
            crate::protocol::v1::payload::TxPayload::SyncDek { ct } => Some(ct),
            _ => None,
        })
        .expect("sync dek wrap");
    engine.lock();
    engine
        .open_sync_dek(&held, &ct)
        .expect("openSyncDek holds the inviter DEK");
    assert_eq!(engine.dek.as_ref().expect("held").as_bytes(), &before_dek);
    let _ = held;
    let child = engine
        .list_conversations(&confirmed.state, zeros, zid)
        .expect("list")
        .into_iter()
        .find_map(|row| match row.conversation {
            Conversation::Synchronization(_) => Some(row.conversation_id),
            _ => None,
        })
        .expect("child");
    let child_ids = ConversationRef {
        user_id: zeros,
        identity_id: zid,
        conversation_id: child,
    };
    let confirmed_state = confirmed.state.clone();
    let mut ada = confirmed.state;
    assert_eq!(
        engine
            .send_text(ada.clone(), &rng, child_ids, "sync-hi", None)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let secret = ada.established_secret(child).expect("sec");
    let payload = TxPayload::Name {
        name: crate::protocol::v1::DisplayName::try_from("Phone").expect("name"),
    };
    let (tx_id, _, _) = engine
        .merge_tx(&mut ada, &secret, child, payload.clone())
        .expect("merge");
    let before = ada.writes.len();
    engine
        .post_live(&mut ada, &rng, child, &secret, tx_id, &payload)
        .expect("post");
    assert_eq!(ada.writes.len(), before);
    assert!(!ada.eph_writes.is_empty());
    assert_eq!(ada.established(child).expect("c").live_pending.len(), 1);
    let write = ada.eph_writes[0].clone();
    ada = engine
        .ingest_ephemeral_packet(ada, &rng, write.channel, write.tag, &write.body)
        .expect("echo")
        .state;
    ada = engine.tick(ada, now + 3).expect("due").state;
    assert!(ada.writes.len() > before);
    let mut peer_state = held.clone();
    for write in ada.writes.iter().skip(before) {
        peer_state = engine
            .ingest_packet(
                peer_state,
                &rng,
                write.channel.clone(),
                write.tag,
                &write.body,
            )
            .expect("peer-open")
            .state;
    }
    assert!(
        peer_state.bodies().iter().any(|tx| {
            matches!(&tx.payload, TxPayload::Name { name } if name.as_str() == "Phone")
        })
    );
    assert!(ada.established(child).expect("c").live_pending.is_empty());
    let eph_before = ada.eph_writes.len();
    ada = engine
        .send_presence(ada, &rng, child_ids)
        .expect("presence")
        .state;
    ada = engine
        .send_typing(ada, &rng, child_ids, true)
        .expect("typing")
        .state;
    assert!(ada.eph_writes.len() > eph_before);
    let eph_engine = ada.eph_writes.len();
    let (with_user, _) = engine.create_user(ada, &rng).expect("sync-user");
    assert!(with_user.state.eph_writes.len() > eph_engine);
    let secret_before = with_user.state.established_secret(child).expect("sec2");
    let pre_kick = with_user.state.clone();
    let drop_base = pre_kick.clone();
    let eph_at = pre_kick.eph_writes.len();
    let other = crate::protocol::v1::DeviceId::from_bytes([9; 32]);
    assert_eq!(
        engine
            .kick_device(with_user.state.clone(), &rng, other)
            .unwrap_err(),
        EngineError::UnknownIds
    );
    assert_eq!(
        with_user.state.established_secret(child).expect("still"),
        secret_before
    );
    let local_device = with_user.state.device.keys.as_ref().expect("keys").id;
    let peer_id = engine
        .list_conversations(&with_user.state, zeros, zid)
        .expect("peers")
        .into_iter()
        .find_map(|row| match row.conversation {
            Conversation::Synchronization(view) if row.conversation_id == child => view
                .members
                .into_iter()
                .find_map(|member| (member.device_id != local_device).then_some(member.device_id)),
            _ => None,
        })
        .expect("peer-id");
    let kicked = engine
        .kick_device(with_user.state, &rng, peer_id)
        .expect("kick-dev");
    let mut peer = pre_kick;
    for write in kicked.state.eph_writes[eph_at..].iter().cloned() {
        peer = engine
            .ingest_ephemeral_packet(peer, &rng, write.channel, write.tag, &write.body)
            .expect("kick-pkt")
            .state;
    }
    assert!(peer.established_secret(child).is_none());
    assert!(kicked.state.established_secret(child).is_none());
    assert_eq!(
        engine
            .kick_device(kicked.state.clone(), &rng, peer_id)
            .unwrap_err(),
        EngineError::UnknownIds
    );
    let mut two = drop_base;
    let extra = crate::protocol::v1::ConversationId::from_bytes([4; 32]);
    two.put_sync(
        extra,
        super::super::state::DeviceNode::sync(
            crate::protocol::v1::Secret::from_bytes([6; 32]),
            crate::protocol::v1::ConversationId::from_bytes([5; 32]),
            crate::protocol::v1::DeviceId::from_bytes([8; 32]),
        ),
    );
    engine.note_sync_peer(&mut two, child, &[1]);
    engine.note_sync_peer(
        &mut two,
        crate::protocol::v1::ConversationId::from_bytes([7; 32]),
        other.as_bytes(),
    );
    engine.note_sync_peer(&mut two, sid, other.as_bytes());
    let local_id = two.device.keys.as_ref().expect("keys").id;
    engine.note_sync_peer(&mut two, child, local_id.as_bytes());
    engine.note_sync_peer(&mut two, child, other.as_bytes());
    engine.note_sync_peer(&mut two, child, other.as_bytes());
    let keep = crate::protocol::v1::DeviceId::from_bytes([8; 32]);
    engine.note_sync_peer(&mut two, extra, keep.as_bytes());
    let _ = engine.sync_view(&two, sid);
    let peer_seen = engine
        .list_conversations(&two, zeros, zid)
        .expect("list-peer")
        .into_iter()
        .any(|row| match row.conversation {
            Conversation::Synchronization(view) => {
                view.members.iter().any(|member| member.device_id == other)
            }
            _ => false,
        });
    assert!(peer_seen);
    let keep_before = two.established_secret(extra).expect("keep-sec");
    let dropped = engine.kick_device(two, &rng, other).expect("drop-link");
    assert!(dropped.state.established_secret(child).is_none());
    assert_ne!(
        dropped
            .state
            .established_secret(extra)
            .expect("rekeyed-keep"),
        keep_before
    );
    let mut named_self = confirmed_state.clone();
    engine
        .note_device_kick(&mut named_self, local_id)
        .expect("self-note");
    engine
        .note_device_kick(&mut named_self, local_id)
        .expect("self-note-again");
    let mut bare = EngineState::new();
    bare.spawn_established(
        crate::protocol::v1::ConversationId::from_bytes([1; 32]),
        crate::protocol::v1::ConversationId::from_bytes([2; 32]),
        crate::protocol::v1::Secret::from_bytes([3; 32]),
        super::super::state::SpawnPeer::Direct,
    );
    assert!(named_self.established_secret(child).is_none());
    assert!(named_self.device.conversations.contains_key(&sid));
    let mine = kicked.state.device.keys.as_ref().expect("keys").id;
    assert_eq!(
        engine
            .kick_device(kicked.state.clone(), &rng, mine)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let left = engine.leave_sync(kicked.state, &rng).expect("leave-sync");
    assert!(left.state.device.conversations.is_empty());
    assert!(left.state.device.dek_ct.is_none());
    let mut slots = confirmed_state.clone();
    for _ in 0..3 {
        let (next, _) = engine
            .create_sync_invite(slots, &rng, Policy::Classic, 1_800_000_000, "phone", None)
            .expect("slot");
        slots = next.state;
    }
    assert_eq!(
        engine
            .create_sync_invite(slots, &rng, Policy::Classic, 1_800_000_000, "phone", None)
            .unwrap_err(),
        EngineError::MemberCap
    );
    let ticked_user = engine.tick(EngineState::new(), now).expect("tu").state;
    let (occupied, _) = engine.create_user(ticked_user, &rng).expect("occ");
    assert_eq!(
        engine
            .receive_sync_ticket(occupied.state, &rng, &ticket_s)
            .unwrap_err(),
        EngineError::EmptyEngineRequired
    );
    let mut slim = confirmed_state;
    let mut with_peer = slim.clone();
    engine.note_sync_peer(&mut with_peer, child, other.as_bytes());
    with_peer.persist_log.clear();
    let folded_peer = engine.fold(with_peer).expect("fold-peer");
    let restored_peer = engine
        .apply_folded(&folded_peer.snapshot)
        .expect("apply-peer");
    let dropped_peer = engine
        .kick_device(restored_peer, &rng, other)
        .expect("peer-kick");
    assert!(dropped_peer.state.established_secret(child).is_none());
    slim.persist_log.clear();
    let folded = engine.fold(slim).expect("fold-s");
    let restored = engine.apply_folded(&folded.snapshot).expect("apply-s");
    assert!(restored.device.dek_ct.is_some());
    let bad = super::super::super::Json::Object(vec![
        ("name".into(), super::super::super::Json::Null),
        ("keys".into(), super::super::super::Json::Null),
        (
            "conversations".into(),
            super::super::super::Json::Array(vec![]),
        ),
        ("dek_ct".into(), super::super::super::Json::Bool(true)),
    ]);
    let mut blank = EngineState::new();
    assert!(
        super::super::fold_tree::install_device(engine.suite.b64u(), &mut blank, &bad).is_err()
    );
}
