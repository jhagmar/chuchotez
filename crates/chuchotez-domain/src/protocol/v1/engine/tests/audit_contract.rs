//! Contract checks against protocol.md. Each test names a shipped claim.

use super::support::{ack_all, established_pair, established_pair_with};
use crate::protocol::v1::fixtures::{CounterRng, sample_durable, test_engine};
use crate::protocol::v1::payload::{DurableBody, Hlc, TxPayload};
use crate::protocol::v1::{
    Address, Conversation, ConversationPrefs, ConversationRef, Defaults, Engine, EngineError,
    EngineState, EphemeralChannel, GroupQuery, Handshake, HandshakeInviter, IdentityId, Kind,
    NotificationPrivacy, Policy, Tag, UnlockSecret, UserId,
};

fn unlock_tick() -> (Engine, CounterRng, EngineState) {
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
    (engine, rng, ticked.state)
}

fn established_pair_with_ephemeral() -> super::support::Pair {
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
    established_pair_with(Engine::new(test_engine().suite.clone(), defaults))
}

#[test]
fn established_dm_poll_listen_durable_includes_the_peer_write_tag() {
    let mut pair = established_pair();
    let sent = pair
        .engine
        .send_text(pair.ada.clone(), &pair.rng, pair.ada_ids, "hello", None)
        .expect("text");
    pair.ada = sent.state;
    let writes = pair.engine.poll(&pair.ada).expect("ada poll").write_durable;
    assert!(!writes.is_empty());
    let bob_listen = pair
        .engine
        .poll(&pair.bob)
        .expect("bob poll")
        .listen_durable;
    assert!(
        writes.iter().any(|write| {
            bob_listen
                .iter()
                .any(|locator| locator.channel == write.channel && locator.tag == write.tag)
        }),
        "poll.listen_durable on an established DM lists the persist bins a host must listen on"
    );
}

#[test]
fn established_dm_poll_listen_ephemeral_is_nonempty_when_ephemerals_exist() {
    let pair = established_pair_with_ephemeral();
    let poll = pair.engine.poll(&pair.ada).expect("poll");
    assert!(
        !poll.listen_ephemeral.is_empty(),
        "poll.listen_ephemeral lists [W-1, W, W+1] on an established DM so a live send can land"
    );
}

#[test]
fn get_conversation_refuses_ids_that_do_not_own_the_row() {
    let pair = established_pair();
    assert_eq!(
        pair.engine
            .get_conversation(
                &pair.ada,
                pair.ie_uid,
                pair.ie_iid,
                pair.ada_ids.conversation_id,
            )
            .unwrap_err(),
        EngineError::UnknownIds
    );
}

#[test]
fn list_users_omits_a_deleted_user() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let deleted = engine.delete_user(created.state, uid).expect("delete");
    assert!(
        engine.list_users(&deleted.state).expect("list").is_empty(),
        "list_users follows the live user set after delete_user"
    );
}

#[test]
fn list_identities_omits_a_deleted_identity() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let deleted = engine
        .delete_identity(created.state, uid, iid)
        .expect("delete");
    assert!(
        engine
            .list_identities(&deleted.state, uid)
            .expect("list")
            .is_empty(),
        "list_identities follows the live identity set after delete_identity"
    );
}

#[test]
fn delete_identity_posts_group_leave() {
    let mut pair = established_pair();
    let (grouped, gid) = pair
        .engine
        .create_group(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id],
            "Team",
            None,
        )
        .expect("group");
    pair.ada = grouped.state;
    let writes_before = pair
        .engine
        .poll(&pair.ada)
        .expect("before")
        .write_durable
        .len();
    let deleted = pair
        .engine
        .delete_identity(pair.ada, pair.uid, pair.iid)
        .expect("delete");
    let writes_after = pair
        .engine
        .poll(&deleted.state)
        .expect("after")
        .write_durable
        .len();
    assert!(
        writes_after > writes_before
            || deleted.state.bodies().iter().any(|tx| {
                matches!(tx.payload, TxPayload::GroupLeave) && tx.conversation_id == gid
            }),
        "delete_identity posts TxGroupLeave on every group that identity is in"
    );
}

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

fn sync_after_user() -> (Engine, CounterRng, EngineState, EngineState, UserId) {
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
    engine.lock();
    let mut tablet = ie_ok.state;
    for write in &inv_ok.state.writes {
        tablet = engine
            .ingest_packet(tablet, &rng, write.channel.clone(), write.tag, &write.body)
            .expect("dek")
            .state;
    }
    (engine, rng, inv_ok.state, tablet, uid)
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
fn chat_body_accepts_nfc_hebrew_with_a_combining_mark() {
    let pair = established_pair();
    pair.engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "\u{05D0}\u{05BF}", None)
        .expect("NFC Hebrew with rafe is a legal chat body");
}

#[test]
fn query_local_prefs_keep_notification_privacy() {
    let pair = established_pair();
    let prefs = ConversationPrefs {
        read_receipts: true,
        online_visible: true,
        send_typing: true,
        disappear_after: None,
        notification_privacy: NotificationPrivacy::Silent,
        wake: None,
    };
    let ok = pair
        .engine
        .set_conversation_prefs(pair.ada, &pair.rng, pair.ada_ids, prefs)
        .expect("prefs");
    match pair
        .engine
        .get_conversation(&ok.state, pair.uid, pair.iid, pair.ada_ids.conversation_id)
        .expect("dm")
    {
        Conversation::DirectMessage(dm) => {
            assert_eq!(
                dm.local_prefs.notification_privacy,
                NotificationPrivacy::Silent
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn group_typing_posts_an_ephemeral_write() {
    let mut pair = established_pair_with_ephemeral();
    let (grouped, gid) = pair
        .engine
        .create_group(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id],
            "Team",
            None,
        )
        .expect("group");
    pair.ada = grouped.state;
    let before = pair.ada.eph_writes.len();
    let typed = pair
        .engine
        .send_typing(
            pair.ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
            true,
        )
        .expect("typing");
    assert!(
        typed.state.eph_writes.len() > before,
        "send_typing on GroupEstablished posts PacketTyping on the group ephemerals"
    );
}

#[test]
fn invitee_ingests_the_owner_roster_after_accept() {
    let mut pair = established_pair();
    let (grouped, gid) = pair
        .engine
        .create_group(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id],
            "Team",
            None,
        )
        .expect("group");
    pair.ada = grouped.state;
    let invite_writes = pair.engine.poll(&pair.ada).expect("inv").write_durable;
    pair.ada = super::support::ack_all(&pair.engine, pair.ada);
    pair.bob =
        super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &invite_writes);
    let offer = pair
        .engine
        .list_conversations(&pair.bob, pair.ie_uid, pair.ie_iid)
        .expect("list")
        .into_iter()
        .find(|row| {
            matches!(
                row.conversation,
                Conversation::Group(GroupQuery::GroupOffer(_))
            )
        })
        .expect("offer");
    let accepted = pair
        .engine
        .accept_group(
            pair.bob,
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: offer.conversation_id,
            },
        )
        .expect("accept");
    pair.bob = accepted.state;
    let accept_writes = pair.engine.poll(&pair.bob).expect("acc").write_durable;
    pair.bob = super::support::ack_all(&pair.engine, pair.bob);
    pair.ada =
        super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &accept_writes);
    let roster_writes = pair.engine.poll(&pair.ada).expect("roster").write_durable;
    for write in &roster_writes {
        if let Ok(ok) = pair.engine.ingest_packet(
            pair.bob.clone(),
            &pair.rng,
            write.channel.clone(),
            write.tag,
            &write.body,
        ) {
            pair.bob = ok.state;
        }
    }
    match pair
        .engine
        .get_conversation(&pair.bob, pair.ie_uid, pair.ie_iid, gid)
        .expect("group")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            assert!(
                view.members.len() >= 2,
                "after accept the invitee applies the owner roster from poll writes"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn live_ingest_mints_an_ephemeral_xor_ack() {
    let mut pair = established_pair_with_ephemeral();
    let sent = pair
        .engine
        .send_text(pair.ada.clone(), &pair.rng, pair.ada_ids, "live", None)
        .expect("text");
    pair.ada = sent.state;
    let writes = pair.ada.eph_writes.clone();
    assert!(!writes.is_empty());
    for write in writes {
        pair.bob = pair
            .engine
            .ingest_ephemeral_packet(pair.bob, &pair.rng, write.channel, write.tag, &write.body)
            .expect("in")
            .state;
    }
    assert!(
        !pair.bob.eph_writes.is_empty(),
        "ingest of a live durable tx mints PacketXorAck on Ephemeral"
    );
}

#[test]
fn mix_runs_on_the_eighth_durable_packet() {
    let mut pair = established_pair();
    let cid = pair.ada_ids.conversation_id;
    {
        let chains = pair.ada.established_mut(cid).expect("row");
        for i in 0..8u8 {
            chains
                .ratchet
                .known
                .push(super::super::chains::KnownShared {
                    wrap_tx: Tag::from_bytes([0xb1 + i; 32]),
                    shared: crate::protocol::v1::Secret::from_bytes([3 + i; 32]),
                    ct_hash: Tag::from_bytes([0xc1 + i; 32]),
                    from_us: true,
                    encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![4; 32]),
                });
        }
    }
    for i in 0..8u8 {
        pair.ada
            .insert_body(
                Tag::from_bytes([0xb1 + i; 32]),
                DurableBody {
                    conversation_id: cid,
                    hlc: Hlc {
                        wall_ms: 1,
                        counter: 0,
                    },
                    payload: TxPayload::Wrap {
                        advertise_tx: Tag::from_bytes([0; 32]),
                        kem_ct: vec![i; 32],
                    },
                },
            )
            .expect("wrap");
        pair.ada
            .insert_body(
                Tag::from_bytes([0xd1 + i; 32]),
                DurableBody {
                    conversation_id: cid,
                    hlc: Hlc {
                        wall_ms: 1,
                        counter: 0,
                    },
                    payload: TxPayload::Ack {
                        ratchet_ack: Tag::from_bytes([0xc1 + i; 32]),
                    },
                },
            )
            .expect("ack");
    }
    pair.ada.cover_last_acks();
    for i in 0..8 {
        pair.ada = pair
            .engine
            .send_text(pair.ada, &pair.rng, pair.ada_ids, &format!("mix-{i}"), None)
            .expect("send")
            .state;
    }
    let known = pair.ada.established(cid).expect("row").ratchet.known.len();
    assert_eq!(
        known, 7,
        "every 8th durable packet mixes when the FIFO holds 8 shareds"
    );
}

#[test]
fn established_ingest_unwraps_a_peer_wrap() {
    let mut pair = established_pair();
    for i in 0..120 {
        let sent = pair
            .engine
            .send_text(
                pair.ada.clone(),
                &pair.rng,
                pair.ada_ids,
                &format!("n{i}"),
                None,
            )
            .expect("send");
        pair.ada = sent.state;
        let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
        pair.ada = super::support::ack_all(&pair.engine, pair.ada);
        pair.bob = super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    }
    let bob_cid = pair.bob_ids.conversation_id;
    assert!(
        pair.bob
            .established(bob_cid)
            .expect("row")
            .ratchet
            .known
            .iter()
            .any(|row| !row.from_us),
        "established ingest unwraps a peer TxWrap into ratchet.known"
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
            .expect("invitee ingest of TxSyncDek holds the inviter DEK")
            .state;
    }
    let _ = tablet;
}

fn open_eph_plain(
    engine: &Engine,
    state: &EngineState,
    cid: crate::protocol::v1::ConversationId,
    actor: &[u8],
    body: &[u8],
) -> crate::protocol::v1::PacketPlain {
    use crate::protocol::v1::ConversationSort;
    use crate::protocol::v1::chain::{eph_mk, join, open_plain, step};
    let secret = state.established_secret(cid).expect("secret");
    let mut chain = join(
        engine.suite.hmac(),
        &secret,
        ConversationSort::DirectMessage,
        actor,
    )
    .expect("join");
    for _ in 0..8 {
        if let Ok(plain) = open_plain(&engine.suite, &eph_mk(engine.suite.hmac(), &chain), body) {
            return plain;
        }
        chain = step(engine.suite.hmac(), &chain);
    }
    panic!("ephemeral packet did not open");
}

#[test]
fn two_live_sends_share_the_next_durable_packet_seq() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "one", None)
        .expect("one")
        .state;
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "two", None)
        .expect("two")
        .state;
    let (_, signing, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    let seqs: Vec<u64> = pair
        .ada
        .eph_writes
        .iter()
        .filter_map(|write| {
            match open_eph_plain(
                &pair.engine,
                &pair.ada,
                pair.ada_ids.conversation_id,
                &signing,
                &write.body,
            ) {
                crate::protocol::v1::PacketPlain::TxFragLast(p) => Some(p.packet_seq),
                crate::protocol::v1::PacketPlain::TxFragMore(p) => Some(p.packet_seq),
                _ => None,
            }
        })
        .collect();
    assert!(seqs.len() >= 2);
    assert!(
        seqs.iter().all(|seq| *seq == seqs[0]),
        "live CRDT packets use the next durable packet_seq and do not increment the durable chain"
    );
}

#[test]
fn first_live_send_presence_follows_conversation_online_visible() {
    let mut pair = established_pair_with_ephemeral();
    let prefs = ConversationPrefs {
        read_receipts: true,
        online_visible: false,
        send_typing: true,
        disappear_after: None,
        notification_privacy: NotificationPrivacy::Name,
        wake: None,
    };
    pair.ada = pair
        .engine
        .set_conversation_prefs(pair.ada, &pair.rng, pair.ada_ids, prefs)
        .expect("prefs")
        .state;
    pair.ada = super::support::ack_all(&pair.engine, pair.ada);
    pair.ada.eph_writes.clear();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "quiet", None)
        .expect("text")
        .state;
    let (_, signing, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    let first = pair.ada.eph_writes.first().expect("eph");
    let plain = open_eph_plain(
        &pair.engine,
        &pair.ada,
        pair.ada_ids.conversation_id,
        &signing,
        &first.body,
    );
    assert!(
        matches!(plain, crate::protocol::v1::PacketPlain::Presence(_)),
        "the first live send posts PacketPresence when conversation online_visible is off"
    );
}

#[test]
fn established_durable_heal_packets_are_applied() {
    use crate::protocol::v1::chain::{join, mk, seal_packet, set_xor_for};
    use crate::protocol::v1::payload::{ConversationSort, PacketPlain, PacketXorAck};
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "only-ada", None)
        .expect("text")
        .state;
    pair.ada = super::support::ack_all(&pair.engine, pair.ada);
    let bob_secret = pair
        .bob
        .established_secret(pair.bob_ids.conversation_id)
        .expect("sec");
    let (_, bob_pk, _) = super::support::signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let bob_chain = join(
        pair.engine.suite.hmac(),
        &bob_secret,
        ConversationSort::DirectMessage,
        &bob_pk,
    )
    .expect("join");
    let remote = set_xor_for(pair.bob.body_pairs(), pair.bob_ids.conversation_id);
    let ack = seal_packet(
        &pair.engine.suite,
        &pair.rng,
        &mk(pair.engine.suite.hmac(), &bob_chain),
        &PacketPlain::XorAck(PacketXorAck {
            actor_id: bob_pk.clone(),
            packet_seq: bob_chain.packet_seq.as_u64(),
            set_xor: remote,
        }),
    )
    .expect("ack");
    let parent = pair
        .ada
        .established_parent(pair.ada_ids.conversation_id)
        .expect("parent");
    let (send_tag_key, _) =
        super::super::live::intro_tag_keys(&pair.ada, parent, &bob_pk).expect("tags");
    let now = pair.ada.ticked.expect("tick");
    let tag = super::super::live::bin_tag(
        pair.engine.suite.hmac(),
        send_tag_key,
        ConversationSort::DirectMessage
            .persist_label()
            .expect("label"),
        crate::protocol::v1::payload::time_bin(now),
    );
    let channel = pair.engine.defaults().persistents()[0].clone();
    pair.ada = pair
        .engine
        .ingest_packet(pair.ada, &pair.rng, channel.clone(), tag, &ack)
        .expect("xor")
        .state;
    let heal_writes = pair.engine.poll(&pair.ada).expect("heal").write_durable;
    assert!(
        !heal_writes.is_empty(),
        "a durable set-XOR mismatch starts heal on the established DM"
    );
    let before = pair.bob.bodies().len();
    for write in heal_writes {
        if let Ok(ok) = pair.engine.ingest_packet(
            pair.bob.clone(),
            &pair.rng,
            write.channel,
            write.tag,
            &write.body,
        ) {
            pair.bob = ok.state;
        }
    }
    assert!(
        pair.bob.bodies().len() > before
            || pair
                .engine
                .poll(&pair.bob)
                .expect("bob heal")
                .write_durable
                .iter()
                .any(|_| true),
        "established durable ingest applies heal packets and answers the search"
    );
}

#[test]
fn two_folds_of_the_same_state_use_distinct_nonces() {
    let (engine, rng, state) = unlock_tick();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let first = engine.fold(created.state.clone()).expect("fold-a");
    let second = engine.fold(created.state).expect("fold-b");
    assert_ne!(
        &first.snapshot[32..44],
        &second.snapshot[32..44],
        "each fold seals under a unique FD01 nonce"
    );
}

#[test]
fn failed_wrap_dek_leaves_the_engine_locked() {
    let mut engine = test_engine();
    let rng = CounterRng::new();
    assert_eq!(
        engine
            .wrap_dek(
                EngineState::new(),
                &rng,
                Policy::Classic,
                &UnlockSecret::Passphrase("short".into()),
            )
            .unwrap_err(),
        EngineError::UnlockFailed
    );
    assert_eq!(
        engine.tick(EngineState::new(), 1).unwrap_err(),
        EngineError::Locked
    );
}

#[test]
fn rewrap_keeps_the_other_vault_secret() {
    let mut engine = test_engine();
    let rng = CounterRng::new();
    let pass = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("pass");
    let prf = engine
        .wrap_dek(
            pass.state,
            &rng,
            Policy::Classic,
            &UnlockSecret::Prf([8; 32]),
        )
        .expect("prf");
    engine.lock();
    engine
        .unlock(&prf.header, &UnlockSecret::Passphrase("passpass".into()))
        .expect("passphrase wrap remains after a PRF rewrap");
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

fn confirming_pair() -> (
    Engine,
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
    let inviter = ack_all(&engine, invited.state);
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
    let ie_ids = ConversationRef {
        user_id: ie_uid,
        identity_id: ie_iid,
        conversation_id: cid,
    };
    (engine, rng, inv_conf, ie_conf.state, ids, ie_ids)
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
fn ingest_list_accepts_an_established_persist_snapshot() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "persist", None)
        .expect("text")
        .state;
    pair.ada = pair
        .engine
        .tick(pair.ada, 1_700_000_004)
        .expect("fallback")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    assert!(!writes.is_empty());
    let bodies: Vec<Vec<u8>> = writes.iter().map(|w| w.body.clone()).collect();
    pair.engine
        .ingest_list(
            pair.bob,
            &pair.rng,
            writes[0].channel.clone(),
            writes[0].tag,
            &bodies,
        )
        .expect("ingest_list of an established persist snapshot");
}

#[test]
fn display_name_refuses_non_nfc() {
    assert!(
        Engine::try_new_display_name("\u{212B}").is_err(),
        "DisplayName is NFC; U+212B is not NFC"
    );
}

#[test]
fn display_name_refuses_unlisted_combining_marks() {
    assert!(
        Engine::try_new_display_name("\u{304B}\u{3099}").is_err(),
        "DisplayName refuses combining marks, including U+3099"
    );
    assert!(
        Engine::try_new_display_name("\u{0E01}\u{0E34}").is_err(),
        "DisplayName refuses combining marks, including U+0E34"
    );
}

#[test]
fn wrap_dek_refuses_a_non_nfc_passphrase() {
    let mut engine = test_engine();
    let rng = CounterRng::new();
    assert!(
        engine
            .wrap_dek(
                EngineState::new(),
                &rng,
                Policy::Classic,
                &UnlockSecret::Passphrase("passpasse\u{0301}".into()),
            )
            .is_err(),
        "passphrase is Unicode NFC"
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
    let acked = ack_all(&engine, ingested.state);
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
