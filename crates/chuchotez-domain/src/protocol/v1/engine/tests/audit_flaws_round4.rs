//! Proofs for protocol and engine flaws found in the fourth audit.

use super::support::{
    ack_all, confirming_pair, established_pair, established_pair_with_ephemeral, ingest_durable,
    signing_secret, sync_after_user, unlock_tick,
};
use crate::protocol::v1::payload::{PacketPlain, TxPayload};
use crate::protocol::v1::{
    Address, Conversation, ConversationPrefs, ConversationRef, Defaults, DurableChannel, Kind,
    NotificationPrivacy, Policy,
};

fn other_defaults(disappear_after: Option<u64>, online_visible: bool) -> Defaults {
    Defaults::try_new(
        vec![DurableChannel::new(
            Kind::try_from("https").expect("k"),
            Address::try_from("https://relay.example/next").expect("a"),
        )],
        Vec::new(),
        true,
        online_visible,
        true,
        disappear_after,
        false,
        NotificationPrivacy::Name,
    )
    .expect("d")
}

#[test]
fn create_invite_copies_current_defaults() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let defaults = other_defaults(None, true);
    let channel = defaults.persistents()[0].clone();
    let updated = engine.set_defaults(named.state, defaults).expect("set");
    let (invited, cid) = engine
        .create_invite(updated.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let ticket = invited.state.ticket(cid).expect("ticket");
    assert_eq!(
        ticket.persistents,
        vec![channel],
        "createInvite omitted persistents copies current Defaults.persistents"
    );
}

#[test]
fn create_sync_invite_copies_current_defaults() {
    let (engine, rng, state) = unlock_tick();
    let defaults = other_defaults(None, true);
    let channel = defaults.persistents()[0].clone();
    let updated = engine.set_defaults(state, defaults).expect("set");
    let (invited, cid) = engine
        .create_sync_invite(
            updated.state,
            &rng,
            Policy::Classic,
            1_800_000_000,
            "phone",
            None,
        )
        .expect("sinv");
    let ticket = invited.state.ticket(cid).expect("ticket");
    assert_eq!(
        ticket.persistents,
        vec![channel],
        "createSyncInvite omitted persistents copies current Defaults.persistents"
    );
}

#[test]
fn handshake_intro_copies_current_defaults_prefs() {
    let (mut engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let defaults = other_defaults(Some(60), false);
    let updated = engine.set_defaults(named.state, defaults).expect("set");
    let (invited, cid) = engine
        .create_invite(updated.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: cid,
    };
    let ticket = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let notice = engine.poll(&invited.state).expect("p").write_durable;
    let inviter = ack_all(&engine, invited.state);
    let ie = engine
        .tick(crate::protocol::v1::EngineState::new(), 1_700_000_000)
        .expect("t");
    let (ie_user, ie_uid) = engine.create_user(ie.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let ie_set = engine
        .set_defaults(ie_named.state, other_defaults(Some(60), false))
        .expect("ieset");
    let (received, _) = engine
        .receive_ticket(ie_set.state, &rng, ie_uid, ie_iid, &ticket)
        .expect("recv");
    let minted = engine
        .ingest_list(
            received.state,
            &rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("notice");
    let intro = minted
        .state
        .bodies()
        .into_iter()
        .find_map(|body| match body.payload {
            TxPayload::InviteeIntro(intro) => Some(intro),
            _ => None,
        })
        .expect("intro");
    assert!(
        !intro.prefs.online_visible,
        "handshake intro prefs copy current Defaults"
    );
    assert_eq!(intro.prefs.disappear_after, Some(60));
    let _ = inviter;
}

#[test]
fn dm_expire_at_uses_local_disappear_after() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .set_conversation_prefs(
            pair.ada,
            &pair.rng,
            pair.ada_ids,
            ConversationPrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: Some(60),
                notification_privacy: NotificationPrivacy::Name,
                wake: None,
            },
        )
        .expect("ada prefs")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let sent = pair
        .engine
        .send_text(pair.bob, &pair.rng, pair.bob_ids, "hi", None)
        .expect("bob");
    let expire = sent
        .state
        .bodies()
        .into_iter()
        .find_map(|body| match body.payload {
            TxPayload::Text(text) if text.body == "hi" => Some(text.expire_at),
            _ => None,
        })
        .expect("text");
    assert_eq!(
        expire, None,
        "expire_at is nil when local disappear_after is nil"
    );
}

#[test]
fn send_typing_uses_local_online_visible() {
    let mut pair = established_pair_with_ephemeral();
    pair.bob = pair
        .engine
        .set_conversation_prefs(
            pair.bob,
            &pair.rng,
            pair.bob_ids,
            ConversationPrefs {
                read_receipts: true,
                online_visible: false,
                send_typing: true,
                disappear_after: None,
                notification_privacy: NotificationPrivacy::Name,
                wake: None,
            },
        )
        .expect("bob prefs")
        .state;
    pair.ada = pair
        .engine
        .set_conversation_prefs(
            pair.ada,
            &pair.rng,
            pair.ada_ids,
            ConversationPrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: None,
                notification_privacy: NotificationPrivacy::Name,
                wake: None,
            },
        )
        .expect("ada prefs")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    pair.bob = pair
        .engine
        .send_typing(pair.bob, &pair.rng, pair.bob_ids, true)
        .expect("typing")
        .state;
    let write = pair.bob.eph_writes.first().expect("eph");
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let plain = super::support::open_eph_plain(
        &pair.engine,
        &pair.bob,
        pair.bob_ids.conversation_id,
        &bob_pk,
        &write.body,
    );
    assert!(
        matches!(plain, PacketPlain::Typing(_)),
        "sendTyping uses local online_visible"
    );
}

#[test]
fn persistent_ingest_mints_a_durable_xor_ack() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "hi", None)
        .expect("text")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let acks = pair.engine.poll(&pair.bob).expect("bp").write_durable;
    assert!(
        !acks.is_empty(),
        "ingest from a DurableChannel posts a Persistent ack so the sender can fold"
    );
}

#[test]
fn live_window_expires_after_thirty_idle_seconds() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "live", None)
        .expect("text")
        .state;
    let writes = pair.ada.eph_writes.clone();
    for write in writes {
        pair.bob = pair
            .engine
            .ingest_ephemeral_packet(pair.bob, &pair.rng, write.channel, write.tag, &write.body)
            .expect("in")
            .state;
    }
    let acks = pair.bob.eph_writes.clone();
    for write in acks {
        pair.ada = pair
            .engine
            .ingest_ephemeral_packet(pair.ada, &pair.rng, write.channel, write.tag, &write.body)
            .expect("ack")
            .state;
    }
    pair.ada = pair
        .engine
        .tick(pair.ada, 1_700_000_031)
        .expect("idle")
        .state;
    pair.bob = pair
        .engine
        .tick(pair.bob, 1_700_000_031)
        .expect("idle-b")
        .state;
    pair.bob = pair
        .engine
        .send_typing(pair.bob, &pair.rng, pair.bob_ids, true)
        .expect("typing")
        .state;
    let writes = pair.bob.eph_writes.clone();
    for write in writes {
        if let Ok(ok) = pair.engine.ingest_ephemeral_packet(
            pair.ada.clone(),
            &pair.rng,
            write.channel,
            write.tag,
            &write.body,
        ) {
            pair.ada = ok.state;
        }
    }
    let live_until = pair
        .ada
        .established(pair.ada_ids.conversation_id)
        .and_then(|c| c.live_until);
    assert!(
        live_until.is_none_or(|until| until.as_u64() <= 1_700_000_031),
        "live lasts until 30 ticked seconds with no Ephemeral packet from the peer"
    );
}

#[test]
fn confirming_handshake_keeps_persist_locators_after_intro_watermark() {
    let (engine, _rng, _inv, ie, ids, ie_ids) = confirming_pair();
    match engine
        .get_conversation(
            &ie,
            ie_ids.user_id,
            ie_ids.identity_id,
            ie_ids.conversation_id,
        )
        .expect("hs")
    {
        Conversation::HandshakeDm(crate::protocol::v1::Handshake::Invitee(
            crate::protocol::v1::HandshakeInvitee::Confirming { .. },
        )) => {}
        other => panic!("{other:?}"),
    }
    let poll = engine.poll(&ie).expect("poll");
    assert!(
        !poll.list.is_empty() || !poll.listen_durable.is_empty(),
        "a Confirming handshake still lists locators so TxConfirm can arrive"
    );
    let _ = ids;
}

#[test]
fn set_defaults_posts_on_the_sync_live_path() {
    let (mut engine, rng, phone, tablet, _) = sync_after_user();
    let before = tablet
        .bodies()
        .iter()
        .filter(|body| matches!(body.payload, TxPayload::EngineSetDefaults { .. }))
        .count();
    let mut defaults = engine.get_defaults(&phone).expect("d");
    defaults = Defaults::try_new(
        defaults.persistents().to_vec(),
        defaults.ephemerals().to_vec(),
        defaults.read_receipts(),
        defaults.online_visible(),
        defaults.send_typing(),
        Some(9),
        defaults.publish_wake(),
        defaults.notification_privacy(),
    )
    .expect("d2");
    let updated = engine.set_defaults(phone, defaults).expect("set");
    let writes = engine.poll(&updated.state).expect("p");
    let tablet = ingest_durable(&mut engine, &rng, tablet, &writes.write_durable);
    let after = tablet
        .bodies()
        .iter()
        .filter(|body| matches!(body.payload, TxPayload::EngineSetDefaults { .. }))
        .count();
    let _ = writes;
    assert!(
        after > before,
        "the peer Sync row stores the new EngineSetDefaults"
    );
}

#[test]
fn invitee_lists_the_owner_group_tag_after_accept() {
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
    let invite_writes = pair.engine.poll(&pair.ada).expect("i").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &invite_writes);
    pair.bob = pair
        .engine
        .accept_group(
            pair.bob,
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: gid,
            },
        )
        .expect("accept")
        .state;
    let owner_listen = pair.engine.poll(&pair.ada).expect("op").listen_durable;
    let invitee_listen = pair.engine.poll(&pair.bob).expect("bp").listen_durable;
    let owner_group: Vec<_> = owner_listen
        .iter()
        .filter(|loc| loc.channel == pair.engine.defaults().persistents()[0])
        .cloned()
        .collect();
    assert!(
        owner_group
            .iter()
            .any(|loc| invitee_listen.iter().any(|got| got.tag == loc.tag)),
        "after accept the invitee lists the owner group persist tag"
    );
}

#[test]
fn heal_probe_does_not_reuse_a_live_pending_packet_seq() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "pending", None)
        .expect("text")
        .state;
    let pending = pair.ada.eph_writes.clone();
    let (_, ada_pk, _) = signing_secret(&pair.ada, pair.uid, pair.iid);
    let text_seq = pending
        .iter()
        .find_map(|write| {
            match super::support::open_eph_plain(
                &pair.engine,
                &pair.ada,
                pair.ada_ids.conversation_id,
                &ada_pk,
                &write.body,
            ) {
                PacketPlain::TxFragLast(last) => Some(last.packet_seq),
                PacketPlain::TxFragMore(more) => Some(more.packet_seq),
                _ => None,
            }
        })
        .expect("text seq");
    pair.engine
        .note_set_xor(
            &mut pair.ada,
            &pair.rng,
            pair.ada_ids.conversation_id,
            crate::protocol::v1::Tag::from_bytes([0x11; 32]),
        )
        .expect("heal");
    let secret = pair
        .ada
        .established_secret(pair.ada_ids.conversation_id)
        .expect("secret");
    let mut chain = crate::protocol::v1::chain::join(
        pair.engine.suite.hmac(),
        &secret,
        crate::protocol::v1::payload::ConversationSort::DirectMessage,
        &ada_pk,
    )
    .expect("join");
    let mut heal_seq = None;
    for write in pair.engine.poll(&pair.ada).expect("p").write_durable {
        for _ in 0..8 {
            if let Ok(plain) = crate::protocol::v1::chain::open_plain(
                &pair.engine.suite,
                &crate::protocol::v1::chain::mk(pair.engine.suite.hmac(), &chain),
                &write.body,
            ) {
                if let PacketPlain::HealHalfXor(probe) = plain {
                    heal_seq = Some(probe.packet_seq);
                }
                break;
            }
            chain = crate::protocol::v1::chain::step(pair.engine.suite.hmac(), &chain);
        }
    }
    let heal_seq = heal_seq.expect("heal probe");
    assert_ne!(
        heal_seq, text_seq,
        "a heal probe uses a packet_seq after the live pending send"
    );
}
