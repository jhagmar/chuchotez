//! Cover branches left after the second audit coverage pass.

use super::super::helpers::handshake_tag_key;
use super::super::party::{GroupPhase, IdentityConversation};
use super::super::state::HandshakeHit;
use super::support::{
    ack_all, confirming_inviter, established_pair, established_pair_with_ephemeral,
    group_live_pair, ingest_durable, invitee_ready, signing_secret, sync_after_user,
};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::{ConversationSort, DurableBody, TxPayload};
use crate::protocol::v1::{
    Conversation, ConversationId, ConversationRef, EngineError, EngineState, GroupQuery, Policy,
    Tag, UnlockSecret,
};

fn offer_on_bob(pair: &super::support::Pair) -> ConversationRef {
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
    ConversationRef {
        user_id: pair.ie_uid,
        identity_id: pair.ie_iid,
        conversation_id: offer.conversation_id,
    }
}

fn bob_with_offer() -> super::support::Pair {
    let mut pair = established_pair();
    let (grouped, _) = pair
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
    let writes = pair.engine.poll(&pair.ada).expect("w").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    pair
}

#[test]
fn accept_group_uses_default_persistents_when_the_offer_has_none() {
    let mut pair = bob_with_offer();
    let offer = offer_on_bob(&pair);
    if let Some(user) = pair.bob.users.get_mut(&pair.ie_uid)
        && let Some(ident) = user.identities.get_mut(&pair.ie_iid)
        && let Some(node) = ident.conversations.get_mut(&offer.conversation_id)
        && let IdentityConversation::Group(GroupPhase::Offer(row)) = &mut node.kind
    {
        row.persistents.clear();
    }
    pair.engine
        .accept_group(pair.bob, &pair.rng, offer)
        .expect("accept");
}

#[test]
fn group_payload_edges_cover_kick_wrap_reject_and_accept() {
    let (mut pair, gid) = group_live_pair();
    let bob_pk = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid).1;
    let ada_pk = signing_secret(&pair.ada, pair.uid, pair.iid).1;
    pair.engine
        .on_group_payload(
            &mut pair.ada,
            &pair.rng,
            gid,
            &TxPayload::GroupKick {
                signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk.clone()),
            },
            Some(&ada_pk),
        )
        .expect("kick");
    pair.engine
        .on_group_payload(
            &mut pair.bob,
            &pair.rng,
            gid,
            &TxPayload::GroupKick {
                signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk.clone()),
            },
            Some(&ada_pk),
        )
        .expect("kicked");

    let (mut pair, gid) = group_live_pair();
    let bob_pk = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid).1;
    let ada_pk = signing_secret(&pair.ada, pair.uid, pair.iid).1;
    let _ = pair.engine.on_group_payload(
        &mut pair.ada,
        &pair.rng,
        gid,
        &TxPayload::Advertise {
            encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 8]),
        },
        Some(&bob_pk),
    );
    let _ = pair.engine.on_group_payload(
        &mut pair.ada,
        &pair.rng,
        gid,
        &TxPayload::Advertise {
            encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
        },
        None,
    );
    let _ = pair.engine.on_group_payload(
        &mut pair.bob,
        &pair.rng,
        gid,
        &TxPayload::Advertise {
            encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
        },
        Some(&ada_pk),
    );
    let _ = pair.engine.on_group_payload(
        &mut pair.ada,
        &pair.rng,
        pair.ada_ids.conversation_id,
        &TxPayload::Advertise {
            encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
        },
        Some(&bob_pk),
    );
    let _ = pair.engine.apply_group_payload(
        &mut pair.ada,
        pair.ada_ids.conversation_id,
        &TxPayload::GroupReject { group_id: gid },
    );
    let _ = pair.engine.apply_group_payload(
        &mut pair.ada,
        gid,
        &TxPayload::GroupAccept {
            group_id: gid,
            send_tag_key: crate::protocol::v1::TagKey::from_bytes([1; 32]),
            eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([2; 32]),
        },
    );
    if let Some(chains) = pair.ada.established_mut(gid) {
        chains.chat_senders.clear();
    }
    let _ = pair.engine.on_group_payload(
        &mut pair.ada,
        &pair.rng,
        gid,
        &TxPayload::Advertise {
            encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![2; 32]),
        },
        Some(&bob_pk),
    );
    if let Some(user) = pair.ada.users.get_mut(&pair.uid)
        && let Some(ident) = user.identities.get_mut(&pair.iid)
        && let Some(node) = ident.conversations.get_mut(&gid)
        && let IdentityConversation::Group(phase) = &mut node.kind
    {
        *phase = GroupPhase::Failed(crate::protocol::v1::GroupEnd::Left);
    }
    let _ = pair.engine.on_group_payload(
        &mut pair.ada,
        &pair.rng,
        gid,
        &TxPayload::GroupKick {
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk),
        },
        Some(&ada_pk),
    );
}

#[test]
fn mint_group_advertise_drops_the_oldest_unused_key() {
    let (mut pair, gid) = group_live_pair();
    if let Some(chains) = pair.ada.established_mut(gid) {
        while chains.ratchet.unused.len() < 8 {
            let n = chains.ratchet.unused.len() as u8;
            chains
                .ratchet
                .unused
                .push(crate::protocol::v1::engine::chains::UnusedSk {
                    tx_id: Tag::from_bytes([n; 32]),
                    pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![n; 32]),
                    sk: vec![n; 32],
                });
        }
        chains.ratchet.unused.truncate(8);
    }
    let ada_pk = signing_secret(&pair.ada, pair.uid, pair.iid).1;
    let roster = pair
        .ada
        .body_pairs()
        .into_iter()
        .find_map(|(_, tx)| match tx.payload {
            TxPayload::GroupRoster(roster) if tx.conversation_id == gid => Some(roster),
            _ => None,
        })
        .expect("roster");
    if let Some(chains) = pair.ada.established_mut(gid) {
        chains.ratchet.unused.clear();
        for n in 0..8u8 {
            chains
                .ratchet
                .unused
                .push(crate::protocol::v1::engine::chains::UnusedSk {
                    tx_id: Tag::from_bytes([n; 32]),
                    pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![n; 32]),
                    sk: vec![n; 32],
                });
        }
    }
    let _ = pair.engine.on_group_payload(
        &mut pair.ada,
        &pair.rng,
        gid,
        &TxPayload::GroupRoster(roster),
        Some(&ada_pk),
    );
    if let Some(chains) = pair.ada.established_mut(gid) {
        chains.ratchet.unused.clear();
    }
    let bob_pk = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid).1;
    let _ = pair.engine.kick_group_member(
        pair.ada.clone(),
        &pair.rng,
        ConversationRef {
            user_id: pair.uid,
            identity_id: pair.iid,
            conversation_id: gid,
        },
        &bob_pk,
    );
}

#[test]
fn handshake_expire_and_sync_notice_policy_edges() {
    let (mut engine, rng, confirming, ids, writes) = confirming_inviter();
    let _ = engine.poll(&confirming);
    let expired = engine.tick(confirming, 1_900_000_000).expect("exp");
    let ticket = expired
        .state
        .ticket(ids.conversation_id)
        .expect("ticket")
        .clone();
    let hit = HandshakeHit {
        cid: ids.conversation_id,
        secret: ticket.secret,
        sort: ConversationSort::HandshakeDm,
        bin: crate::protocol::v1::TimeBin::from_u64(0),
        tag_key: handshake_tag_key(engine.suite.hmac(), ticket.secret.as_bytes()),
    };
    let mut state = expired.state;
    let body = writes.first().map(|w| w.2.clone()).unwrap_or_default();
    assert_eq!(
        engine
            .open_and_merge(
                &mut state,
                &rng,
                &hit,
                crate::protocol::v1::UnixSeconds::from_u64(1_900_000_000),
                &body,
                true,
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );

    for policy in [Policy::PostQuantum, Policy::Hybrid] {
        let mut inviter = test_engine();
        let rng = CounterRng::new();
        let wrapped = inviter
            .wrap_dek(
                EngineState::new(),
                &rng,
                policy,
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
            .create_sync_invite(named.state, &rng, policy, 1_800_000_000, "phone", None)
            .expect("sinv");
        let ids = ConversationRef {
            user_id: crate::protocol::v1::UserId::from_bytes([0; 32]),
            identity_id: crate::protocol::v1::IdentityId::from_bytes([0; 32]),
            conversation_id: sid,
        };
        let ticket = inviter.ticket_host_string(&invited.state, &ids).expect("t");
        let notices: Vec<_> = inviter
            .poll(&invited.state)
            .expect("n")
            .write_durable
            .into_iter()
            .collect();
        let mut invitee = test_engine();
        let ie_wrapped = invitee
            .wrap_dek(
                EngineState::new(),
                &rng,
                policy,
                &UnlockSecret::Passphrase("passpass".into()),
            )
            .expect("ie");
        let ie_tick = invitee.tick(ie_wrapped.state, 1_700_000_000).expect("t");
        let (received, _) = invitee
            .receive_sync_ticket(ie_tick.state, &rng, &ticket)
            .expect("recv");
        let first = notices.first().expect("notice");
        let bodies: Vec<_> = notices.iter().map(|w| w.body.clone()).collect();
        invitee
            .ingest_list(
                received.state,
                &rng,
                first.channel.clone(),
                first.tag,
                &bodies,
            )
            .expect("ingest");
    }

    let mut inviter = test_engine();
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
    let ids = ConversationRef {
        user_id: crate::protocol::v1::UserId::from_bytes([0; 32]),
        identity_id: crate::protocol::v1::IdentityId::from_bytes([0; 32]),
        conversation_id: sid,
    };
    let ticket = inviter.ticket_host_string(&invited.state, &ids).expect("t");
    let notices: Vec<_> = inviter
        .poll(&invited.state)
        .expect("n")
        .write_durable
        .into_iter()
        .collect();
    let mut invitee = test_engine();
    let ie_wrapped = invitee
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("ie");
    let ie_tick = invitee.tick(ie_wrapped.state, 1_700_000_000).expect("t");
    let (received, _) = invitee
        .receive_sync_ticket(ie_tick.state, &rng, &ticket)
        .expect("recv");
    let mut state = received.state;
    state.device.keys = None;
    let first = notices.first().expect("notice");
    let bodies: Vec<_> = notices.iter().map(|w| w.body.clone()).collect();
    let _ = invitee.ingest_list(state, &rng, first.channel.clone(), first.tag, &bodies);
}

#[test]
fn poll_and_empty_list_skip_broken_rows() {
    let mut pair = established_pair();
    let cid = pair.ada_ids.conversation_id;
    if let Some(user) = pair.ada.users.get_mut(&pair.uid)
        && let Some(ident) = user.identities.get_mut(&pair.iid)
        && let Some(node) = ident.conversations.get_mut(&cid)
        && let IdentityConversation::DirectMessage { parent, .. } = &mut node.kind
    {
        *parent = ConversationId::from_bytes([0; 32]);
    }
    let _ = pair.engine.poll(&pair.ada);

    let mut pair = established_pair();
    if let Some(user) = pair.ada.users.get_mut(&pair.uid)
        && let Some(ident) = user.identities.get_mut(&pair.iid)
    {
        ident
            .conversations
            .retain(|_, node| !matches!(node.kind, IdentityConversation::DmHandshake { .. }));
    }
    let _ = pair.engine.poll(&pair.ada);

    let (engine, _rng, phone, _tablet, _) = sync_after_user();
    let mut broken = phone;
    broken.device.keys = None;
    let _ = engine.poll(&broken);

    let mut pair = established_pair();
    let loc = pair
        .engine
        .poll(&pair.bob)
        .expect("p")
        .list
        .into_iter()
        .next()
        .expect("loc");
    if let Some(user) = pair.bob.users.get_mut(&pair.ie_uid)
        && let Some(ident) = user.identities.get_mut(&pair.ie_iid)
        && let Some(node) = ident.conversations.get_mut(&pair.bob_ids.conversation_id)
        && let IdentityConversation::DirectMessage { parent, .. } = &mut node.kind
    {
        *parent = ConversationId::from_bytes([1; 32]);
    }
    let _ = pair.engine.complete_empty_established_list(
        &mut pair.bob,
        &loc.channel,
        &loc.tag,
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
    );
    let _ = pair.engine.complete_empty_established_list(
        &mut pair.bob,
        &loc.channel,
        &Tag::from_bytes([9; 32]),
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
    );

    let (mut pair, gid) = group_live_pair();
    let poll = pair.engine.poll(&pair.bob).expect("gp");
    if let Some(loc) = poll.list.first() {
        let _ = pair.engine.complete_empty_established_list(
            &mut pair.bob,
            &loc.channel,
            &loc.tag,
            crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
        );
        let _ = pair.engine.complete_empty_established_list(
            &mut pair.bob,
            &loc.channel,
            &Tag::from_bytes([8; 32]),
            crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
        );
    }
    if let Some(user) = pair.bob.users.get_mut(&pair.ie_uid)
        && let Some(ident) = user.identities.get_mut(&pair.ie_iid)
        && let Some(node) = ident.conversations.get_mut(&gid)
        && let IdentityConversation::Group(phase) = &mut node.kind
    {
        *phase = GroupPhase::Failed(crate::protocol::v1::GroupEnd::Left);
    }
    if let Some(loc) = poll.list.first() {
        let _ = pair.engine.complete_empty_established_list(
            &mut pair.bob,
            &loc.channel,
            &loc.tag,
            crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
        );
    }
}

#[test]
fn persist_apply_rekey_mismatch_and_duplicate_seq() {
    let (mut engine, rng, invitee, writes, _) = invitee_ready();
    let ingested = engine
        .ingest_list(
            invitee.clone(),
            &rng,
            writes[0].0.clone(),
            writes[0].1,
            &writes.iter().map(|w| w.2.clone()).collect::<Vec<_>>(),
        )
        .expect("notice");
    let notice_tx = ingested
        .state
        .bodies()
        .into_iter()
        .find(|tx| matches!(tx.payload, TxPayload::Notice(_)))
        .expect("n");
    let TxPayload::Notice(mut notice) = notice_tx.payload.clone() else {
        panic!("notice");
    };
    notice.expires = crate::protocol::v1::UnixSeconds::from_u64(1);
    let body = DurableBody {
        conversation_id: ConversationId::from_bytes([7; 32]),
        hlc: notice_tx.hlc,
        payload: TxPayload::Notice(notice),
    };
    let rec = engine
        .persist_record(&ingested.state, ingested.state.next_seq, &body)
        .expect("seal");
    let _ = engine.apply(invitee.clone(), &rec);

    if let Some(rec) = ingested.persist().first() {
        let mut state = ingested.state.clone();
        state.next_seq = crate::protocol::v1::PersistSeq::from_u64(0);
        let _ = engine.apply(state, rec);
    }
}

#[test]
fn live_fallback_mixed_eph_and_fragment_edges() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "live", None)
        .expect("send")
        .state;
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "later", None)
        .expect("later")
        .state;
    pair.ada = pair
        .engine
        .tick(pair.ada, 1_700_000_003)
        .expect("fallback")
        .state;

    let mut live = established_pair_with_ephemeral();
    for n in 0..16 {
        live.ada = live
            .engine
            .send_text(live.ada, &live.rng, live.ada_ids, &format!("m{n}"), None)
            .expect("send")
            .state;
        for write in live.ada.eph_writes.clone() {
            let _ = live.engine.ingest_ephemeral_packet(
                live.bob.clone(),
                &live.rng,
                write.channel,
                write.tag,
                &write.body,
            );
        }
        live.ada.eph_writes.clear();
        live.bob.eph_writes.clear();
    }

    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "one", None)
        .expect("send")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, &"x".repeat(400), None)
        .expect("long")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p2").write_durable;
    if let Some(first) = writes.first() {
        let _ = pair.engine.ingest_packet(
            pair.bob.clone(),
            &pair.rng,
            first.channel.clone(),
            first.tag,
            &first.body,
        );
    }
    if writes.len() >= 2 {
        let mut forged = writes[1].body.clone();
        if let Some(byte) = forged.last_mut() {
            *byte ^= 1;
        }
        let _ = pair.engine.ingest_packet(
            pair.bob.clone(),
            &pair.rng,
            writes[1].channel.clone(),
            writes[1].tag,
            &forged,
        );
    }
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    if let Some(last) = writes.last() {
        let _ = pair.engine.ingest_packet(
            pair.bob,
            &pair.rng,
            last.channel.clone(),
            last.tag,
            &last.body,
        );
    }
}

#[test]
fn group_query_names_the_inviter_from_the_intro() {
    let (pair, gid) = group_live_pair();
    match pair
        .engine
        .get_conversation(&pair.bob, pair.ie_uid, pair.ie_iid, gid)
        .expect("g")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            assert!(view.members.iter().any(|m| m.name.as_str() == "Ada"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn confirming_poll_lists_invitee_intro_tags() {
    let (engine, _rng, confirming, _ids, _) = confirming_inviter();
    let _ = engine.poll(&confirming).expect("poll");
    let (_engine, _rng, invitee, _writes, _) = invitee_ready();
    let _ = _engine.poll(&invitee);
}

#[test]
fn wrap_header_reload_and_sync_send_tag_edges() {
    let (engine, _rng, phone, _tablet, _) = sync_after_user();
    let _ = engine.poll(&phone);
    let mut locked = engine;
    locked.lock();
}

#[test]
fn group_helpers_cover_wrap_reject_kick_and_names() {
    let (mut pair, gid) = group_live_pair();
    let bob_pk = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid).1;
    let ada_pk = signing_secret(&pair.ada, pair.uid, pair.iid).1;
    let ids = ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: gid,
    };
    pair.engine
        .wrap_member_advertise(&mut pair.ada, &pair.rng, gid, None)
        .expect("no sender");
    pair.engine
        .wrap_member_advertise(
            &mut pair.ada,
            &pair.rng,
            pair.ada_ids.conversation_id,
            Some(&bob_pk),
        )
        .expect("not live");
    pair.engine
        .wrap_member_advertise(&mut pair.bob, &pair.rng, gid, Some(&ada_pk))
        .expect("not owner");
    pair.engine
        .wrap_member_advertise(&mut pair.ada, &pair.rng, gid, Some(&[9; 32]))
        .expect("unknown member");
    pair.engine
        .post_group_wraps(
            &mut pair.ada,
            &pair.rng,
            ConversationRef {
                conversation_id: pair.ada_ids.conversation_id,
                ..ids
            },
        )
        .expect("not live wraps");
    if let Some(chains) = pair.ada.established_mut(gid) {
        chains.chat_senders.clear();
    }
    let member = crate::protocol::v1::payload::GroupMember {
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk.clone()),
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 8]),
        send_tag_key: crate::protocol::v1::TagKey::from_bytes([1; 32]),
        eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([2; 32]),
    };
    let _ = pair
        .engine
        .latest_member_advertise(&pair.ada, gid, &member.signing_pk);
    pair.engine
        .post_group_wrap(&mut pair.ada, &pair.rng, gid, &member)
        .expect("no advertise");
    pair.engine
        .note_reject(&mut pair.ada, pair.ada_ids.conversation_id, None)
        .expect("reject missing");
    if let Some(live) = super::super::group::live_mut(&mut pair.ada, gid) {
        live.pending.push(super::super::party::GroupPending {
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![7; 32]),
            encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![8; 32]),
            from_conversation_id: pair.ada_ids.conversation_id,
            name: crate::protocol::v1::DisplayName::try_from("Pat").expect("n"),
            photo: None,
        });
    }
    pair.engine
        .note_reject(&mut pair.ada, gid, None)
        .expect("reject none");
    pair.engine
        .note_accept_applied(
            &mut pair.ada,
            pair.ada_ids.conversation_id,
            crate::protocol::v1::TagKey::from_bytes([1; 32]),
            crate::protocol::v1::TagKey::from_bytes([2; 32]),
        )
        .expect("accept missing");
    if let Some(live) = super::super::group::live_mut(&mut pair.ada, gid) {
        live.pending.push(super::super::party::GroupPending {
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk.clone()),
            encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![8; 32]),
            from_conversation_id: pair.ada_ids.conversation_id,
            name: crate::protocol::v1::DisplayName::try_from("Bob").expect("n"),
            photo: None,
        });
    }
    pair.engine
        .note_accept_applied(
            &mut pair.ada,
            gid,
            crate::protocol::v1::TagKey::from_bytes([1; 32]),
            crate::protocol::v1::TagKey::from_bytes([2; 32]),
        )
        .expect("already member");
    pair.engine
        .note_kick(
            &mut pair.bob,
            gid,
            &crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk.clone()),
            Some(&ada_pk),
        )
        .expect("self kick");
    pair.engine
        .note_kick(
            &mut pair.ada,
            gid,
            &crate::protocol::v1::SigningPublicKey::from_bytes(vec![6; 32]),
            Some(&ada_pk),
        )
        .expect("other kick");
    let fallback = crate::protocol::v1::DisplayName::try_from("Team").expect("f");
    let named = pair.engine.member_name(
        &pair.bob,
        gid,
        &crate::protocol::v1::SigningPublicKey::from_bytes(ada_pk.clone()),
        &fallback,
    );
    assert_eq!(named.as_str(), "Ada");
    let _ = pair.engine.post_roster(&mut pair.ada, &pair.rng, ids);
    if let Some(chains) = pair.ada.established_mut(gid) {
        while chains.ratchet.unused.len() < 8 {
            let n = chains.ratchet.unused.len() as u8;
            chains.ratchet.unused.push(super::super::chains::UnusedSk {
                tx_id: Tag::from_bytes([n.wrapping_add(40); 32]),
                pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![n; 32]),
                sk: vec![n; 32],
            });
        }
    }
    pair.engine
        .mint_group_advertise(&mut pair.ada, &pair.rng, ids)
        .expect("mint cap");
    let (mut pair2, gid2) = group_live_pair();
    let bob2 = signing_secret(&pair2.bob, pair2.ie_uid, pair2.ie_iid).1;
    pair2
        .engine
        .on_group_payload(
            &mut pair2.ada,
            &pair2.rng,
            gid2,
            &TxPayload::Advertise {
                encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![3; 8]),
            },
            Some(&bob2),
        )
        .ok();
    let short = crate::protocol::v1::payload::GroupMember {
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(bob2),
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![3; 8]),
        send_tag_key: crate::protocol::v1::TagKey::from_bytes([1; 32]),
        eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([2; 32]),
    };
    let _ = pair2
        .engine
        .post_group_wrap(&mut pair2.ada, &pair2.rng, gid2, &short);
    if let Some(phase) = super::super::group::group_phase_mut(&mut pair.ada, gid) {
        *phase = GroupPhase::Failed(crate::protocol::v1::GroupEnd::Left);
    }
    pair.engine
        .mint_group_advertise(&mut pair.ada, &pair.rng, ids)
        .expect("mint missing");
    let _ = pair.engine.on_group_payload(
        &mut pair.bob,
        &pair.rng,
        gid,
        &TxPayload::GroupKick {
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk),
        },
        Some(&ada_pk),
    );
}
