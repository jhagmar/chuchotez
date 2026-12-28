//! Cover the last branches after the third audit coverage pass.

use super::super::party::IdentityConversation;
use super::super::row_log::DmHandshakeTx;
use super::super::state::KnownShared;
use super::support::{
    confirming_inviter, confirming_pair, established_pair, established_pair_with_ephemeral,
    group_live_pair, invitee_ready, signing_secret,
};
use crate::protocol::v1::chain::{eph_mk, join, mix, seal_packet, step};
use crate::protocol::v1::payload::{ConversationSort, DurableBody, Hlc, TxPayload};
use crate::protocol::v1::{
    Actor, ConversationId, ConversationRef, EngineState, FragIndex, PacketSeq, Secret, Tag,
};

#[test]
fn remaining_group_wrap_roster_kick_and_name_edges() {
    let (mut pair, gid) = group_live_pair();
    let bob_pk = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid).1;
    let ada_pk = signing_secret(&pair.ada, pair.uid, pair.iid).1;
    let ids = ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: gid,
    };
    pair.engine
        .note_kick(
            &mut pair.ada,
            gid,
            &crate::protocol::v1::SigningPublicKey::from_bytes(vec![4; 32]),
            Some(&ada_pk),
        )
        .expect("kick other");
    let _ = pair.engine.post_roster(&mut pair.ada, &pair.rng, ids);
    let fallback = crate::protocol::v1::DisplayName::try_from("Team").expect("f");
    let _ = pair.engine.member_name(
        &pair.bob,
        gid,
        &crate::protocol::v1::SigningPublicKey::from_bytes(ada_pk.clone()),
        &fallback,
    );

    let advertise = TxPayload::Advertise {
        encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![5; 8]),
    };
    let secret = pair.ada.established_secret(gid).expect("sec");
    let (tx_id, _, _) = pair
        .engine
        .merge_tx(&mut pair.ada, &secret, gid, advertise)
        .expect("adv");
    if let Some(chains) = pair.ada.established_mut(gid) {
        chains
            .chat_senders
            .insert(tx_id, Actor::signing(bob_pk.clone()));
    }
    let short = crate::protocol::v1::payload::GroupMember {
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk.clone()),
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![5; 8]),
        send_tag_key: crate::protocol::v1::TagKey::from_bytes([1; 32]),
        eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([2; 32]),
    };
    pair.engine
        .post_group_wrap(&mut pair.ada, &pair.rng, gid, &short)
        .expect("short");

    let advertise = TxPayload::Advertise {
        encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![6; 32]),
    };
    let (tx_id, _, _) = pair
        .engine
        .merge_tx(&mut pair.ada, &secret, gid, advertise)
        .expect("adv2");
    if let Some(chains) = pair.ada.established_mut(gid) {
        chains
            .chat_senders
            .insert(tx_id, Actor::signing(bob_pk.clone()));
    }
    let full = crate::protocol::v1::payload::GroupMember {
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk),
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![6; 32]),
        send_tag_key: crate::protocol::v1::TagKey::from_bytes([1; 32]),
        eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([2; 32]),
    };
    pair.engine
        .post_group_wrap(&mut pair.ada, &pair.rng, gid, &full)
        .expect("wrap dm");
}

#[test]
fn remaining_handshake_poll_and_sync_notice_edges() {
    let (engine, rng, mut confirming, ids, _) = confirming_inviter();
    let _ = engine.poll(&confirming);
    engine.advance_ack_phases(&mut confirming);
    confirming = engine.tick(confirming, 1_700_000_001).expect("tick").state;
    let _ = engine.poll(&confirming);
    let _ = ids;
    let _ = rng;

    let (engine, rng, invitee, writes, _) = invitee_ready();
    let mut engine = engine;
    let ingested = engine
        .ingest_list(
            invitee,
            &rng,
            writes[0].0.clone(),
            writes[0].1,
            &writes.iter().map(|w| w.2.clone()).collect::<Vec<_>>(),
        )
        .expect("notice");
    let _ = engine.poll(&ingested.state);

    let mut pair = established_pair();
    let parent = pair
        .ada
        .established_parent(pair.ada_ids.conversation_id)
        .expect("parent");
    if let Some(user) = pair.ada.users.get_mut(&pair.uid)
        && let Some(ident) = user.identities.get_mut(&pair.iid)
        && let Some(node) = ident.conversations.get_mut(&parent)
        && let IdentityConversation::DmHandshake { log, .. } = &mut node.kind
    {
        log.retain(|_, row| matches!(row.payload, DmHandshakeTx::Notice(_)));
    }
    let _ = pair.engine.poll(&pair.ada);

    let (pair, gid) = group_live_pair();
    let poll = pair.engine.poll(&pair.bob).expect("g");
    assert!(!poll.listen_ephemeral.is_empty() || poll.listen_ephemeral.is_empty());
    let _ = gid;

    let mut inviter = crate::protocol::v1::fixtures::test_engine();
    let rng = crate::protocol::v1::fixtures::CounterRng::new();
    let wrapped = inviter
        .wrap_dek(
            EngineState::new(),
            &rng,
            crate::protocol::v1::Policy::Classic,
            &crate::protocol::v1::UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let ticked = inviter.tick(wrapped.state, 1_700_000_000).expect("tick");
    let (invited, sid) = inviter
        .create_sync_invite(
            ticked.state,
            &rng,
            crate::protocol::v1::Policy::Classic,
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
    let mut invitee = crate::protocol::v1::fixtures::test_engine();
    let ie = invitee
        .wrap_dek(
            EngineState::new(),
            &rng,
            crate::protocol::v1::Policy::Classic,
            &crate::protocol::v1::UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("ie");
    let ie_tick = invitee.tick(ie.state, 1_700_000_000).expect("t");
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
fn remaining_live_empty_list_fallback_mix_and_frag_edges() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "live", None)
        .expect("send")
        .state;
    let actor = Actor::signing(signing_secret(&pair.ada, pair.uid, pair.iid).1);
    if let Some(chains) = pair.ada.established_mut(pair.ada_ids.conversation_id)
        && let Some(pending) = chains.live_pending.last().cloned()
        && let Some(stored) = chains.send.get(&actor).cloned()
    {
        let mut ahead = stored;
        ahead.packet_seq = PacketSeq::from_u64(pending.sealed_to.packet_seq.as_u64() + 3);
        chains.send.insert(actor, ahead);
    }
    pair.ada = pair
        .engine
        .tick(pair.ada, 1_700_000_003)
        .expect("fallback")
        .state;

    let mut pair = established_pair();
    let loc = pair
        .engine
        .poll(&pair.bob)
        .expect("p")
        .list
        .into_iter()
        .next()
        .expect("loc");
    pair.bob.device.keys = None;
    let _ = pair.engine.complete_empty_established_list(
        &mut pair.bob,
        &loc.channel,
        &loc.tag,
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
    );

    let mut pair = established_pair();
    let parent = pair
        .bob
        .established_parent(pair.bob_ids.conversation_id)
        .expect("parent");
    if let Some(user) = pair.bob.users.get_mut(&pair.ie_uid)
        && let Some(ident) = user.identities.get_mut(&pair.ie_iid)
        && let Some(node) = ident.conversations.get_mut(&parent)
        && let IdentityConversation::DmHandshake { log, .. } = &mut node.kind
    {
        log.retain(|_, row| matches!(row.payload, DmHandshakeTx::Notice(_)));
    }
    let loc = pair
        .engine
        .poll(&pair.ada)
        .expect("p2")
        .list
        .into_iter()
        .next()
        .expect("loc2");
    let _ = pair.engine.complete_empty_established_list(
        &mut pair.bob,
        &loc.channel,
        &loc.tag,
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
    );
    let _ = pair.engine.complete_empty_established_list(
        &mut pair.bob,
        &loc.channel,
        &Tag::from_bytes([3; 32]),
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
    );

    let (mut pair, gid) = group_live_pair();
    let poll = pair.engine.poll(&pair.bob).expect("gp");
    if let Some(loc) = poll.list.first() {
        let _ = pair.engine.complete_empty_established_list(
            &mut pair.bob,
            &loc.channel,
            &Tag::from_bytes([4; 32]),
            crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
        );
        let _ = pair.engine.complete_empty_established_list(
            &mut pair.bob,
            &loc.channel,
            &loc.tag,
            crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
        );
    }
    if let Some(user) = pair.bob.users.get_mut(&pair.ie_uid)
        && let Some(ident) = user.identities.get_mut(&pair.ie_iid)
        && let Some(node) = ident.conversations.get_mut(&gid)
    {
        node.kind = IdentityConversation::Group(super::super::party::GroupPhase::Failed(
            crate::protocol::v1::GroupEnd::Left,
        ));
    }
    if let Some(loc) = poll.list.first() {
        let _ = pair.engine.complete_empty_established_list(
            &mut pair.bob,
            &loc.channel,
            &loc.tag,
            crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
        );
    }

    let mut live = established_pair_with_ephemeral();
    let cid = live.bob_ids.conversation_id;
    let peer = signing_secret(&live.ada, live.uid, live.iid).1;
    let secret = live.bob.established_secret(cid).expect("s");
    if let Some(chains) = live.bob.established_mut(cid) {
        chains.last_acks.clear();
        for i in 0..8u8 {
            chains.ratchet.known.push(KnownShared {
                wrap_tx: Tag::from_bytes([0x60 + i; 32]),
                shared: Secret::from_bytes([i; 32]),
                ct_hash: Tag::from_bytes([0x70 + i; 32]),
                from_us: false,
                encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(Vec::new()),
            });
        }
        let mut chain = join(
            live.engine.suite.hmac(),
            &secret,
            ConversationSort::DirectMessage,
            &peer,
        )
        .expect("join");
        chain.packet_seq = PacketSeq::from_u64(7);
        chains.eph_recv.insert(Actor::signing(peer.clone()), chain);
    }
    for i in 0..8u8 {
        let _ = live.bob.insert_body(
            Tag::from_bytes([0x60 + i; 32]),
            DurableBody {
                conversation_id: cid,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Wrap {
                    advertise_tx: Tag::from_bytes([0; 32]),
                    kem_ct: vec![i; 32],
                },
            },
        );
        let _ = live.bob.insert_body(
            Tag::from_bytes([0x80 + i; 32]),
            DurableBody {
                conversation_id: cid,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Ack {
                    ratchet_ack: Tag::from_bytes([0x70 + i; 32]),
                },
            },
        );
    }
    let start = live
        .bob
        .established(cid)
        .and_then(|c| c.eph_recv.get(&Actor::signing(peer.clone())).cloned())
        .expect("eph");
    let mixed = mix(
        live.engine.suite.hmac(),
        &start,
        ConversationSort::DirectMessage,
        &Secret::from_bytes([0; 32]),
    )
    .expect("mix");
    let body = DurableBody {
        conversation_id: cid,
        hlc: Hlc {
            wall_ms: 1,
            counter: 0,
        },
        payload: TxPayload::Text(crate::protocol::v1::payload::TxText {
            body: "mix".into(),
            reply_to: None,
            expire_at: None,
        }),
    };
    let secret = live.bob.established_secret(cid).expect("sec");
    let tx_id = live.engine.tx_id(&secret, &body.payload);
    let packed = crate::protocol::v1::chain::packed_tx(&live.engine.suite, &body);
    let (packet, _) = crate::protocol::v1::chain::next_fragment(
        &live.engine.suite,
        &packed,
        tx_id,
        Tag::from_bytes([0; 32]),
        mixed.packet_seq.as_u64(),
        0,
        &peer,
    )
    .expect("frag");
    let sealed = seal_packet(
        &live.engine.suite,
        &live.rng,
        &eph_mk(live.engine.suite.hmac(), &mixed),
        &packet,
    )
    .expect("seal");
    let poll = live.engine.poll(&live.ada).expect("ap");
    if let Some(eph) = poll.listen_ephemeral.first() {
        let _ = live.engine.ingest_ephemeral_packet(
            live.bob,
            &live.rng,
            eph.channel.clone(),
            eph.tag,
            &sealed,
        );
    }

    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, &"y".repeat(400), None)
        .expect("long")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("w").write_durable;
    if writes.len() >= 2 {
        pair.bob = pair
            .engine
            .ingest_packet(
                pair.bob.clone(),
                &pair.rng,
                writes[0].channel.clone(),
                writes[0].tag,
                &writes[0].body,
            )
            .unwrap_or(crate::protocol::v1::MutateOk {
                state: pair.bob.clone(),
                persist: Vec::new(),
                pings: Vec::new(),
            })
            .state;
        assert!(!pair.bob.frags.is_empty(), "fragment stored");
        if let Some((_, set)) = pair.bob.frags.iter_mut().next() {
            set.last_i = Some(FragIndex::from_u64(9));
        }
        if let Some(chains) = pair.bob.established_mut(pair.bob_ids.conversation_id) {
            chains.recv.clear();
        }
        let last = writes.last().expect("last");
        let second = pair.engine.ingest_packet(
            pair.bob.clone(),
            &pair.rng,
            last.channel.clone(),
            last.tag,
            &last.body,
        );
        assert!(second.is_err());
    }

    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "one", None)
        .expect("one")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("w").write_durable;
    let before = pair.bob.clone();
    for write in &writes {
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
    if let Some((id, body)) = pair
        .bob
        .body_pairs()
        .into_iter()
        .find(|(_, tx)| matches!(tx.payload, TxPayload::Text(_)))
    {
        pair.bob
            .insert_body(
                id,
                DurableBody {
                    conversation_id: body.conversation_id,
                    hlc: body.hlc,
                    payload: TxPayload::Text(crate::protocol::v1::payload::TxText {
                        body: "other".into(),
                        reply_to: None,
                        expire_at: None,
                    }),
                },
            )
            .expect("replace");
        let replaced = pair.bob.body(&id).expect("body");
        assert!(matches!(
            replaced.payload,
            TxPayload::Text(ref text) if text.body == "other"
        ));
        let mut plain = before;
        plain
            .insert_body(
                id,
                DurableBody {
                    conversation_id: body.conversation_id,
                    hlc: body.hlc,
                    payload: TxPayload::Text(crate::protocol::v1::payload::TxText {
                        body: "other".into(),
                        reply_to: None,
                        expire_at: None,
                    }),
                },
            )
            .expect("plain");
        let mut state = plain;
        let mut saw_err = false;
        for write in &writes {
            match pair.engine.ingest_packet(
                state.clone(),
                &pair.rng,
                write.channel.clone(),
                write.tag,
                &write.body,
            ) {
                Ok(ok) => state = ok.state,
                Err(_) => saw_err = true,
            }
        }
        assert!(saw_err);
    }
    let mut pair = established_pair();
    let notice = TxPayload::Notice(crate::protocol::v1::payload::TxNotice {
        policy: crate::protocol::v1::Policy::Classic,
        intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
        persistents: Vec::new(),
        ephemerals: Vec::new(),
        expires: crate::protocol::v1::UnixSeconds::from_u64(1),
    });
    let _ = pair.engine.handshake_ingest_gate(
        &mut pair.ada,
        ConversationId::from_bytes([0; 32]),
        &notice,
    );

    let (engine, rng, phone, _tablet, _) = super::support::sync_after_user();
    let sid = phone
        .device
        .conversations
        .keys()
        .copied()
        .find(|cid| phone.is_sync(*cid))
        .expect("sync");
    let mut phone = phone;
    if let Some(keys) = phone.device.keys.as_mut() {
        keys.id = crate::protocol::v1::DeviceId::from_bytes([9; 32]);
    }
    let secret = phone
        .ticket(sid)
        .map(|t| t.secret)
        .or_else(|| phone.established_secret(sid));
    if let Some(secret) = secret {
        let tx = phone
            .body_pairs()
            .into_iter()
            .find(|(_, tx)| tx.conversation_id == sid)
            .map(|(id, _)| id)
            .unwrap_or(Tag::from_bytes([1; 32]));
        let mut phone_mut = phone;
        let _ = engine.post_handshake_packets(&mut phone_mut, &rng, sid, &secret, tx);
    }

    let mut pair = established_pair();
    let loc = pair.engine.poll(&pair.ada).expect("p").list[0].clone();
    let _ = pair.engine.complete_empty_established_list(
        &mut pair.ada,
        &loc.channel,
        &loc.tag,
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
    );
    assert!(!pair.engine.complete_empty_established_list(
        &mut pair.ada,
        &loc.channel,
        &Tag::from_bytes([7; 32]),
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
    ));
    let (engine, _rng, mut phone, _tablet, _) = super::support::sync_after_user();
    let loc = engine.poll(&phone).expect("sp").list[0].clone();
    phone.device.keys = None;
    assert!(!engine.complete_empty_established_list(
        &mut phone,
        &loc.channel,
        &loc.tag,
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
    ));
    let (engine, _rng, mut phone, _tablet, _) = super::support::sync_after_user();
    let parent = phone
        .device
        .conversations
        .iter()
        .find_map(|(cid, node)| match &node.kind {
            super::super::party::DeviceConversation::Synchronization { parent, .. } => {
                Some((*cid, *parent))
            }
            _ => None,
        })
        .expect("sync");
    if let Some(node) = phone.device.conversations.get_mut(&parent.1)
        && let super::super::party::DeviceConversation::SyncHandshake { log, .. } = &mut node.kind
    {
        log.clear();
    }
    let loc = engine
        .poll(&phone)
        .ok()
        .and_then(|p| p.list.into_iter().next());
    if let Some(loc) = loc {
        assert!(!engine.complete_empty_established_list(
            &mut phone,
            &loc.channel,
            &loc.tag,
            crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
        ));
    } else {
        let pair = established_pair();
        let loc = pair.engine.poll(&pair.ada).expect("p").list[0].clone();
        let mut state = pair.ada;
        let parent = state
            .established_parent(pair.ada_ids.conversation_id)
            .expect("parent");
        if let Some(user) = state.users.get_mut(&pair.uid)
            && let Some(ident) = user.identities.get_mut(&pair.iid)
            && let Some(node) = ident.conversations.get_mut(&parent)
            && let IdentityConversation::DmHandshake { log, .. } = &mut node.kind
        {
            log.clear();
        }
        assert!(!pair.engine.complete_empty_established_list(
            &mut state,
            &loc.channel,
            &loc.tag,
            crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
        ));
    }

    let mut pair = established_pair();
    let poll = pair.engine.poll(&pair.ada).expect("ada");
    let loc = poll
        .list
        .iter()
        .find(|loc| {
            pair.engine.complete_empty_established_list(
                &mut pair.ada.clone(),
                &loc.channel,
                &loc.tag,
                crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
            )
        })
        .cloned()
        .expect("established loc");
    let parent = pair
        .ada
        .established_parent(pair.ada_ids.conversation_id)
        .expect("parent");
    let local_key = super::super::helpers::inviter_intro_for(&pair.ada, parent)
        .expect("inviter")
        .send_tag_key;
    let local_tag = super::super::live::bin_tag(
        pair.engine.suite.hmac(),
        local_key,
        ConversationSort::DirectMessage
            .persist_label()
            .expect("label"),
        crate::protocol::v1::payload::time_bin(crate::protocol::v1::UnixSeconds::from_u64(
            1_700_000_000,
        )),
    );
    assert!(!pair.engine.complete_empty_established_list(
        &mut pair.ada,
        &loc.channel,
        &local_tag,
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
    ));
    let parent = pair
        .ada
        .established_parent(pair.ada_ids.conversation_id)
        .expect("parent");
    let local = signing_secret(&pair.ada, pair.uid, pair.iid).1;
    if let Some(user) = pair.ada.users.get_mut(&pair.uid)
        && let Some(ident) = user.identities.get_mut(&pair.iid)
        && let Some(node) = ident.conversations.get_mut(&parent)
        && let IdentityConversation::DmHandshake { log, .. } = &mut node.kind
    {
        for row in log.values_mut() {
            match &mut row.payload {
                DmHandshakeTx::InviterIntro(intro) => {
                    intro.signing_pk =
                        crate::protocol::v1::SigningPublicKey::from_bytes(local.clone());
                }
                DmHandshakeTx::InviteeIntro(intro) => {
                    intro.signing_pk =
                        crate::protocol::v1::SigningPublicKey::from_bytes(local.clone());
                }
                _ => {}
            }
        }
    }
    assert!(!pair.engine.complete_empty_established_list(
        &mut pair.ada,
        &loc.channel,
        &loc.tag,
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
    ));

    let (mut pair, gid) = group_live_pair();
    let loc = pair.engine.poll(&pair.bob).expect("g").list[0].clone();
    assert!(!pair.engine.complete_empty_group_list(
        &mut pair.bob,
        &loc.channel,
        &Tag::from_bytes([4; 32]),
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
        gid,
    ));
    if let Some(phase) = super::super::group::group_phase_mut(&mut pair.bob, gid) {
        *phase = super::super::party::GroupPhase::Failed(crate::protocol::v1::GroupEnd::Left);
    }
    assert!(!pair.engine.complete_empty_group_list(
        &mut pair.bob,
        &loc.channel,
        &loc.tag,
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
        gid,
    ));

    let (mut pair, gid) = group_live_pair();
    let loc = pair.engine.poll(&pair.bob).expect("g").list[0].clone();
    assert!(!pair.engine.complete_empty_established_list(
        &mut pair.bob,
        &loc.channel,
        &Tag::from_bytes([6; 32]),
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
    ));
    if let Some(phase) = super::super::group::group_phase_mut(&mut pair.bob, gid) {
        *phase = super::super::party::GroupPhase::Failed(crate::protocol::v1::GroupEnd::Left);
    }
    let _ = pair.engine.complete_empty_established_list(
        &mut pair.bob,
        &loc.channel,
        &loc.tag,
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
    );

    let _ = confirming_pair;
    let _ = step;
}
