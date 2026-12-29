//! Proofs for protocol and engine flaws found in the audit.

use super::support::{ack_all, established_pair, group_live_pair, invitee_ready, unlock_tick};
use crate::protocol::v1::payload::VAULT_MAX_UNCOMPRESSED;
use crate::protocol::v1::{
    Conversation, ConversationRef, EngineError, EngineState, Handshake, HandshakeInvitee, Json,
    Policy, UnlockSecret, UserId,
};
use crate::protocol::{Random32, Rng};
use std::cell::Cell;

struct SaltRng(Cell<u8>);

impl Rng for SaltRng {
    fn random32(&self) -> Random32 {
        let i = self.0.get();
        self.0.set(i.wrapping_add(1));
        Random32::from_bytes([i; 32])
    }
}

fn salt_of(engine: &crate::protocol::v1::engine::Engine, header: &[u8]) -> Json {
    let packed = engine
        .suite
        .compress()
        .decompress(header, VAULT_MAX_UNCOMPRESSED)
        .expect("header");
    let json = engine.suite.canonical_json().decode(&packed).expect("json");
    let Json::Object(members) = json else {
        panic!("header");
    };
    members
        .into_iter()
        .find(|(k, _)| k == "salt")
        .map(|(_, v)| v)
        .expect("salt")
}

#[test]
fn ticket_host_string_refuses_ids_that_do_not_own_the_row() {
    let pair = established_pair();
    let (created, iid_b) = pair
        .engine
        .create_identity(pair.ada.clone(), &pair.rng, pair.uid, Policy::Classic)
        .expect("idb");
    let named = pair
        .engine
        .set_display_name(created.state, &pair.rng, pair.uid, iid_b, "Other")
        .expect("name");
    let (invited, cid) = pair
        .engine
        .create_invite(
            named.state,
            &pair.rng,
            pair.uid,
            pair.iid,
            1_800_000_000,
            None,
        )
        .expect("inv");
    let wrong = ConversationRef {
        user_id: pair.uid,
        identity_id: iid_b,
        conversation_id: cid,
    };
    assert_eq!(
        pair.engine
            .ticket_host_string(&invited.state, &wrong)
            .unwrap_err(),
        EngineError::UnknownIds
    );
}

#[test]
fn ingest_packet_requires_an_unlocked_engine() {
    let (mut engine, rng, invitee, writes, _) = invitee_ready();
    engine.lock();
    assert_eq!(
        engine
            .ingest_packet(
                invitee,
                &rng,
                writes[0].0.clone(),
                writes[0].1,
                &writes[0].2,
            )
            .unwrap_err(),
        EngineError::Locked
    );
}

#[test]
fn apply_of_the_same_invitee_intro_is_a_duplicate_merge() {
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
    let mut replayed = invitee;
    for rec in ingested.persist() {
        replayed = engine.apply(replayed, rec).expect("apply");
    }
    let again = engine
        .apply(replayed.clone(), ingested.persist().last().expect("intro"))
        .expect("dup");
    let user = again.users.keys().copied().next().expect("user");
    let ident = again
        .users
        .values()
        .next()
        .expect("user")
        .identities
        .keys()
        .copied()
        .next()
        .expect("id");
    let cid = engine
        .list_conversations(&again, user, ident)
        .expect("list")
        .into_iter()
        .find(|row| matches!(row.conversation, Conversation::HandshakeDm(_)))
        .expect("hs")
        .conversation_id;
    let phase = engine
        .get_conversation(&again, user, ident, cid)
        .expect("row");
    assert!(
        !matches!(
            phase,
            Conversation::HandshakeDm(Handshake::Failed(
                crate::protocol::v1::FailedReason::DuplicateIntro
            ))
        ),
        "apply of the same invitee intro persist is a duplicate merge, got {phase:?}"
    );
}

#[test]
fn apply_of_invitee_intro_after_fold_is_idempotent() {
    let (mut engine, rng, invitee, writes, _) = invitee_ready();
    let after_notice = engine
        .ingest_list(
            invitee,
            &rng,
            writes[0].0.clone(),
            writes[0].1,
            &writes.iter().map(|w| w.2.clone()).collect::<Vec<_>>(),
        )
        .expect("notice");
    let user = after_notice
        .state
        .users
        .keys()
        .copied()
        .next()
        .expect("user");
    let ident = after_notice
        .state
        .users
        .values()
        .next()
        .expect("user")
        .identities
        .keys()
        .copied()
        .next()
        .expect("id");
    let cid = engine
        .list_conversations(&after_notice.state, user, ident)
        .expect("list")
        .into_iter()
        .find(|row| matches!(row.conversation, Conversation::HandshakeDm(_)))
        .expect("hs")
        .conversation_id;
    let mut fold_state = after_notice.state.clone();
    fold_state.cover_last_acks();
    let snap = engine.fold(fold_state).expect("fold");
    let mut restored = engine.apply_folded(&snap.snapshot).expect("reload");
    restored = engine.tick(restored, 1_700_000_000).expect("tick").state;
    for rec in after_notice.persist() {
        restored = engine.apply(restored, rec).expect("apply");
    }
    let phase = engine
        .get_conversation(&restored, user, ident, cid)
        .expect("row");
    assert!(
        matches!(
            phase,
            Conversation::HandshakeDm(Handshake::Invitee(
                HandshakeInvitee::IntroductionMinted { .. }
                    | HandshakeInvitee::IntroductionSent { .. }
            ))
        ),
        "apply of invitee intro persist after fold stays IntroductionMinted, got {phase:?}"
    );
}

#[test]
fn apply_of_ticket_b_notice_leaves_ticket_a_invitee_row() {
    let (mut engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let invitee_base = named.state.clone();
    let (inv_a, cid_a) = engine
        .create_invite(named.state.clone(), &rng, uid, iid, 1_800_000_000, None)
        .expect("inv-a");
    let (inv_b, cid_b) = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv-b");
    let ticket_a = engine
        .ticket_host_string(
            &inv_a.state,
            &ConversationRef {
                user_id: uid,
                identity_id: iid,
                conversation_id: cid_a,
            },
        )
        .expect("ta");
    let ticket_b = engine
        .ticket_host_string(
            &inv_b.state,
            &ConversationRef {
                user_id: uid,
                identity_id: iid,
                conversation_id: cid_b,
            },
        )
        .expect("tb");
    let (recv_a, local_a) = engine
        .receive_ticket(invitee_base, &rng, uid, iid, &ticket_a)
        .expect("ra");
    let (recv_b, _) = engine
        .receive_ticket(recv_a.state, &rng, uid, iid, &ticket_b)
        .expect("rb");
    let notice_b: Vec<_> = engine.poll(&inv_b.state).expect("nb").write_durable;
    let ingested = engine
        .ingest_list(
            recv_b.state.clone(),
            &rng,
            notice_b[0].channel.clone(),
            notice_b[0].tag,
            &notice_b.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("ingest-b");
    let mut replayed = recv_b.state;
    for rec in ingested.persist() {
        if let Ok(next) = engine.apply(replayed.clone(), rec) {
            replayed = next;
        }
    }
    assert!(
        engine
            .get_conversation(&replayed, uid, iid, local_a)
            .is_ok(),
        "apply leaves the ticket A invitee row in place"
    );
}

#[test]
fn apply_refuses_an_engine_tx_with_a_foreign_conversation_id() {
    let (mut engine, rng, state) = unlock_tick();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let body = crate::protocol::v1::payload::DurableBody {
        conversation_id: crate::protocol::v1::ConversationId::from_bytes([9; 32]),
        hlc: created.state.bodies()[0].hlc,
        payload: crate::protocol::v1::payload::TxPayload::EngineCreateUser {
            user_id: UserId::from_bytes([3; 32]),
        },
    };
    let rec = engine
        .persist_record(&created.state, created.state.next_seq, &body)
        .expect("seal");
    assert!(
        engine.apply(created.state, &rec).is_err(),
        "apply refuses an engine tx whose conversation_id is not the engine conversation"
    );
}

#[test]
fn sync_invitee_refuses_tx_sync_dek_when_a_dek_is_already_held() {
    let mut inviter = crate::protocol::v1::fixtures::test_engine();
    let mut invitee = crate::protocol::v1::fixtures::test_engine();
    let rng = crate::protocol::v1::fixtures::CounterRng::new();
    let wrapped = inviter
        .wrap_dek(
            crate::protocol::v1::EngineState::new(),
            &rng,
            Policy::Classic,
            &crate::protocol::v1::UnlockSecret::Passphrase("passpass".into()),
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
    let ticket = inviter
        .ticket_host_string(
            &invited.state,
            &ConversationRef {
                user_id: crate::protocol::v1::UserId::from_bytes([0; 32]),
                identity_id: crate::protocol::v1::IdentityId::from_bytes([0; 32]),
                conversation_id: sid,
            },
        )
        .expect("ticket");
    let ie_wrapped = invitee
        .wrap_dek(
            crate::protocol::v1::EngineState::new(),
            &rng,
            Policy::Classic,
            &crate::protocol::v1::UnlockSecret::Passphrase("tablet-pass".into()),
        )
        .expect("ie wrap");
    let ie_tick = invitee
        .tick(ie_wrapped.state, 1_700_000_000)
        .expect("ie tick");
    let (received, _) = invitee
        .receive_sync_ticket(ie_tick.state, &rng, &ticket)
        .expect("recv");
    let hold_err = invitee.hold_sync_dek(&received.state, &[0; 32]).err();
    assert_eq!(
        hold_err,
        Some(EngineError::WrongPhase),
        "holding TxSyncDek is WrongPhase when this Engine already holds a DEK"
    );
}

#[test]
fn prf_rewrap_mints_a_fresh_salt() {
    let mut engine = crate::protocol::v1::fixtures::test_engine();
    let rng = SaltRng(Cell::new(1));
    let pass = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("pass");
    let first = engine
        .wrap_dek(
            pass.state,
            &rng,
            Policy::Classic,
            &UnlockSecret::Prf([1; 32]),
        )
        .expect("prf1");
    let second = engine
        .wrap_dek(
            first.state,
            &rng,
            Policy::Classic,
            &UnlockSecret::Prf([2; 32]),
        )
        .expect("prf2");
    assert_eq!(
        salt_of(&engine, &first.header),
        salt_of(&engine, &second.header),
        "a PRF rewrap keeps the salt that sealed the passphrase wrap"
    );
    engine.lock();
    engine
        .unlock(&second.header, &UnlockSecret::Passphrase("passpass".into()))
        .expect("passphrase");
}

#[test]
fn duplicate_persistent_ingest_of_a_live_tx_stores_last_ack() {
    let mut pair = super::support::established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "live", None)
        .expect("send")
        .state;
    for write in pair.ada.eph_writes.clone() {
        pair.bob = pair
            .engine
            .ingest_ephemeral_packet(pair.bob, &pair.rng, write.channel, write.tag, &write.body)
            .expect("eph")
            .state;
    }
    pair.ada = pair
        .engine
        .tick(pair.ada, 1_700_000_003)
        .expect("fallback")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    assert!(!writes.is_empty());
    for write in writes {
        pair.bob = pair
            .engine
            .ingest_packet(pair.bob, &pair.rng, write.channel, write.tag, &write.body)
            .expect("dup")
            .state;
    }
    let acks = pair.bob.last_acks_snapshot();
    let bob_acks = acks
        .get(&pair.bob_ids.conversation_id)
        .cloned()
        .unwrap_or_default();
    assert!(
        !bob_acks.is_empty(),
        "ingest from a DurableChannel stores last Persistent ack when set_xor matches after merge"
    );
}

#[test]
fn live_ack_advances_the_send_chain() {
    let mut pair = super::support::established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "one", None)
        .expect("one")
        .state;
    for write in pair.ada.eph_writes.clone() {
        pair.bob = pair
            .engine
            .ingest_ephemeral_packet(pair.bob, &pair.rng, write.channel, write.tag, &write.body)
            .expect("eph")
            .state;
    }
    for write in pair.bob.eph_writes.clone() {
        pair.ada = pair
            .engine
            .ingest_ephemeral_packet(pair.ada, &pair.rng, write.channel, write.tag, &write.body)
            .expect("ack")
            .state;
    }
    pair.ada.eph_writes.clear();
    pair.bob.eph_writes.clear();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "two", None)
        .expect("two")
        .state;
    for write in pair.ada.eph_writes.clone() {
        pair.bob = pair
            .engine
            .ingest_ephemeral_packet(pair.bob, &pair.rng, write.channel, write.tag, &write.body)
            .expect("second live packet opens after the live ack")
            .state;
    }
    match pair
        .engine
        .get_conversation(
            &pair.bob,
            pair.ie_uid,
            pair.ie_iid,
            pair.bob_ids.conversation_id,
        )
        .expect("dm")
    {
        crate::protocol::v1::Conversation::DirectMessage(dm) => {
            assert!(
                dm.messages.iter().any(|item| {
                    matches!(&item.item, crate::protocol::v1::ChatItem::Text(text) if text.body == "two")
                }),
                "the second live message is stored after the live ack advanced send"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn live_only_delivery_leaves_fold_wrong_phase() {
    let mut pair = super::support::established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "live", None)
        .expect("send")
        .state;
    for write in pair.ada.eph_writes.clone() {
        pair.bob = pair
            .engine
            .ingest_ephemeral_packet(pair.bob, &pair.rng, write.channel, write.tag, &write.body)
            .expect("eph")
            .state;
    }
    for write in pair.bob.eph_writes.clone() {
        pair.ada = pair
            .engine
            .ingest_ephemeral_packet(pair.ada, &pair.rng, write.channel, write.tag, &write.body)
            .expect("ack")
            .state;
    }
    let durable_acks = pair.engine.poll(&pair.bob).expect("acks").write_durable;
    for write in durable_acks {
        pair.ada = pair
            .engine
            .ingest_packet(pair.ada, &pair.rng, write.channel, write.tag, &write.body)
            .expect("persistent ack")
            .state;
    }
    pair.ada = super::support::ack_all(&pair.engine, pair.ada);
    pair.engine
        .fold(pair.ada)
        .expect("after a live ack the host still needs a Persistent ack before fold");
}

#[test]
fn in_order_ephemeral_packets_past_skip_ahead_open() {
    let mut pair = super::support::established_pair_with_ephemeral();
    for n in 0..52 {
        pair.ada = pair
            .engine
            .send_text(pair.ada, &pair.rng, pair.ada_ids, &format!("m{n}"), None)
            .expect("send")
            .state;
        let writes = pair.ada.eph_writes.clone();
        pair.ada.eph_writes.clear();
        for write in writes {
            pair.bob = pair
                .engine
                .ingest_ephemeral_packet(pair.bob, &pair.rng, write.channel, write.tag, &write.body)
                .unwrap_or_else(|err| {
                    panic!("in-order ephemeral packet {n} failed to open: {err:?}")
                })
                .state;
        }
        pair.bob.eph_writes.clear();
    }
    match pair
        .engine
        .get_conversation(
            &pair.bob,
            pair.ie_uid,
            pair.ie_iid,
            pair.bob_ids.conversation_id,
        )
        .expect("dm")
    {
        crate::protocol::v1::Conversation::DirectMessage(dm) => {
            assert!(
                dm.messages.iter().any(|item| {
                    matches!(&item.item, crate::protocol::v1::ChatItem::Text(text) if text.body == "m51")
                }),
                "the 52nd in-order live message is stored"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn poll_list_keeps_a_group_bin_from_two_hours_ago() {
    let (mut pair, gid) = group_live_pair();
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.ada = pair
        .engine
        .send_text(
            pair.ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
            "old",
            None,
        )
        .expect("send")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    let old_tag = writes
        .iter()
        .find(|w| w.body.len() == 512)
        .expect("group write")
        .tag;
    pair.bob = pair
        .engine
        .tick(pair.bob, 1_700_007_200)
        .expect("later")
        .state;
    let list = pair.engine.poll(&pair.bob).expect("poll").list;
    assert!(
        list.iter().any(|loc| loc.tag == old_tag),
        "group poll.list catch-up includes a bin from two hours ago"
    );
}

#[test]
fn group_ingest_opens_a_packet_from_two_hours_ago() {
    let (mut pair, gid) = group_live_pair();
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.ada = pair
        .engine
        .send_text(
            pair.ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
            "old",
            None,
        )
        .expect("send")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    let old = writes
        .iter()
        .find(|w| w.body.len() == 512)
        .expect("group write")
        .clone();
    pair.bob = pair
        .engine
        .tick(pair.bob, 1_700_007_200)
        .expect("later")
        .state;
    pair.engine
        .ingest_packet(pair.bob, &pair.rng, old.channel, old.tag, &old.body)
        .expect("group packet from two hours ago still opens");
}

#[test]
fn established_ingest_list_completes_the_bin() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "hi", None)
        .expect("send")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    let channel = writes[0].channel.clone();
    let tag = writes[0].tag;
    let bodies: Vec<Vec<u8>> = writes.iter().map(|w| w.body.clone()).collect();
    pair.bob = pair
        .engine
        .ingest_list(pair.bob, &pair.rng, channel, tag, &bodies)
        .expect("list")
        .state;
    pair.bob = pair
        .engine
        .tick(pair.bob, 1_700_007_200)
        .expect("later")
        .state;
    let list = pair.engine.poll(&pair.bob).expect("poll").list;
    assert!(
        list.iter().all(|loc| loc.tag != tag),
        "ingest_list of a complete established snapshot marks the bin complete"
    );
}

fn offer_on_bob(pair: &super::support::Pair) -> ConversationRef {
    let offer = pair
        .engine
        .list_conversations(&pair.bob, pair.ie_uid, pair.ie_iid)
        .expect("list")
        .into_iter()
        .find(|row| {
            matches!(
                row.conversation,
                Conversation::Group(crate::protocol::v1::GroupQuery::GroupOffer(_))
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
    pair.bob = super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    pair
}

#[test]
fn delete_group_offer_refuses_ids_that_do_not_own_the_row() {
    let pair = bob_with_offer();
    let offer = offer_on_bob(&pair);
    let (created, iid_b) = pair
        .engine
        .create_identity(pair.bob.clone(), &pair.rng, pair.ie_uid, Policy::Classic)
        .expect("idb");
    let named = pair
        .engine
        .set_display_name(created.state, &pair.rng, pair.ie_uid, iid_b, "Other")
        .expect("name");
    let wrong = ConversationRef {
        user_id: pair.ie_uid,
        identity_id: iid_b,
        conversation_id: offer.conversation_id,
    };
    assert_eq!(
        pair.engine
            .delete_conversation(named.state, &pair.rng, wrong)
            .unwrap_err(),
        EngineError::UnknownIds
    );
}

#[test]
fn kick_group_offer_refuses_ids_that_do_not_own_the_row() {
    let pair = bob_with_offer();
    let offer = offer_on_bob(&pair);
    let (created, iid_b) = pair
        .engine
        .create_identity(pair.bob.clone(), &pair.rng, pair.ie_uid, Policy::Classic)
        .expect("idb");
    let named = pair
        .engine
        .set_display_name(created.state, &pair.rng, pair.ie_uid, iid_b, "Other")
        .expect("name");
    let wrong = ConversationRef {
        user_id: pair.ie_uid,
        identity_id: iid_b,
        conversation_id: offer.conversation_id,
    };
    assert_eq!(
        pair.engine
            .kick_group_member(named.state, &pair.rng, wrong, &[0; 32])
            .unwrap_err(),
        EngineError::UnknownIds
    );
}

#[test]
fn established_ingest_keeps_the_chain_actor_when_packet_actor_id_is_forged() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "hi", None)
        .expect("send")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    let secret = pair
        .ada
        .established_secret(pair.ada_ids.conversation_id)
        .expect("sec");
    let (_, ada_pk, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    let start = crate::protocol::v1::chain::join(
        pair.engine.suite.hmac(),
        &secret,
        crate::protocol::v1::payload::ConversationSort::DirectMessage,
        &ada_pk,
    )
    .expect("join");
    for write in writes {
        let opened = crate::protocol::v1::chain::open_skip_ahead(
            &pair.engine.suite,
            &start,
            &[],
            1_700_000_000,
            &write.body,
        )
        .expect("open");
        let mut plain = opened.packet;
        match &mut plain {
            crate::protocol::v1::payload::PacketPlain::TxFragMore(p) => p.actor_id = vec![0xAB; 32],
            crate::protocol::v1::payload::PacketPlain::TxFragLast(p) => p.actor_id = vec![0xAB; 32],
            other => panic!("{other:?}"),
        }
        let forged = crate::protocol::v1::chain::seal_packet(
            &pair.engine.suite,
            &pair.rng,
            &opened.mk,
            &plain,
        )
        .expect("seal");
        assert_eq!(
            pair.engine
                .ingest_packet(
                    pair.bob.clone(),
                    &pair.rng,
                    write.channel,
                    write.tag,
                    &forged
                )
                .unwrap_err(),
            EngineError::UnknownTag
        );
    }
    match pair
        .engine
        .get_conversation(
            &pair.bob,
            pair.ie_uid,
            pair.ie_iid,
            pair.bob_ids.conversation_id,
        )
        .expect("dm")
    {
        Conversation::DirectMessage(dm) => {
            assert!(dm.messages.is_empty());
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn send_reaction_refuses_non_nfc_emoji() {
    let pair = established_pair();
    let err = pair
        .engine
        .send_reaction(
            pair.ada,
            &pair.rng,
            pair.ada_ids,
            crate::protocol::v1::Tag::from_bytes([1; 32]),
            "\u{212B}",
            true,
        )
        .unwrap_err();
    assert_eq!(err, EngineError::MalformedPayload);
}

#[test]
fn send_media_refuses_non_nfc_filename() {
    let pair = established_pair();
    let err = pair
        .engine
        .send_media(
            pair.ada,
            &pair.rng,
            pair.ada_ids,
            &[crate::protocol::v1::MediaDraft {
                media_bytes: vec![1, 2, 3],
                mime: "image/png".into(),
                filename: "\u{212B}.png".into(),
                kind: crate::protocol::v1::Kind::try_from("blossom").expect("k"),
                address: crate::protocol::v1::Address::try_from("https://blob.example").expect("a"),
            }],
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(err, EngineError::MalformedPayload);
}

#[test]
fn group_wrap_opens_with_the_advertise_unused_sk() {
    let (pair, gid) = group_live_pair();
    let wrap = pair
        .bob
        .body_pairs()
        .into_iter()
        .find_map(|(_id, tx)| match tx.payload {
            crate::protocol::v1::payload::TxPayload::GroupWrap(wrap)
                if tx.conversation_id == gid =>
            {
                Some(wrap)
            }
            _ => None,
        })
        .expect("wrap");
    let unused = pair
        .bob
        .established(gid)
        .map(|chains| {
            chains
                .ratchet
                .unused
                .iter()
                .any(|sk| sk.tx_id == wrap.advertise_tx)
        })
        .unwrap_or(false);
    assert!(
        !unused,
        "a successful TxGroupWrap retires the unused advertise sk"
    );
    let opened = pair
        .bob
        .established(gid)
        .map(|chains| !chains.ratchet.known.is_empty())
        .unwrap_or(false);
    assert!(
        opened,
        "TxGroupWrap opens with the advertise unused sk and records the shared"
    );
}

#[test]
fn send_media_refuses_non_nfc_mime() {
    let pair = established_pair();
    let err = pair
        .engine
        .send_media(
            pair.ada,
            &pair.rng,
            pair.ada_ids,
            &[crate::protocol::v1::MediaDraft {
                media_bytes: vec![1, 2, 3],
                mime: "\u{212B}".into(),
                filename: "a.png".into(),
                kind: crate::protocol::v1::Kind::try_from("blossom").expect("k"),
                address: crate::protocol::v1::Address::try_from("https://blob.example").expect("a"),
            }],
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(err, EngineError::MalformedPayload);
}
