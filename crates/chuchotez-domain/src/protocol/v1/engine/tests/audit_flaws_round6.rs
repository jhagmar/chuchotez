//! Proofs for protocol and engine flaws found in the sixth audit.

use super::support::{
    ack_all, established_pair, group_live_pair, ingest_durable, invitee_ready, signing_secret,
    unlock_tick,
};
use crate::protocol::Rng;
use crate::protocol::v1::payload::{TxGroupWrap, TxPayload};
use crate::protocol::v1::{
    AeadNonce, Conversation, ConversationRef, DeviceId, EngineError, GroupQuery, Handshake,
    HandshakeInvitee, HandshakeInviter, Json, Policy, SigningPublicKey, Tag,
};

fn reseal_fold(
    engine: &crate::protocol::v1::Engine,
    snapshot: &[u8],
    edit: impl FnOnce(&mut Json),
) -> Vec<u8> {
    let sealer = DeviceId::from_bytes(snapshot[..32].try_into().expect("s"));
    let key = engine.vault_key(b"chuchotez/1/fold", sealer).expect("k");
    let nonce = AeadNonce::from_bytes(snapshot[32..44].try_into().expect("n"));
    let packed = engine
        .suite
        .aead()
        .open(&key, &nonce, b"", &snapshot[44..])
        .expect("open");
    let canonical = engine
        .suite
        .compress()
        .decompress(&packed, crate::protocol::v1::PERSIST_MAX_UNCOMPRESSED)
        .expect("z");
    let mut json = engine.suite.canonical_json().decode(&canonical).expect("j");
    edit(&mut json);
    let canonical = engine.suite.canonical_json().encode(&json);
    let packed = engine.suite.compress().compress(&canonical);
    let ct = engine.suite.aead().seal(&key, &nonce, b"", &packed);
    let mut snap = snapshot[..44].to_vec();
    snap.extend_from_slice(&ct);
    snap
}

fn shrink_first_chat_sender(json: &mut Json, engine: &crate::protocol::v1::Engine) {
    fn walk(json: &mut Json, engine: &crate::protocol::v1::Engine, done: &mut bool) {
        if *done {
            return;
        }
        match json {
            Json::Object(members) => {
                for (k, v) in members.iter_mut() {
                    if k == "chat_senders"
                        && let Json::Array(rows) = v
                        && let Some(Json::Object(row)) = rows.first_mut()
                    {
                        for (rk, rv) in row.iter_mut() {
                            if rk == "actor_id" {
                                *rv = Json::String(engine.suite.b64u().encode(&[1u8]));
                                *done = true;
                                return;
                            }
                        }
                    }
                    walk(v, engine, done);
                }
            }
            Json::Array(items) => {
                for item in items {
                    walk(item, engine, done);
                }
            }
            _ => {}
        }
    }
    let mut done = false;
    walk(json, engine, &mut done);
    assert!(done, "snapshot carries a chat sender");
}

fn group_setup_until_advertise() -> (super::support::Pair, crate::protocol::v1::ConversationId) {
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
        .expect("acc")
        .state;
    let writes = pair.engine.poll(&pair.bob).expect("a").write_durable;
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    let roster = pair.engine.poll(&pair.ada).expect("r").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &roster);
    let advertise = pair.engine.poll(&pair.bob).expect("adv").write_durable;
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &advertise);
    (pair, gid)
}

fn wrap_count(
    state: &crate::protocol::v1::EngineState,
    gid: crate::protocol::v1::ConversationId,
) -> usize {
    state
        .bodies()
        .into_iter()
        .filter(|body| {
            matches!(body.payload, TxPayload::GroupWrap(_)) && body.conversation_id == gid
        })
        .count()
}

fn advertise_id(
    state: &crate::protocol::v1::EngineState,
    gid: crate::protocol::v1::ConversationId,
) -> Tag {
    state
        .body_pairs()
        .into_iter()
        .find(|(_, body)| {
            matches!(body.payload, TxPayload::Advertise { .. }) && body.conversation_id == gid
        })
        .map(|(id, _)| id)
        .expect("adv")
}

#[test]
fn group_wrap_waits_until_the_advertise_is_watermarked() {
    let (pair, gid) = group_setup_until_advertise();
    let adv_id = advertise_id(&pair.ada, gid);
    let watermarked = super::super::helpers::tx_watermarked(&pair.ada, adv_id);
    let wraps = wrap_count(&pair.ada, gid);
    assert!(
        wraps == 0 || watermarked,
        "TxGroupWrap posts only after the advertise tx is in the watermark"
    );
}

#[test]
fn group_wrap_sender_records_the_shared() {
    let (pair, gid) = group_live_pair();
    let wrap_id = pair
        .ada
        .body_pairs()
        .into_iter()
        .find(|(_, body)| {
            matches!(body.payload, TxPayload::GroupWrap(_)) && body.conversation_id == gid
        })
        .map(|(id, _)| id)
        .expect("wrap");
    let known = pair
        .ada
        .established(gid)
        .map(|c| {
            c.ratchet
                .known
                .iter()
                .any(|row| row.from_us && row.wrap_tx == wrap_id)
        })
        .unwrap_or(false);
    assert!(known, "the wrap sender records the shared as a sent wrap");
}

#[test]
fn group_wrap_ingest_refuses_from_that_disagrees_with_the_actor() {
    let (mut pair, gid) = group_setup_until_advertise();
    let wrap_writes = pair.engine.poll(&pair.ada).expect("w").write_durable;
    let _ = wrap_writes;
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let (_, ada_pk, _) = signing_secret(&pair.ada, pair.uid, pair.iid);
    let unused_before = pair
        .bob
        .established(gid)
        .map(|c| c.ratchet.unused.len())
        .unwrap_or(0);
    let wrap = pair
        .ada
        .bodies()
        .into_iter()
        .find_map(|body| match body.payload {
            TxPayload::GroupWrap(wrap) if body.conversation_id == gid => Some(wrap),
            _ => None,
        })
        .expect("wrap");
    let forged = TxPayload::GroupWrap(TxGroupWrap {
        to: wrap.to,
        from: SigningPublicKey::from_bytes(bob_pk.clone()),
        kem_ct: wrap.kem_ct,
        advertise_tx: wrap.advertise_tx,
    });
    pair.bob
        .insert_body(
            Tag::from_bytes([0xee; 32]),
            crate::protocol::v1::payload::DurableBody {
                conversation_id: gid,
                hlc: crate::protocol::v1::payload::Hlc {
                    wall_ms: 1,
                    counter: 0,
                },
                payload: forged.clone(),
            },
        )
        .expect("insert");
    pair.engine
        .on_group_payload(&mut pair.bob, &pair.rng, gid, &forged, Some(&ada_pk))
        .expect("ingest");
    let unused_after = pair
        .bob
        .established(gid)
        .map(|c| c.ratchet.unused.len())
        .unwrap_or(0);
    assert_eq!(
        unused_after, unused_before,
        "a wrap whose from disagrees with the packet actor is not applied"
    );
}

#[test]
fn group_wrap_known_tx_is_the_group_row() {
    let (pair, gid) = group_live_pair();
    let group_wrap = pair
        .bob
        .body_pairs()
        .into_iter()
        .find(|(_, body)| {
            matches!(body.payload, TxPayload::GroupWrap(_)) && body.conversation_id == gid
        })
        .map(|(id, _)| id)
        .expect("group wrap");
    let known = pair
        .bob
        .established(gid)
        .and_then(|c| c.ratchet.known.iter().find(|row| !row.from_us))
        .map(|row| row.wrap_tx);
    assert_eq!(
        known,
        Some(group_wrap),
        "KnownShared.wrap_tx is the group wrap tx"
    );
}

#[test]
fn group_query_member_name_follows_the_latest_dm_tx_name() {
    let (mut pair, gid) = group_live_pair();
    pair.bob = pair
        .engine
        .set_conversation_name(pair.bob, &pair.rng, pair.bob_ids, "Robert")
        .expect("name")
        .state;
    let writes = pair.engine.poll(&pair.bob).expect("n").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid)
        .expect("group")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            assert!(
                view.members.iter().any(|m| m.name.as_str() == "Robert"),
                "GroupMemberQuery.name is the member's current display name"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn established_ingest_prunes_a_cached_mk_once_the_tx_is_watermarked() {
    let mut pair = established_pair();
    pair.bob = pair
        .engine
        .send_text(pair.bob, &pair.rng, pair.bob_ids, "one", None)
        .expect("one")
        .state;
    let first = pair.engine.poll(&pair.bob).expect("p1").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.bob = pair
        .engine
        .send_text(pair.bob, &pair.rng, pair.bob_ids, "two", None)
        .expect("two")
        .state;
    let second = pair.engine.poll(&pair.bob).expect("p2").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &second);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &first);
    let ada_acks = pair.engine.poll(&pair.ada).expect("acks").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &ada_acks);
    let bob_acks = pair.engine.poll(&pair.bob).expect("backs").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &bob_acks);
    let cached = pair
        .ada
        .established(pair.ada_ids.conversation_id)
        .map(|c| c.skipped_mks.values().map(Vec::len).sum::<usize>())
        .unwrap_or(0);
    assert_eq!(
        cached, 0,
        "a cached skip-ahead mk is deleted when its tx is in the watermark"
    );
}

#[test]
fn apply_folded_refuses_a_one_byte_dm_chat_sender() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "hi", None)
        .expect("hi")
        .state;
    pair.ada.persist_log.clear();
    pair.ada.cover_last_acks();
    let folded = pair.engine.fold(pair.ada).expect("fold");
    let snap = reseal_fold(&pair.engine, &folded.snapshot, |json| {
        shrink_first_chat_sender(json, &pair.engine);
    });
    let err = pair.engine.apply_folded(&snap).unwrap_err();
    assert_eq!(err, EngineError::MalformedPersist);
}

#[test]
fn group_catch_up_opens_a_packet_posted_before_kick() {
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
        .expect("acc")
        .state;
    let writes = pair.engine.poll(&pair.bob).expect("a").write_durable;
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    let roster = pair.engine.poll(&pair.ada).expect("r").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &roster);
    pair.bob = pair
        .engine
        .send_text(
            pair.bob,
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: gid,
            },
            "before-kick",
            None,
        )
        .expect("text")
        .state;
    let held = pair.engine.poll(&pair.bob).expect("t").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    pair.ada = pair
        .engine
        .kick_group_member(
            pair.ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
            &bob_pk,
        )
        .expect("kick")
        .state;
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &held);
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid)
        .expect("group")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            assert!(
                view.messages.iter().any(|row| matches!(
                    &row.item,
                    crate::protocol::v1::ChatItem::Text(text) if text.body == "before-kick"
                )),
                "catch-up opens a group packet posted before the kick"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn roster_that_drops_a_member_rekeys_the_group() {
    let (mut pair, gid) = group_live_pair();
    let roster = pair
        .ada
        .bodies()
        .into_iter()
        .find_map(|body| match body.payload {
            TxPayload::GroupRoster(roster) if body.conversation_id == gid => Some(roster),
            _ => None,
        })
        .expect("roster");
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let mut dropped = roster.clone();
    dropped.epoch = roster.epoch.saturating_add(1);
    dropped
        .members
        .retain(|member| member.signing_pk.as_bytes() != bob_pk.as_slice());
    let (_, _, ada_sk) = signing_secret(&pair.ada, pair.uid, pair.iid);
    let body_bytes = {
        let mut unsigned = dropped.clone();
        unsigned.sig = vec![0; unsigned.sig.len()];
        let json = crate::protocol::v1::codec::payload_to_json(
            pair.engine.suite.b64u(),
            &TxPayload::GroupRoster(unsigned),
        );
        pair.engine.suite.canonical_json().encode(&json)
    };
    dropped.sig = pair
        .engine
        .suite
        .sign()
        .sign(Policy::Classic, &ada_sk, &body_bytes, &pair.rng.random32())
        .expect("sig");
    let before = pair.ada.established_secret(gid).expect("secret");
    pair.engine
        .apply_group_payload(&mut pair.ada, gid, &TxPayload::GroupRoster(dropped))
        .expect("roster");
    let after = pair.ada.established_secret(gid).expect("live");
    assert_ne!(
        after, before,
        "a roster that drops a member rekeys the group secret"
    );
}

fn folded_user() -> (
    crate::protocol::v1::Engine,
    crate::protocol::v1::fixtures::CounterRng,
    Vec<u8>,
) {
    let (engine, rng, state) = unlock_tick();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let folded = engine.fold(created.state).expect("fold");
    (engine, rng, folded.snapshot)
}

#[test]
fn apply_folded_refuses_fold_seq_u64_max() {
    let (engine, _, snapshot) = folded_user();
    let snap = reseal_fold(&engine, &snapshot, |json| {
        let Json::Object(members) = json else {
            panic!("snap");
        };
        if let Some((_, v)) = members.iter_mut().find(|(k, _)| k == "fold_seq") {
            *v = Json::Number(u64::MAX);
        }
    });
    assert_eq!(
        engine.apply_folded(&snap).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn apply_folded_refuses_persist_log_seq_u64_max() {
    let (engine, _, snapshot) = folded_user();
    let snap = reseal_fold(&engine, &snapshot, |json| {
        let Json::Object(members) = json else {
            panic!("snap");
        };
        if let Some((_, Json::Array(items))) = members.iter_mut().find(|(k, _)| k == "persist_log")
            && let Some(Json::Object(row)) = items.first_mut()
            && let Some((_, seq)) = row.iter_mut().find(|(k, _)| k == "seq")
        {
            *seq = Json::Number(u64::MAX);
        }
    });
    assert_eq!(
        engine.apply_folded(&snap).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn apply_folded_refuses_a_duplicate_persist_log_seq() {
    let (engine, _, snapshot) = folded_user();
    let snap = reseal_fold(&engine, &snapshot, |json| {
        let Json::Object(members) = json else {
            panic!("snap");
        };
        if let Some((_, Json::Array(items))) = members.iter_mut().find(|(k, _)| k == "persist_log")
            && let Some(first) = items.first().cloned()
        {
            items.push(first);
        }
    });
    assert_eq!(
        engine.apply_folded(&snap).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn apply_folded_refuses_a_missing_snapshot_type() {
    let (engine, _, snapshot) = folded_user();
    let snap = reseal_fold(&engine, &snapshot, |json| {
        let Json::Object(members) = json else {
            panic!("snap");
        };
        members.retain(|(k, _)| k != "type");
    });
    assert_eq!(
        engine.apply_folded(&snap).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn apply_folded_refuses_a_wrong_snapshot_type() {
    let (engine, _, snapshot) = folded_user();
    let snap = reseal_fold(&engine, &snapshot, |json| {
        let Json::Object(members) = json else {
            panic!("snap");
        };
        if let Some((_, v)) = members.iter_mut().find(|(k, _)| k == "type") {
            *v = Json::String("v1-durable-body".into());
        }
    });
    assert_eq!(
        engine.apply_folded(&snap).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn apply_folded_refuses_an_engine_tx_with_a_foreign_conversation_id() {
    let (engine, _, snapshot) = folded_user();
    let snap = reseal_fold(&engine, &snapshot, |json| {
        let Json::Object(members) = json else {
            panic!("snap");
        };
        let Some((_, Json::Array(txs))) = members.iter_mut().find(|(k, _)| k == "txs") else {
            panic!("txs");
        };
        for tx in txs {
            let Json::Object(row) = tx else {
                continue;
            };
            let Some((_, body)) = row.iter_mut().find(|(k, _)| k == "body") else {
                continue;
            };
            let Json::Object(bm) = body else {
                continue;
            };
            if let Some((_, cid)) = bm.iter_mut().find(|(k, _)| k == "conversation_id") {
                *cid = Json::String(engine.suite.b64u().encode(&[9u8; 32]));
            }
        }
    });
    assert_eq!(
        engine.apply_folded(&snap).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn apply_folded_refuses_an_unused_advertise_key_of_the_wrong_length() {
    let mut pair = established_pair();
    pair.ada.persist_log.clear();
    pair.ada.cover_last_acks();
    {
        let chains = pair
            .ada
            .established_mut(pair.ada_ids.conversation_id)
            .expect("row");
        chains.ratchet.unused.push(super::super::chains::UnusedSk {
            tx_id: Tag::from_bytes([7; 32]),
            pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1]),
            sk: vec![2],
        });
    }
    let folded = pair.engine.fold(pair.ada).expect("fold");
    assert_eq!(
        pair.engine.apply_folded(&folded.snapshot).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn fold_refuses_a_state_without_device_keys() {
    let mut engine = crate::protocol::v1::fixtures::test_engine();
    let rng = crate::protocol::v1::fixtures::CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            crate::protocol::v1::EngineState::new(),
            &rng,
            Policy::Classic,
            &crate::protocol::v1::UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let mut bare = crate::protocol::v1::EngineState::new();
    bare.ticked = wrapped.state.ticked;
    assert_eq!(
        engine.fold(bare).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn invitee_relisting_own_intro_is_a_duplicate_merge() {
    let (mut engine, rng, invitee, writes, _) = invitee_ready();
    let notice_bodies: Vec<Vec<u8>> = writes.iter().map(|w| w.2.clone()).collect();
    let minted = engine
        .ingest_list(
            invitee,
            &rng,
            writes[0].0.clone(),
            writes[0].1,
            &notice_bodies,
        )
        .expect("notice");
    let intro_writes: Vec<_> = engine
        .poll(&minted.state)
        .expect("poll")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let mut snapshot = notice_bodies;
    snapshot.extend(intro_writes.iter().map(|w| w.2.clone()));
    let again = engine
        .ingest_list(
            minted.state,
            &rng,
            writes[0].0.clone(),
            writes[0].1,
            &snapshot,
        )
        .expect("relist");
    let uid = *again.state.users.keys().next().expect("uid");
    let iid = *again
        .state
        .users
        .get(&uid)
        .expect("user")
        .identities
        .keys()
        .next()
        .expect("iid");
    let cid = engine
        .list_conversations(&again.state, uid, iid)
        .expect("list")
        .into_iter()
        .find(|row| matches!(row.conversation, Conversation::HandshakeDm(_)))
        .expect("hs")
        .conversation_id;
    match engine
        .get_conversation(&again.state, uid, iid, cid)
        .expect("row")
    {
        Conversation::HandshakeDm(Handshake::Invitee(
            HandshakeInvitee::IntroductionMinted { .. } | HandshakeInvitee::IntroductionSent { .. },
        )) => {}
        other => panic!("relisting the invitee intro must stay a duplicate merge, got {other:?}"),
    }
}

#[test]
fn inviter_stops_unacked_notice_writes_when_invitee_intro_arrives_first() {
    let (mut engine, rng, state) = unlock_tick();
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
    let ie_tick = engine
        .tick(crate::protocol::v1::EngineState::new(), 1_700_000_000)
        .expect("it")
        .state;
    let (ie_user, ie_uid) = engine.create_user(ie_tick, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let (received, _) = engine
        .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket_s)
        .expect("recv");
    let minted = engine
        .ingest_list(
            received.state,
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
    let ingested = engine
        .ingest_list(
            invited.state,
            &rng,
            intro_writes[0].0.clone(),
            intro_writes[0].1,
            &intro_writes.iter().map(|w| w.2.clone()).collect::<Vec<_>>(),
        )
        .expect("intro-before-ack");
    let ticket = ingested.state.ticket(cid).expect("ticket");
    let notice_tag = super::super::helpers::invite_tag(
        engine.suite.hmac(),
        ticket.secret.as_bytes(),
        crate::protocol::v1::payload::time_bin(crate::protocol::v1::UnixSeconds::from_u64(
            1_700_000_000,
        )),
    );
    let writes = engine.poll(&ingested.state).expect("poll").write_durable;
    assert!(
        writes.iter().all(|w| w.tag != notice_tag),
        "notice writes stop after the first valid invitee intro"
    );
}

#[test]
fn inviter_relisting_invitee_intro_is_a_duplicate_merge() {
    let (mut engine, rng, state) = unlock_tick();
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
    let ie_tick = engine
        .tick(crate::protocol::v1::EngineState::new(), 1_700_000_000)
        .expect("it")
        .state;
    let (ie_user, ie_uid) = engine.create_user(ie_tick, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let (received, _) = engine
        .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket_s)
        .expect("recv");
    let minted = engine
        .ingest_list(
            received.state,
            &rng,
            notice_writes[0].0.clone(),
            notice_writes[0].1,
            &notice_writes
                .iter()
                .map(|w| w.2.clone())
                .collect::<Vec<_>>(),
        )
        .expect("ing");
    let intro_bodies: Vec<Vec<u8>> = engine
        .poll(&minted.state)
        .expect("ip")
        .write_durable
        .into_iter()
        .map(|w| w.body)
        .collect();
    let first = engine
        .ingest_list(
            inviter,
            &rng,
            notice_writes[0].0.clone(),
            notice_writes[0].1,
            &intro_bodies,
        )
        .expect("intro");
    let again = engine
        .ingest_list(
            first.state,
            &rng,
            notice_writes[0].0.clone(),
            notice_writes[0].1,
            &intro_bodies,
        )
        .expect("relist");
    match engine
        .get_conversation(&again.state, uid, iid, cid)
        .expect("row")
    {
        Conversation::HandshakeDm(Handshake::Inviter(
            HandshakeInviter::IntroductionMinted { .. } | HandshakeInviter::Confirming { .. },
        )) => {}
        other => panic!("relisting the invitee intro must stay a duplicate merge, got {other:?}"),
    }
}
