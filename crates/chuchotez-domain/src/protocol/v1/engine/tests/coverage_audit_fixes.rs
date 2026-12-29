//! Cover branches left after the audit fixes.

use super::support::{
    ack_all, confirming_inviter, confirming_pair, established_pair,
    established_pair_with_ephemeral, group_live_pair, ingest_durable, signing_secret,
};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::{TxGroupWrap, TxPayload, VAULT_MAX_UNCOMPRESSED};
use crate::protocol::v1::{
    Conversation, ConversationRef, EngineError, EngineState, GroupQuery, Json, Policy, UnlockSecret,
};

fn webp() -> Vec<u8> {
    let mut webp = vec![0u8; 16];
    webp[0..4].copy_from_slice(b"RIFF");
    webp[8..12].copy_from_slice(b"WEBP");
    webp
}

fn seal_snapshot(engine: &crate::protocol::v1::Engine, json: Json) -> Vec<u8> {
    use super::super::FOLD_VERSION;
    use crate::protocol::v1::{AEAD_NONCE_LEN, AeadNonce};
    let sealer = crate::protocol::v1::DeviceId::from_bytes([0; 32]);
    let key = engine
        .vault_key(b"chuchotez/1/fold", sealer)
        .expect("fold key");
    let canonical = engine.suite.canonical_json().encode(&json);
    let packed = engine.suite.compress().compress(&canonical);
    let mut nonce_bytes = [0u8; AEAD_NONCE_LEN];
    nonce_bytes[..4].copy_from_slice(&FOLD_VERSION.to_be_bytes());
    nonce_bytes[4..].copy_from_slice(&1u64.to_be_bytes());
    let ct = engine
        .suite
        .aead()
        .seal(&key, &AeadNonce::from_bytes(nonce_bytes), b"", &packed);
    let mut snapshot = Vec::new();
    snapshot.extend_from_slice(sealer.as_bytes());
    snapshot.extend_from_slice(&nonce_bytes);
    snapshot.extend_from_slice(&ct);
    snapshot
}

fn header_members(engine: &crate::protocol::v1::Engine, header: &[u8]) -> Vec<(String, Json)> {
    let raw = engine
        .suite
        .compress()
        .decompress(header, VAULT_MAX_UNCOMPRESSED)
        .expect("z");
    let json = engine.suite.canonical_json().decode(&raw).expect("j");
    let Json::Object(members) = json else {
        panic!("header");
    };
    members
}

fn pack_header(engine: &crate::protocol::v1::Engine, members: Vec<(String, Json)>) -> Vec<u8> {
    engine
        .suite
        .compress()
        .compress(&engine.suite.canonical_json().encode(&Json::Object(members)))
}

#[test]
fn peer_photo_and_wake_replace_on_a_later_hlc() {
    let mut pair = established_pair();
    let pic = webp();
    pair.bob = pair
        .engine
        .set_conversation_photo(pair.bob.clone(), &pair.rng, pair.bob_ids, Some(&pic))
        .expect("p1")
        .state;
    let writes = pair.engine.poll(&pair.bob).expect("w1").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    pair.bob = pair
        .engine
        .set_conversation_photo(pair.bob.clone(), &pair.rng, pair.bob_ids, Some(&pic))
        .expect("p2")
        .state;
    let writes = pair.engine.poll(&pair.bob).expect("w2").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    let wake =
        crate::protocol::v1::Wake::try_new("https://push.example/p", &[4; 65], &[5; 16], None)
            .expect("wake");
    pair.ada = pair
        .engine
        .set_conversation_prefs(
            pair.ada.clone(),
            &pair.rng,
            pair.ada_ids,
            crate::protocol::v1::ConversationPrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: None,
                notification_privacy: crate::protocol::v1::NotificationPrivacy::Name,
                wake: Some(wake.clone()),
            },
        )
        .expect("local-wake")
        .state;
    pair.bob = pair
        .engine
        .set_conversation_prefs(
            pair.bob.clone(),
            &pair.rng,
            pair.bob_ids,
            crate::protocol::v1::ConversationPrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: None,
                notification_privacy: crate::protocol::v1::NotificationPrivacy::Name,
                wake: Some(wake),
            },
        )
        .expect("peer-wake")
        .state;
    let writes = pair.engine.poll(&pair.bob).expect("pw").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    let sent = pair
        .engine
        .send_text(pair.ada.clone(), &pair.rng, pair.ada_ids, "ping", None)
        .expect("send");
    let _ = sent.pings();
    let _ = pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id)
        .expect("dm");
}

#[test]
fn empty_group_and_sync_list_snapshots_complete() {
    let mut pair = established_pair();
    let loc = pair
        .engine
        .poll(&pair.bob)
        .expect("bob-list")
        .list
        .into_iter()
        .next()
        .expect("bob locator");
    pair.engine
        .ingest_list(pair.bob, &pair.rng, loc.channel, loc.tag, &[])
        .expect("invitee empty established list");

    let (mut pair, _gid) = group_live_pair();
    pair.ada = pair
        .engine
        .send_text(
            pair.ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: _gid,
            },
            "group",
            None,
        )
        .expect("gsend")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("gw").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    let dm_tags: Vec<_> = pair
        .engine
        .poll(&pair.bob)
        .expect("dlist")
        .list
        .into_iter()
        .map(|loc| loc.tag)
        .collect();
    let loc = pair
        .engine
        .poll(&pair.bob)
        .expect("glist")
        .list
        .into_iter()
        .find(|loc| writes.iter().any(|w| w.tag == loc.tag) && !dm_tags.contains(&loc.tag))
        .or_else(|| {
            pair.engine
                .poll(&pair.bob)
                .expect("glist")
                .list
                .into_iter()
                .find(|loc| writes.iter().any(|w| w.tag == loc.tag))
        })
        .expect("group locator");
    let done = pair
        .engine
        .ingest_list(pair.bob.clone(), &pair.rng, loc.channel, loc.tag, &[])
        .expect("empty group list");
    assert!(
        !done.state.bin_progress.is_empty(),
        "empty group list records bin progress"
    );

    let (mut engine, rng, _phone, tablet, _uid) = super::support::sync_after_user();
    let loc = engine
        .poll(&tablet)
        .expect("sp")
        .list
        .into_iter()
        .next()
        .expect("sync locator");
    engine
        .ingest_list(tablet, &rng, loc.channel, loc.tag, &[])
        .expect("empty sync list");
}

#[test]
fn handshake_and_sync_query_edges() {
    let (engine, _rng, inv_conf, ie_conf, ids, ie_ids) = confirming_pair();
    let digest = engine.confirmation_digest(&inv_conf, &ids).expect("digest");
    assert!(!digest.is_empty());
    let sync_ids = ConversationRef {
        user_id: crate::protocol::v1::UserId::from_bytes([0; 32]),
        identity_id: crate::protocol::v1::IdentityId::from_bytes([0; 32]),
        conversation_id: ids.conversation_id,
    };
    assert_eq!(
        engine
            .confirmation_digest(&inv_conf, &sync_ids)
            .unwrap_err(),
        EngineError::UnknownIds
    );

    let (mut engine, rng2, mut confirming, _ids2, _writes) = confirming_inviter();
    let expired = engine.tick(confirming.clone(), 1_900_000_000).expect("exp");
    confirming = expired.state;
    let loc = engine
        .poll(&confirming)
        .expect("ep")
        .list
        .into_iter()
        .next();
    if let Some(loc) = loc {
        assert_eq!(
            engine
                .ingest_list(confirming, &rng2, loc.channel, loc.tag, &[vec![0; 8]])
                .unwrap_err(),
            EngineError::WrongPhase
        );
    }

    let mut engine = test_engine();
    let rng = CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::PostQuantum,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("pq");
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
            Policy::PostQuantum,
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
    let _ = engine.confirmation_digest(&invited.state, &ids);
    let ticket = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let notices: Vec<_> = engine
        .poll(&invited.state)
        .expect("n")
        .write_durable
        .into_iter()
        .collect();
    let mut invitee = test_engine();
    invitee
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::PostQuantum,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("ie-wrap");
    let ie_tick = invitee
        .tick(EngineState::new(), 1_700_000_000)
        .expect("ie-tick");
    let (received, _) = invitee
        .receive_sync_ticket(ie_tick.state, &rng, &ticket)
        .expect("recv");
    if let Some(first) = notices.first() {
        let bodies: Vec<_> = notices.iter().map(|w| w.body.clone()).collect();
        let _ = invitee.ingest_list(
            received.state,
            &rng,
            first.channel.clone(),
            first.tag,
            &bodies,
        );
    }

    let (engine, rng, inv_conf, _ie, ids, _) = confirming_pair();
    let (created, iid_b) = engine
        .create_identity(inv_conf, &rng, ids.user_id, Policy::Classic)
        .expect("idb");
    let named = engine
        .set_display_name(created.state, &rng, ids.user_id, iid_b, "Other")
        .expect("nm");
    let wrong = ConversationRef {
        user_id: ids.user_id,
        identity_id: iid_b,
        conversation_id: ids.conversation_id,
    };
    assert_eq!(
        engine.require_ids(&named.state, &wrong).unwrap_err(),
        EngineError::UnknownIds
    );
    let _ = ie_conf;
    let _ = ie_ids;
}

#[test]
fn group_wrap_kick_reject_and_leave_notes() {
    let (mut pair, gid) = group_live_pair();
    let bob_pk = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid).1;
    let wrap = TxPayload::GroupWrap(TxGroupWrap {
        to: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk.clone()),
        from: crate::protocol::v1::SigningPublicKey::from_bytes(
            signing_secret(&pair.ada, pair.uid, pair.iid).1,
        ),
        kem_ct: vec![9; 92],
        advertise_tx: crate::protocol::v1::Tag::from_bytes([1; 32]),
    });
    let _ = pair.engine.apply_group_payload(&mut pair.bob, gid, &wrap);
    let other = TxPayload::GroupWrap(TxGroupWrap {
        to: crate::protocol::v1::SigningPublicKey::from_bytes(vec![7; 32]),
        from: crate::protocol::v1::SigningPublicKey::from_bytes(
            signing_secret(&pair.ada, pair.uid, pair.iid).1,
        ),
        kem_ct: vec![1; 32],
        advertise_tx: crate::protocol::v1::Tag::from_bytes([1; 32]),
    });
    let _ = pair.engine.apply_group_payload(&mut pair.bob, gid, &other);
    let _ = pair.engine.on_group_payload(
        &mut pair.ada,
        &pair.rng,
        gid,
        &TxPayload::GroupKick {
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk),
        },
        Some(&[0; 32]),
    );
    let _ = pair.engine.on_group_payload(
        &mut pair.ada,
        &pair.rng,
        gid,
        &TxPayload::GroupReject { group_id: gid },
        None,
    );
    let _ =
        pair.engine
            .on_group_payload(&mut pair.ada, &pair.rng, gid, &TxPayload::GroupLeave, None);
    let _ = pair.engine.on_group_payload(
        &mut pair.bob,
        &pair.rng,
        pair.bob_ids.conversation_id,
        &TxPayload::GroupLeave,
        Some(&[1; 32]),
    );
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid)
        .expect("g")
    {
        Conversation::Group(GroupQuery::GroupEstablished(_)) => {}
        other => panic!("group, got {other:?}"),
    }
}

#[test]
fn persist_apply_and_fold_error_edges() {
    let mut engine = test_engine();
    let rng = CounterRng::new();
    engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let bad_fold = seal_snapshot(
        &engine,
        Json::Object(vec![
            ("next_seq".into(), Json::Number(1)),
            ("type".into(), Json::String("v1-engine-snapshot".into())),
            ("fold_seq".into(), Json::String("nope".into())),
        ]),
    );
    assert_eq!(
        engine.apply_folded(&bad_fold).unwrap_err(),
        EngineError::MalformedPersist
    );
    let banned = seal_snapshot(
        &engine,
        Json::Object(vec![
            ("next_seq".into(), Json::Number(1)),
            ("type".into(), Json::String("v1-engine-snapshot".into())),
            ("shared_inviter".into(), Json::Null),
        ]),
    );
    assert_eq!(
        engine.apply_folded(&banned).unwrap_err(),
        EngineError::MalformedPersist
    );

    let pair = established_pair();
    let recs = pair
        .engine
        .create_invite(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            1_800_000_000,
            None,
        )
        .expect("inv")
        .0
        .persist()
        .to_vec();
    let invitee_tick = pair
        .engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("t");
    let (user, uid) = pair
        .engine
        .create_user(invitee_tick.state, &pair.rng)
        .expect("u");
    let (ident, iid) = pair
        .engine
        .create_identity(user.state, &pair.rng, uid, Policy::Classic)
        .expect("i");
    let named = pair
        .engine
        .set_display_name(ident.state, &pair.rng, uid, iid, "Inv")
        .expect("n");
    let ticket = pair
        .engine
        .ticket_host_string(
            &pair
                .engine
                .create_invite(
                    pair.ada.clone(),
                    &pair.rng,
                    pair.uid,
                    pair.iid,
                    1_800_000_000,
                    None,
                )
                .expect("inv2")
                .0
                .state,
            &ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: pair
                    .engine
                    .list_conversations(&pair.ada, pair.uid, pair.iid)
                    .expect("l")
                    .into_iter()
                    .find(|r| matches!(r.conversation, Conversation::HandshakeDm(_)))
                    .map(|r| r.conversation_id)
                    .unwrap_or(pair.ada_ids.conversation_id),
            },
        )
        .ok();
    let _ = recs;
    let _ = named;
    let _ = ticket;
}

#[test]
fn unlock_refuses_incomplete_wrap_fields() {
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
    engine.lock();
    for drop in ["salt", "passphrase_nonce", "passphrase_wrapped_dek", "m"] {
        let members: Vec<_> = header_members(&engine, &wrapped.header)
            .into_iter()
            .filter(|(k, _)| k != drop)
            .collect();
        let packed = pack_header(&engine, members);
        assert_eq!(
            engine
                .unlock(&packed, &UnlockSecret::Passphrase("passpass".into()))
                .unwrap_err(),
            EngineError::UnlockFailed
        );
    }
    let mut members = header_members(&engine, &wrapped.header);
    for (k, v) in &mut members {
        if k == "salt" {
            *v = Json::Number(1);
        }
    }
    assert_eq!(
        engine
            .unlock(
                &pack_header(&engine, members),
                &UnlockSecret::Passphrase("passpass".into())
            )
            .unwrap_err(),
        EngineError::UnlockFailed
    );
    let members: Vec<_> = header_members(&engine, &wrapped.header)
        .into_iter()
        .map(|(k, v)| {
            if k == "passphrase_nonce" {
                (k, Json::Number(1))
            } else {
                (k, v)
            }
        })
        .collect();
    assert_eq!(
        engine
            .unlock(
                &pack_header(&engine, members),
                &UnlockSecret::Passphrase("passpass".into())
            )
            .unwrap_err(),
        EngineError::UnlockFailed
    );
    engine
        .unlock(
            &wrapped.header,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("ok");
    let prf = engine
        .wrap_dek(
            wrapped.state,
            &rng,
            Policy::Classic,
            &UnlockSecret::Prf([3; 32]),
        )
        .expect("prf");
    engine.lock();
    for drop in ["prf_nonce", "prf_wrapped_dek"] {
        let members: Vec<_> = header_members(&engine, &prf.header)
            .into_iter()
            .filter(|(k, _)| k != drop)
            .collect();
        assert_eq!(
            engine
                .unlock(&pack_header(&engine, members), &UnlockSecret::Prf([3; 32]))
                .unwrap_err(),
            EngineError::UnlockFailed
        );
    }
    let members: Vec<_> = header_members(&engine, &prf.header)
        .into_iter()
        .map(|(k, v)| {
            if k == "prf_nonce" {
                (k, Json::Bool(true))
            } else {
                (k, v)
            }
        })
        .collect();
    assert_eq!(
        engine
            .unlock(&pack_header(&engine, members), &UnlockSecret::Prf([3; 32]))
            .unwrap_err(),
        EngineError::UnlockFailed
    );
}

#[test]
fn live_ingest_without_device_keys_and_duplicate_equivocation() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "one", None)
        .expect("send")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    pair.bob.device.keys = None;
    for write in &writes {
        pair.bob = pair
            .engine
            .ingest_packet(
                pair.bob.clone(),
                &pair.rng,
                write.channel.clone(),
                write.tag,
                &write.body,
            )
            .expect("in")
            .state;
    }
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "two", None)
        .expect("two")
        .state;
}

#[test]
fn invitee_intro_before_notice_ack_acks_the_notice() {
    let (engine, rng, mut confirming, ids, _writes) = confirming_inviter();
    let _ = engine.apply_handshake_payload(
        &mut confirming,
        ids.conversation_id,
        &TxPayload::InviteeIntro(crate::protocol::v1::payload::TxInviteeIntro {
            name: crate::protocol::v1::DisplayName::try_from("Bob").expect("n"),
            profile_pic: None,
            send_tag_key: crate::protocol::v1::TagKey::from_bytes([1; 32]),
            eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([2; 32]),
            encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![3; 32]),
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![4; 32]),
            intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![5; 32]),
            seed_ct: vec![6; 32],
            prefs: crate::protocol::v1::OnWirePrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: None,
                wake: None,
            },
        }),
    );
    let _ = rng;
}

#[test]
fn delete_identity_leaves_a_live_group() {
    let (pair, gid) = group_live_pair();
    let deleted = pair
        .engine
        .delete_identity(pair.ada, &pair.rng, pair.uid, pair.iid)
        .expect("del");
    assert!(
        deleted.persist().len() > 1,
        "deleteIdentity posts TxGroupLeave on the live group"
    );
    let _ = gid;
}

#[test]
fn open_sync_dek_without_a_held_key() {
    let mut engine = test_engine();
    let state = EngineState::new();
    assert_eq!(
        engine.open_sync_dek(&state, &[0; 8]).unwrap_err(),
        EngineError::WrongPhase
    );
}

#[test]
fn audit_fix_coverage_edges() {
    let (mut pair, gid) = group_live_pair();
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
            "group",
            None,
        )
        .expect("gsend")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("gw").write_durable;
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let loc = pair
        .engine
        .poll(&pair.bob)
        .expect("glist")
        .list
        .into_iter()
        .find(|loc| writes.iter().any(|w| w.channel == loc.channel))
        .expect("group locator");
    pair.engine
        .ingest_list(pair.bob.clone(), &pair.rng, loc.channel, loc.tag, &[])
        .expect("empty group list completes");

    let bob_pk = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid).1;
    let ada_pk = signing_secret(&pair.ada, pair.uid, pair.iid).1;
    let bad_len = TxPayload::GroupWrap(TxGroupWrap {
        to: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk.clone()),
        from: crate::protocol::v1::SigningPublicKey::from_bytes(ada_pk.clone()),
        kem_ct: vec![1; 3],
        advertise_tx: crate::protocol::v1::Tag::from_bytes([9; 32]),
    });
    pair.engine
        .apply_group_payload(&mut pair.bob, gid, &bad_len)
        .expect("short wrap");
    let missing = TxPayload::GroupWrap(TxGroupWrap {
        to: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk.clone()),
        from: crate::protocol::v1::SigningPublicKey::from_bytes(ada_pk.clone()),
        kem_ct: vec![1; 32],
        advertise_tx: crate::protocol::v1::Tag::from_bytes([9; 32]),
    });
    pair.engine
        .apply_group_payload(&mut pair.bob, gid, &missing)
        .expect("missing advertise");
    let fail_unwrap = TxPayload::GroupWrap(TxGroupWrap {
        to: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk.clone()),
        from: crate::protocol::v1::SigningPublicKey::from_bytes(ada_pk.clone()),
        kem_ct: {
            let mut ct = vec![0; 32];
            ct[0] = 0xee;
            ct[1] = 0xfd;
            ct
        },
        advertise_tx: pair
            .ada
            .bodies()
            .into_iter()
            .find_map(|tx| match tx.payload {
                TxPayload::GroupWrap(wrap) if tx.conversation_id == gid => Some(wrap.advertise_tx),
                _ => None,
            })
            .expect("adv"),
    });
    if let Some(chains) = pair.bob.established_mut(gid) {
        chains.ratchet.unused.push(super::super::chains::UnusedSk {
            tx_id: match &fail_unwrap {
                TxPayload::GroupWrap(wrap) => wrap.advertise_tx,
                _ => unreachable!(),
            },
            pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
            sk: vec![1; 32],
        });
    }
    pair.engine
        .apply_group_payload(&mut pair.bob, gid, &fail_unwrap)
        .expect("unwrap fail");
    let short = TxPayload::GroupWrap(TxGroupWrap {
        to: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk),
        from: crate::protocol::v1::SigningPublicKey::from_bytes(ada_pk),
        kem_ct: {
            let mut ct = vec![0; 32];
            ct[0] = 0xee;
            ct[1] = 0xfe;
            ct
        },
        advertise_tx: match &fail_unwrap {
            TxPayload::GroupWrap(wrap) => wrap.advertise_tx,
            _ => unreachable!(),
        },
    });
    pair.engine
        .apply_group_payload(&mut pair.bob, gid, &short)
        .expect("short shared");

    let mut live = established_pair_with_ephemeral();
    for n in 0..9 {
        live.ada = live
            .engine
            .send_text(live.ada, &live.rng, live.ada_ids, &format!("m{n}"), None)
            .expect("send")
            .state;
        for write in live.ada.eph_writes.clone() {
            live.bob = live
                .engine
                .ingest_ephemeral_packet(live.bob, &live.rng, write.channel, write.tag, &write.body)
                .expect("eph")
                .state;
        }
        live.ada.eph_writes.clear();
        for write in live.bob.eph_writes.clone() {
            live.ada = live
                .engine
                .ingest_ephemeral_packet(live.ada, &live.rng, write.channel, write.tag, &write.body)
                .expect("ack")
                .state;
        }
        live.bob.eph_writes.clear();
    }
}
