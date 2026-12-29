//! Cover branches left after the audit fixes.

use super::support::{
    ack_all, established_pair, established_pair_with_ephemeral, group_live_pair, ingest_durable,
    unlock_tick,
};
use crate::protocol::v1::fixtures::{CounterRng, sample_durable, test_engine};
use crate::protocol::v1::payload::{
    PACKET_LEN, PERSIST_MAX_UNCOMPRESSED, TxPayload, VAULT_MAX_UNCOMPRESSED,
};
use crate::protocol::v1::{
    AeadNonce, Conversation, ConversationId, ConversationPrefs, ConversationRef, DeviceId, Engine,
    EngineError, EngineState, Handshake, HandshakeInviter, Json, NotificationPrivacy, PersistSeq,
    Policy, UnlockSecret, UserId,
};

fn handshake_inviter(
    engine: &Engine,
    state: &EngineState,
    ids: ConversationRef,
) -> HandshakeInviter {
    match engine
        .get_conversation(state, ids.user_id, ids.identity_id, ids.conversation_id)
        .expect("hs")
    {
        Conversation::HandshakeDm(Handshake::Inviter(hs)) => hs,
        other => panic!("{other:?}"),
    }
}

fn open_persist(engine: &Engine, rec: &[u8]) -> Json {
    let sealer = DeviceId::from_bytes(rec[..32].try_into().expect("sealer"));
    let key = engine
        .vault_key(b"chuchotez/1/persist", sealer)
        .expect("key");
    let nonce = AeadNonce::from_bytes(rec[32..44].try_into().expect("nonce"));
    let packed = engine
        .suite
        .aead()
        .open(&key, &nonce, b"", &rec[44..])
        .expect("open");
    let canonical = engine
        .suite
        .compress()
        .decompress(&packed, PERSIST_MAX_UNCOMPRESSED)
        .expect("z");
    engine.suite.canonical_json().decode(&canonical).expect("j")
}

fn seal_persist(engine: &Engine, rec: &[u8], json: &Json) -> Vec<u8> {
    let sealer = DeviceId::from_bytes(rec[..32].try_into().expect("sealer"));
    let key = engine
        .vault_key(b"chuchotez/1/persist", sealer)
        .expect("key");
    let nonce_bytes: [u8; 12] = rec[32..44].try_into().expect("nonce");
    let canonical = engine.suite.canonical_json().encode(json);
    let packed = engine.suite.compress().compress(&canonical);
    let ct = engine
        .suite
        .aead()
        .seal(&key, &AeadNonce::from_bytes(nonce_bytes), b"", &packed);
    let mut out = Vec::new();
    out.extend_from_slice(&rec[..44]);
    out.extend_from_slice(&ct);
    out
}

fn object_set(json: Json, key: &str, value: Json) -> Json {
    let Json::Object(mut members) = json else {
        panic!("object");
    };
    if let Some((_, slot)) = members.iter_mut().find(|(k, _)| k == key) {
        *slot = value;
    } else {
        members.push((key.into(), value));
    }
    Json::Object(members)
}

fn object_drop(json: Json, key: &str) -> Json {
    let Json::Object(members) = json else {
        panic!("object");
    };
    Json::Object(members.into_iter().filter(|(k, _)| k != key).collect())
}

fn seal_fold(engine: &Engine, json: Json) -> Vec<u8> {
    let sealer = DeviceId::from_bytes([0; 32]);
    let key = engine
        .vault_key(b"chuchotez/1/fold", sealer)
        .expect("fold key");
    let canonical = engine.suite.canonical_json().encode(&json);
    let packed = engine.suite.compress().compress(&canonical);
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[..4].copy_from_slice(&super::super::FOLD_VERSION.to_be_bytes());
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

fn pack_header(engine: &Engine, members: Vec<(String, Json)>) -> Vec<u8> {
    engine
        .suite
        .compress()
        .compress(&engine.suite.canonical_json().encode(&Json::Object(members)))
}

fn header_members(engine: &Engine, header: &[u8]) -> Vec<(String, Json)> {
    let packed = engine
        .suite
        .compress()
        .decompress(header, VAULT_MAX_UNCOMPRESSED)
        .expect("z");
    let json = engine.suite.canonical_json().decode(&packed).expect("j");
    let Json::Object(members) = json else {
        panic!("header");
    };
    members
}

fn bstr(engine: &Engine, bytes: &[u8]) -> Json {
    Json::String(engine.suite.b64u().encode(bytes))
}

fn durable_channel_json() -> Json {
    let channel = sample_durable();
    Json::Object(vec![
        ("kind".into(), Json::String(channel.kind().as_str().into())),
        (
            "address".into(),
            Json::String(channel.address().as_str().into()),
        ),
    ])
}

fn eph_channel_json() -> Json {
    Json::Object(vec![
        ("kind".into(), Json::String("webrtc".into())),
        ("address".into(), Json::String("https://eph.example".into())),
    ])
}

fn named_invite(
    engine: &Engine,
    rng: &CounterRng,
    state: EngineState,
    name: &str,
) -> (
    EngineState,
    ConversationRef,
    String,
    Vec<crate::protocol::v1::DurableWrite>,
) {
    let (created, uid) = engine.create_user(state, rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, rng, uid, iid, name)
        .expect("name");
    let (invited, cid) = engine
        .create_invite(named.state, rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: cid,
    };
    let ticket = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let notice = engine.poll(&invited.state).expect("p").write_durable;
    (invited.state, ids, ticket, notice)
}

#[test]
fn fold_serializes_pending_intro_writes() {
    let (engine, rng, state) = unlock_tick();
    let (invited, _ids, _ticket, notice) = named_invite(&engine, &rng, state, "Ada");
    let mut inviter = ack_all(&engine, invited);
    inviter.pending_intro_writes.push(notice[0].clone());
    inviter.cover_last_acks();
    engine.fold(inviter).expect("fold pending");
}

#[test]
fn apply_of_inviter_intro_restores_introduction_minted() {
    let (mut engine, rng, state) = unlock_tick();
    let (invited, ids, ticket, notice) = named_invite(&engine, &rng, state, "Ada");
    let inviter = ack_all(&engine, invited);
    assert!(matches!(
        handshake_inviter(&engine, &inviter, ids),
        HandshakeInviter::NoticePinned { .. }
    ));
    let mut pinned = inviter.clone();
    pinned.cover_last_acks();
    let folded = engine.fold(pinned).expect("fold pinned");
    let ie = engine.tick(EngineState::new(), 1_700_000_000).expect("t");
    let (ie_user, ie_uid) = engine.create_user(ie.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let (received, _) = engine
        .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket)
        .expect("recv");
    let ingested = engine
        .ingest_list(
            received.state,
            &rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("notice");
    let intro_writes = engine.poll(&ingested.state).expect("ip").write_durable;
    let minted = engine
        .ingest_list(
            inviter,
            &rng,
            intro_writes[0].channel.clone(),
            intro_writes[0].tag,
            &intro_writes
                .iter()
                .map(|w| w.body.clone())
                .collect::<Vec<_>>(),
        )
        .expect("intro");
    let intro_rec = minted.persist().last().cloned().expect("intro persist");
    let restored = engine.apply_folded(&folded.snapshot).expect("reload");
    let applied = engine.apply(restored, &intro_rec).expect("apply intro");
    assert!(
        matches!(
            handshake_inviter(&engine, &applied, ids),
            HandshakeInviter::IntroductionMinted { .. }
        ),
        "apply of the local inviter intro restores IntroductionMinted"
    );
}

#[test]
fn persist_plain_refuses_malformed_local_intro_records() {
    let (mut engine, rng, state) = unlock_tick();
    let (invited, _ids, ticket, notice) = named_invite(&engine, &rng, state, "Ada");
    let inviter = ack_all(&engine, invited);
    let ie = engine.tick(EngineState::new(), 1_700_000_000).expect("t");
    let (ie_user, ie_uid) = engine.create_user(ie.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let (received, _) = engine
        .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket)
        .expect("recv");
    let ingested = engine
        .ingest_list(
            received.state,
            &rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("notice");
    let invitee_rec = ingested.persist().last().cloned().expect("invitee persist");
    let invitee_json = open_persist(&engine, &invitee_rec);
    let intro_writes = engine.poll(&ingested.state).expect("ip").write_durable;
    let minted = engine
        .ingest_list(
            inviter,
            &rng,
            intro_writes[0].channel.clone(),
            intro_writes[0].tag,
            &intro_writes
                .iter()
                .map(|w| w.body.clone())
                .collect::<Vec<_>>(),
        )
        .expect("intro");
    let inviter_rec = minted.persist().last().cloned().expect("inviter persist");
    let inviter_json = open_persist(&engine, &inviter_rec);
    let cases = [
        (true, Json::Array(Vec::new())),
        (true, Json::Object(vec![("body".into(), Json::Null)])),
        (true, object_drop(invitee_json.clone(), "intake")),
        (true, object_set(invitee_json.clone(), "intake", Json::Null)),
        (true, object_drop(invitee_json.clone(), "shared_inviter")),
        (
            true,
            object_set(invitee_json.clone(), "shared_inviter", Json::Number(1)),
        ),
        (
            true,
            object_set(
                invitee_json,
                "type",
                Json::String("v1-persist-unknown".into()),
            ),
        ),
        (false, object_drop(inviter_json.clone(), "shared_inviter")),
        (
            false,
            object_set(inviter_json.clone(), "shared_inviter", Json::Number(1)),
        ),
        (false, object_drop(inviter_json.clone(), "shared_invitee")),
        (
            false,
            object_set(inviter_json, "shared_invitee", Json::Bool(true)),
        ),
    ];
    for (i, (invitee, json)) in cases.into_iter().enumerate() {
        let rec = if invitee {
            seal_persist(&engine, &invitee_rec, &json)
        } else {
            seal_persist(&engine, &inviter_rec, &json)
        };
        assert_eq!(
            engine.apply(minted.state.clone(), &rec).unwrap_err(),
            EngineError::MalformedPersist,
            "case {i}"
        );
    }
}

#[test]
fn fold_refuses_malformed_snapshot_writes() {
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
    let _ = engine.tick(wrapped.state, 1_700_000_000).expect("tick");
    let tag = bstr(&engine, &[3; 32]);
    let body = bstr(&engine, &[4; PACKET_LEN]);
    let short = bstr(&engine, &[4; 8]);
    let durable_ok = Json::Object(vec![
        ("channel".into(), durable_channel_json()),
        ("tag".into(), tag.clone()),
        ("body".into(), body.clone()),
    ]);
    let eph_ok = Json::Object(vec![
        ("channel".into(), eph_channel_json()),
        ("tag".into(), tag.clone()),
        ("body".into(), body.clone()),
    ]);
    let cases = [
        ("writes", Json::Bool(true)),
        ("writes", Json::Array(vec![Json::Number(1)])),
        (
            "writes",
            Json::Array(vec![Json::Object(vec![
                ("tag".into(), tag.clone()),
                ("body".into(), body.clone()),
            ])]),
        ),
        (
            "writes",
            Json::Array(vec![Json::Object(vec![
                ("channel".into(), durable_channel_json()),
                ("body".into(), body.clone()),
            ])]),
        ),
        (
            "writes",
            Json::Array(vec![Json::Object(vec![
                ("channel".into(), durable_channel_json()),
                ("tag".into(), tag.clone()),
            ])]),
        ),
        (
            "writes",
            Json::Array(vec![Json::Object(vec![
                ("channel".into(), durable_channel_json()),
                ("tag".into(), Json::Number(1)),
                ("body".into(), body.clone()),
            ])]),
        ),
        (
            "writes",
            Json::Array(vec![Json::Object(vec![
                ("channel".into(), durable_channel_json()),
                ("tag".into(), tag.clone()),
                ("body".into(), short.clone()),
            ])]),
        ),
        ("pending_intro_writes", Json::String("nope".into())),
        ("eph_writes", Json::Number(1)),
        ("eph_writes", Json::Array(vec![Json::Bool(false)])),
        (
            "eph_writes",
            Json::Array(vec![Json::Object(vec![
                ("tag".into(), tag.clone()),
                ("body".into(), body.clone()),
            ])]),
        ),
        (
            "eph_writes",
            Json::Array(vec![Json::Object(vec![
                ("channel".into(), Json::Number(1)),
                ("tag".into(), tag.clone()),
                ("body".into(), body.clone()),
            ])]),
        ),
        (
            "eph_writes",
            Json::Array(vec![Json::Object(vec![
                (
                    "channel".into(),
                    Json::Object(vec![(
                        "address".into(),
                        Json::String("https://eph.example".into()),
                    )]),
                ),
                ("tag".into(), tag.clone()),
                ("body".into(), body.clone()),
            ])]),
        ),
        (
            "eph_writes",
            Json::Array(vec![Json::Object(vec![
                (
                    "channel".into(),
                    Json::Object(vec![
                        ("kind".into(), Json::Number(1)),
                        ("address".into(), Json::String("https://eph.example".into())),
                    ]),
                ),
                ("tag".into(), tag.clone()),
                ("body".into(), body.clone()),
            ])]),
        ),
        (
            "eph_writes",
            Json::Array(vec![Json::Object(vec![
                (
                    "channel".into(),
                    Json::Object(vec![("kind".into(), Json::String("webrtc".into()))]),
                ),
                ("tag".into(), tag.clone()),
                ("body".into(), body.clone()),
            ])]),
        ),
        (
            "eph_writes",
            Json::Array(vec![Json::Object(vec![
                (
                    "channel".into(),
                    Json::Object(vec![
                        ("kind".into(), Json::String("webrtc".into())),
                        ("address".into(), Json::Number(1)),
                    ]),
                ),
                ("tag".into(), tag.clone()),
                ("body".into(), body.clone()),
            ])]),
        ),
        (
            "eph_writes",
            Json::Array(vec![Json::Object(vec![
                ("channel".into(), eph_channel_json()),
                ("body".into(), body.clone()),
            ])]),
        ),
        (
            "eph_writes",
            Json::Array(vec![Json::Object(vec![
                ("channel".into(), eph_channel_json()),
                ("tag".into(), Json::Bool(true)),
                ("body".into(), body.clone()),
            ])]),
        ),
        (
            "eph_writes",
            Json::Array(vec![Json::Object(vec![
                ("channel".into(), eph_channel_json()),
                ("tag".into(), tag.clone()),
            ])]),
        ),
        (
            "eph_writes",
            Json::Array(vec![Json::Object(vec![
                ("channel".into(), eph_channel_json()),
                ("tag".into(), tag),
                ("body".into(), short),
            ])]),
        ),
    ];
    for (key, value) in cases {
        let json = Json::Object(vec![
            ("next_seq".into(), Json::Number(1)),
            ("type".into(), Json::String("v1-engine-snapshot".into())),
            (key.into(), value),
        ]);
        assert_eq!(
            engine.apply_folded(&seal_fold(&engine, json)).unwrap_err(),
            EngineError::MalformedPersist,
            "{key}"
        );
    }
    let ok = engine
        .apply_folded(&seal_fold(
            &engine,
            Json::Object(vec![
                ("next_seq".into(), Json::Number(1)),
                ("type".into(), Json::String("v1-engine-snapshot".into())),
                ("fold_seq".into(), Json::Number(0)),
                ("writes".into(), Json::Array(vec![durable_ok])),
                ("eph_writes".into(), Json::Array(vec![eph_ok])),
            ]),
        ))
        .expect("ok writes");
    assert_eq!(ok.writes.len(), 1);
    assert_eq!(ok.eph_writes.len(), 1);
}

#[test]
fn hidden_online_posts_and_notes_plain_typing_and_presence() {
    let mut pair = established_pair_with_ephemeral();
    let hidden = ConversationPrefs {
        read_receipts: true,
        online_visible: false,
        send_typing: true,
        disappear_after: None,
        notification_privacy: NotificationPrivacy::Name,
        wake: None,
    };
    pair.ada = pair
        .engine
        .set_conversation_prefs(pair.ada.clone(), &pair.rng, pair.ada_ids, hidden.clone())
        .expect("ap")
        .state;
    pair.bob = pair
        .engine
        .set_conversation_prefs(pair.bob.clone(), &pair.rng, pair.bob_ids, hidden)
        .expect("bp")
        .state;
    let ada_writes = pair.engine.poll(&pair.ada).expect("apw").write_durable;
    let bob_writes = pair.engine.poll(&pair.bob).expect("bpw").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &ada_writes);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &bob_writes);
    pair.ada.eph_writes.clear();
    pair.bob.eph_writes.clear();
    pair.ada = pair
        .engine
        .send_typing(pair.ada, &pair.rng, pair.ada_ids, true)
        .expect("type")
        .state;
    pair.ada = pair
        .engine
        .send_presence(pair.ada, &pair.rng, pair.ada_ids)
        .expect("pres")
        .state;
    let signals = pair.ada.eph_writes.clone();
    assert!(!signals.is_empty());
    for write in signals {
        pair.bob = pair
            .engine
            .ingest_ephemeral_packet(pair.bob, &pair.rng, write.channel, write.tag, &write.body)
            .expect("in")
            .state;
    }
}

#[test]
fn query_skips_prefs_without_a_recorded_sender() {
    let mut pair = established_pair();
    let secret = pair
        .ada
        .established_secret(pair.ada_ids.conversation_id)
        .expect("secret");
    pair.engine
        .merge_tx(
            &mut pair.ada,
            &secret,
            pair.ada_ids.conversation_id,
            TxPayload::Prefs(crate::protocol::v1::OnWirePrefs {
                read_receipts: false,
                online_visible: true,
                send_typing: true,
                disappear_after: None,
                wake: None,
            }),
        )
        .expect("prefs");
    let _ = pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id)
        .expect("q");
    let _ = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "ping", None)
        .expect("send");
}

#[test]
fn query_local_prefs_keeps_the_later_prefs_tx() {
    let mut pair = established_pair();
    let first = ConversationPrefs {
        read_receipts: true,
        online_visible: true,
        send_typing: true,
        disappear_after: None,
        notification_privacy: NotificationPrivacy::Name,
        wake: None,
    };
    let second = ConversationPrefs {
        read_receipts: false,
        ..first.clone()
    };
    pair.ada = pair
        .engine
        .set_conversation_prefs(pair.ada, &pair.rng, pair.ada_ids, first)
        .expect("p1")
        .state;
    pair.ada = pair
        .engine
        .set_conversation_prefs(pair.ada, &pair.rng, pair.ada_ids, second)
        .expect("p2")
        .state;
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id)
        .expect("q")
    {
        Conversation::DirectMessage(dm) => assert!(!dm.local_prefs.read_receipts),
        other => panic!("{other:?}"),
    }
}

#[test]
fn roster_with_a_foreign_group_id_is_ignored() {
    let (mut pair, gid) = group_live_pair();
    let roster = pair
        .ada
        .bodies()
        .into_iter()
        .find_map(|body| match body.payload {
            TxPayload::GroupRoster(roster) => Some(roster),
            _ => None,
        })
        .expect("roster");
    let mut foreign = roster;
    foreign.group_id = ConversationId::from_bytes([9; 32]);
    pair.engine
        .apply_group_payload(&mut pair.ada, gid, &TxPayload::GroupRoster(foreign))
        .expect("ignore");
}

#[test]
fn delete_user_refuses_unknown_ids_and_a_full_persist_seq() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    assert_eq!(
        engine
            .delete_user(created.state.clone(), &rng, UserId::from_bytes([7; 32]))
            .unwrap_err(),
        EngineError::UnknownIds
    );
    let mut full = created.state;
    full.next_seq = PersistSeq::from_u64(u64::MAX);
    assert_eq!(
        engine.delete_user(full, &rng, uid).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn unlock_refuses_a_prf_wrapped_dek_that_is_not_a_string() {
    let mut engine = test_engine();
    let rng = CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Prf([8; 32]),
        )
        .expect("wrap");
    let members: Vec<_> = header_members(&engine, &wrapped.header)
        .into_iter()
        .map(|(k, v)| {
            if k == "prf_wrapped_dek" {
                (k, Json::Null)
            } else {
                (k, v)
            }
        })
        .collect();
    engine.lock();
    assert_eq!(
        engine
            .unlock(&pack_header(&engine, members), &UnlockSecret::Prf([8; 32]))
            .unwrap_err(),
        EngineError::UnlockFailed
    );
}
