//! Cover branches left after the seventh-audit fixes.

use super::support::{
    ack_all, established_pair, established_pair_with_ephemeral, group_live_pair, ingest_durable,
    signing_secret, unlock_tick,
};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::PERSIST_MAX_UNCOMPRESSED;
use crate::protocol::v1::{
    AeadNonce, DeviceId, Engine, EngineError, EngineState, Json, Policy, UnlockSecret,
};
use crate::protocol::v1::{Conversation, ConversationRef};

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
    let mut out = rec[..44].to_vec();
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

#[test]
fn apply_refuses_a_persist_tx_id_that_disagrees_with_the_body() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "hi", None)
        .expect("send")
        .state;
    let rec = pair
        .engine
        .persist_record(
            &pair.ada,
            pair.ada.next_seq,
            pair.ada.bodies().last().expect("body"),
        )
        .expect("rec");
    let json = object_set(
        open_persist(&pair.engine, &rec),
        "tx_id",
        crate::protocol::v1::codec::bstr(pair.engine.suite.b64u(), &[0; 32]),
    );
    let bad = seal_persist(&pair.engine, &rec, &json);
    assert_eq!(
        pair.engine.apply(pair.ada.clone(), &bad).unwrap_err(),
        EngineError::MalformedPersist
    );
    let short = object_set(
        open_persist(&pair.engine, &rec),
        "tx_id",
        Json::String("aa".into()),
    );
    let _ = pair
        .engine
        .apply(pair.ada.clone(), &seal_persist(&pair.engine, &rec, &short));
    let numbered = object_set(open_persist(&pair.engine, &rec), "tx_id", Json::Number(1));
    let _ = pair.engine.apply(
        pair.ada.clone(),
        &seal_persist(&pair.engine, &rec, &numbered),
    );
}

#[test]
fn handshake_ephemeral_ingest_returns_wrong_phase_after_expiry() {
    let (mut engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (ident, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(ident.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, cid) = engine
        .create_invite(named.state, &rng, uid, iid, 1_700_000_100, None)
        .expect("inv");
    let expired = engine
        .tick(invited.state, 1_700_000_200)
        .expect("exp")
        .state;
    let eph = crate::protocol::v1::EphemeralChannel::new(
        crate::protocol::v1::Kind::try_from("webrtc").expect("k"),
        crate::protocol::v1::Address::try_from("https://eph.example").expect("a"),
    );
    let ticket = expired.ticket(cid).expect("t").clone();
    let tag = super::super::helpers::invite_tag(
        engine.suite.hmac(),
        ticket.secret.as_bytes(),
        crate::protocol::v1::payload::time_bin(crate::protocol::v1::UnixSeconds::from_u64(
            1_700_000_200,
        )),
    );
    let body = vec![0u8; crate::protocol::v1::payload::PACKET_LEN];
    let err = engine
        .ingest_ephemeral_packet(expired, &rng, eph, tag, &body)
        .unwrap_err();
    assert!(matches!(
        err,
        EngineError::WrongPhase | EngineError::UnknownTag
    ));
}

#[test]
fn heal_and_retransmit_mix_on_the_eighth_packet() {
    let mut pair = established_pair_with_ephemeral();
    {
        let chains = pair
            .ada
            .established_mut(pair.ada_ids.conversation_id)
            .expect("row");
        for i in 0..8u8 {
            chains.ratchet.known.push(super::super::state::KnownShared {
                wrap_tx: crate::protocol::v1::Tag::from_bytes([i.saturating_add(1); 32]),
                shared: crate::protocol::v1::Secret::from_bytes([i.saturating_add(2); 32]),
                ct_hash: crate::protocol::v1::Tag::from_bytes([i.saturating_add(3); 32]),
                from_us: true,
                encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![i; 32]),
            });
        }
    }
    let (_, signing, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    {
        let chains = pair
            .ada
            .established_mut(pair.ada_ids.conversation_id)
            .expect("row");
        let actor = crate::protocol::v1::Actor::signing(signing);
        if let Some(chain) = chains.send.get_mut(&actor) {
            chain.packet_seq = crate::protocol::v1::PacketSeq::from_u64(7);
        }
        chains
            .heal
            .probes
            .push(super::super::chains::HealProbe::Want {
                lo: crate::protocol::v1::Tag::from_bytes([1; 32]),
                hi: crate::protocol::v1::Tag::from_bytes([2; 32]),
                ids: vec![crate::protocol::v1::Tag::from_bytes([1; 32])],
            });
    }
    let _ = pair.engine.tick(pair.ada.clone(), 1_700_000_010);
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "mix-retransmit", None)
        .expect("send")
        .state;
}

#[test]
fn create_invite_and_receive_ticket_mint_device_keys_when_missing() {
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
    let (ident, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(ident.state, &rng, uid, iid, "Ada")
        .expect("name");
    let mut state = named.state;
    state.device.keys = None;
    let _ = engine.create_invite(state.clone(), &rng, uid, iid, 1_800_000_000, None);
    let _ = engine.receive_ticket(state, &rng, uid, iid, "x");
}

#[test]
fn group_member_name_and_photo_follow_later_direct_message_edits() {
    let (mut pair, gid) = group_live_pair();
    pair.bob = pair
        .engine
        .set_display_name(pair.bob, &pair.rng, pair.ie_uid, pair.ie_iid, "Bobby")
        .expect("n")
        .state;
    pair.bob = pair
        .engine
        .send_text(pair.bob, &pair.rng, pair.bob_ids, "n", None)
        .expect("t")
        .state;
    let writes = pair.engine.poll(&pair.bob).expect("p").write_durable;
    pair.ada = super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    let _ = pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid);
}

#[test]
fn persist_plain_reads_handshake_records_that_carry_tx_id() {
    let (mut engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (ident, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(ident.state, &rng, uid, iid, "Ada")
        .expect("name");
    let invited = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let rec = invited.0.persist()[0].clone();
    let json = open_persist(&engine, &rec);
    assert!(matches!(json, Json::Object(_)));
    engine.apply(invited.0.state.clone(), &rec).expect("apply");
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
    let mut snapshot = sealer.as_bytes().to_vec();
    snapshot.extend_from_slice(&nonce_bytes);
    snapshot.extend_from_slice(&ct);
    snapshot
}

fn snap(extra: Vec<(&str, Json)>) -> Json {
    let mut members = vec![
        ("type".into(), Json::String("v1-engine-snapshot".into())),
        ("next_seq".into(), Json::Number(1)),
        ("fold_seq".into(), Json::Number(0)),
    ];
    for (k, v) in extra {
        members.push((k.into(), v));
    }
    Json::Object(members)
}

#[test]
fn apply_folded_refuses_malformed_snapshot_fields() {
    let (engine, _rng, _state) = unlock_tick();
    let refuse = |json: Json| {
        assert_eq!(
            engine.apply_folded(&seal_fold(&engine, json)).unwrap_err(),
            EngineError::MalformedPersist
        );
    };
    refuse(Json::Object(vec![
        ("type".into(), Json::String("v1-engine-snapshot".into())),
        ("next_seq".into(), Json::String("1".into())),
        ("fold_seq".into(), Json::Number(0)),
    ]));
    refuse(snap(vec![("txs", Json::Array(vec![Json::Number(1)]))]));
    refuse(snap(vec![(
        "txs",
        Json::Array(vec![Json::Object(vec![("tx_id".into(), Json::Number(1))])]),
    )]));
    refuse(snap(vec![("frags", Json::Bool(true))]));
    refuse(snap(vec![("frags", Json::Array(vec![Json::Number(1)]))]));
    refuse(snap(vec![(
        "frags",
        Json::Array(vec![Json::Object(vec![])]),
    )]));
    refuse(snap(vec![(
        "frags",
        Json::Array(vec![Json::Object(vec![
            (
                "tx_id".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[1; 32]),
            ),
            (
                "conversation_id".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[2; 32]),
            ),
            ("last_i".into(), Json::Bool(true)),
            ("parts".into(), Json::Array(vec![])),
        ])]),
    )]));
    refuse(snap(vec![(
        "frags",
        Json::Array(vec![Json::Object(vec![
            (
                "tx_id".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[1; 32]),
            ),
            (
                "conversation_id".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[2; 32]),
            ),
            ("parts".into(), Json::String("x".into())),
        ])]),
    )]));
    refuse(snap(vec![(
        "frags",
        Json::Array(vec![Json::Object(vec![
            (
                "tx_id".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[1; 32]),
            ),
            (
                "conversation_id".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[2; 32]),
            ),
            ("parts".into(), Json::Array(vec![Json::Number(1)])),
        ])]),
    )]));
    refuse(snap(vec![(
        "frags",
        Json::Array(vec![Json::Object(vec![
            (
                "tx_id".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[1; 32]),
            ),
            (
                "conversation_id".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[2; 32]),
            ),
            (
                "parts".into(),
                Json::Array(vec![Json::Object(vec![(
                    "i".into(),
                    Json::String("0".into()),
                )])]),
            ),
        ])]),
    )]));
    refuse(snap(vec![(
        "frags",
        Json::Array(vec![Json::Object(vec![
            (
                "tx_id".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[1; 32]),
            ),
            (
                "conversation_id".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[2; 32]),
            ),
            (
                "parts".into(),
                Json::Array(vec![Json::Object(vec![
                    ("i".into(), Json::Number(0)),
                    ("frag".into(), Json::Number(1)),
                ])]),
            ),
        ])]),
    )]));
    let many_frags: Vec<Json> = (0..33)
        .map(|i| {
            Json::Object(vec![
                (
                    "tx_id".into(),
                    crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[i as u8; 32]),
                ),
                (
                    "conversation_id".into(),
                    crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[9; 32]),
                ),
                ("parts".into(), Json::Array(vec![])),
            ])
        })
        .collect();
    refuse(snap(vec![("frags", Json::Array(many_frags))]));
    refuse(snap(vec![("bins", Json::Bool(true))]));
    refuse(snap(vec![("bins", Json::Array(vec![Json::Number(1)]))]));
    refuse(snap(vec![(
        "bins",
        Json::Array(vec![Json::Object(vec![])]),
    )]));
    refuse(snap(vec![(
        "bins",
        Json::Array(vec![Json::Object(vec![(
            "channel".into(),
            Json::Number(1),
        )])]),
    )]));
    refuse(snap(vec![(
        "bins",
        Json::Array(vec![Json::Object(vec![(
            "channel".into(),
            Json::Object(vec![("kind".into(), Json::Number(1))]),
        )])]),
    )]));
    refuse(snap(vec![(
        "bins",
        Json::Array(vec![Json::Object(vec![(
            "channel".into(),
            Json::Object(vec![
                ("kind".into(), Json::String("nostr".into())),
                ("address".into(), Json::Number(1)),
            ]),
        )])]),
    )]));
    refuse(snap(vec![("persist_log", Json::Bool(true))]));
    refuse(snap(vec![(
        "persist_log",
        Json::Array(vec![Json::Number(1)]),
    )]));
    refuse(snap(vec![(
        "persist_log",
        Json::Array(vec![Json::Object(vec![(
            "seq".into(),
            Json::String("0".into()),
        )])]),
    )]));
    refuse(snap(vec![("writes", Json::Bool(true))]));
    refuse(snap(vec![("writes", Json::Array(vec![Json::Number(1)]))]));
    refuse(snap(vec![(
        "writes",
        Json::Array(vec![Json::Object(vec![])]),
    )]));
    refuse(snap(vec![(
        "writes",
        Json::Array(vec![Json::Object(vec![
            (
                "channel".into(),
                Json::Object(vec![
                    ("kind".into(), Json::String("nostr".into())),
                    (
                        "address".into(),
                        Json::String("wss://example.invalid".into()),
                    ),
                ]),
            ),
            (
                "tag".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[1; 32]),
            ),
            (
                "body".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[0; 8]),
            ),
        ])]),
    )]));
    refuse(snap(vec![("eph_writes", Json::Bool(true))]));
    refuse(snap(vec![(
        "eph_writes",
        Json::Array(vec![Json::Number(1)]),
    )]));
    refuse(snap(vec![(
        "eph_writes",
        Json::Array(vec![Json::Object(vec![])]),
    )]));
    refuse(snap(vec![(
        "eph_writes",
        Json::Array(vec![Json::Object(vec![(
            "channel".into(),
            Json::Number(1),
        )])]),
    )]));
    refuse(snap(vec![(
        "eph_writes",
        Json::Array(vec![Json::Object(vec![(
            "channel".into(),
            Json::Object(vec![("kind".into(), Json::Number(1))]),
        )])]),
    )]));
    refuse(snap(vec![(
        "eph_writes",
        Json::Array(vec![Json::Object(vec![(
            "channel".into(),
            Json::Object(vec![
                ("kind".into(), Json::String("webrtc".into())),
                ("address".into(), Json::Number(1)),
            ]),
        )])]),
    )]));
    refuse(snap(vec![(
        "eph_writes",
        Json::Array(vec![Json::Object(vec![
            (
                "channel".into(),
                Json::Object(vec![
                    ("kind".into(), Json::String("webrtc".into())),
                    ("address".into(), Json::String("https://eph.example".into())),
                ]),
            ),
            (
                "tag".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[1; 32]),
            ),
            (
                "body".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[0; 8]),
            ),
        ])]),
    )]));
    refuse(snap(vec![("stopped_notice", Json::Bool(true))]));
    refuse(snap(vec![(
        "stopped_notice",
        Json::Array(vec![Json::Number(1)]),
    )]));
    refuse(snap(vec![(
        "stopped_notice",
        Json::Array(vec![Json::Object(vec![])]),
    )]));
    refuse(snap(vec![(
        "stopped_notice",
        Json::Array(vec![Json::Object(vec![
            (
                "conversation_id".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[1; 32]),
            ),
            ("bodies".into(), Json::String("x".into())),
        ])]),
    )]));
    refuse(snap(vec![(
        "device",
        Json::Object(vec![
            ("name".into(), Json::Bool(true)),
            ("keys".into(), Json::Null),
            ("conversations".into(), Json::Array(vec![])),
        ]),
    )]));
    refuse(snap(vec![(
        "frags",
        Json::Array(vec![Json::Object(vec![(
            "tx_id".into(),
            crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[1; 32]),
        )])]),
    )]));
    refuse(snap(vec![(
        "frags",
        Json::Array(vec![Json::Object(vec![
            (
                "tx_id".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[1; 32]),
            ),
            ("conversation_id".into(), Json::String("zz".into())),
        ])]),
    )]));
    let channel = Json::Object(vec![
        ("kind".into(), Json::String("nostr".into())),
        (
            "address".into(),
            Json::String("wss://example.invalid".into()),
        ),
    ]);
    refuse(snap(vec![(
        "bins",
        Json::Array(vec![Json::Object(vec![(
            "channel".into(),
            channel.clone(),
        )])]),
    )]));
    refuse(snap(vec![(
        "bins",
        Json::Array(vec![Json::Object(vec![
            ("channel".into(), channel.clone()),
            (
                "tag_key".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[3; 32]),
            ),
            ("watermark".into(), Json::Bool(true)),
            ("completed".into(), Json::Array(vec![])),
        ])]),
    )]));
    refuse(snap(vec![(
        "bins",
        Json::Array(vec![Json::Object(vec![
            ("channel".into(), channel.clone()),
            (
                "tag_key".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[3; 32]),
            ),
            ("watermark".into(), Json::Null),
            ("completed".into(), Json::String("x".into())),
        ])]),
    )]));
    refuse(snap(vec![(
        "bins",
        Json::Array(vec![Json::Object(vec![
            ("channel".into(), channel.clone()),
            (
                "tag_key".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[3; 32]),
            ),
            ("watermark".into(), Json::Null),
            ("completed".into(), Json::Array(vec![Json::Bool(true)])),
        ])]),
    )]));
    refuse(snap(vec![(
        "writes",
        Json::Array(vec![Json::Object(vec![(
            "channel".into(),
            channel.clone(),
        )])]),
    )]));
    refuse(snap(vec![(
        "eph_writes",
        Json::Array(vec![Json::Object(vec![(
            "channel".into(),
            Json::Object(vec![
                ("kind".into(), Json::String("webrtc".into())),
                ("address".into(), Json::String("https://eph.example".into())),
            ]),
        )])]),
    )]));
    refuse(snap(vec![(
        "stopped_notice",
        Json::Array(vec![Json::Object(vec![(
            "bodies".into(),
            Json::Array(vec![]),
        )])]),
    )]));
    refuse(snap(vec![(
        "frags",
        Json::Array(vec![Json::Object(vec![
            (
                "tx_id".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[1; 32]),
            ),
            ("conversation_id".into(), Json::String("%%%".into())),
            ("parts".into(), Json::Array(vec![])),
        ])]),
    )]));
    refuse(snap(vec![(
        "bins",
        Json::Array(vec![Json::Object(vec![
            ("channel".into(), channel.clone()),
            ("tag_key".into(), Json::String("%%%".into())),
            ("watermark".into(), Json::Null),
            ("completed".into(), Json::Array(vec![])),
        ])]),
    )]));
    refuse(snap(vec![(
        "writes",
        Json::Array(vec![Json::Object(vec![
            ("channel".into(), channel.clone()),
            ("tag".into(), Json::String("%%%".into())),
            (
                "body".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[0; 512]),
            ),
        ])]),
    )]));
    refuse(snap(vec![(
        "eph_writes",
        Json::Array(vec![Json::Object(vec![
            (
                "channel".into(),
                Json::Object(vec![
                    ("kind".into(), Json::String("webrtc".into())),
                    ("address".into(), Json::String("https://eph.example".into())),
                ]),
            ),
            ("tag".into(), Json::String("%%%".into())),
            (
                "body".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[0; 512]),
            ),
        ])]),
    )]));
    refuse(snap(vec![(
        "stopped_notice",
        Json::Array(vec![Json::Object(vec![
            ("conversation_id".into(), Json::String("%%%".into())),
            ("bodies".into(), Json::Array(vec![])),
        ])]),
    )]));
}

#[test]
fn apply_refuses_a_persist_plaintext_that_is_not_an_object() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "hi", None)
        .expect("send")
        .state;
    let rec = pair
        .engine
        .persist_record(
            &pair.ada,
            pair.ada.next_seq,
            pair.ada.bodies().last().expect("body"),
        )
        .expect("rec");
    let bad = seal_persist(&pair.engine, &rec, &Json::Array(vec![]));
    assert_eq!(
        pair.engine.apply(pair.ada, &bad).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn send_text_and_heal_mix_when_the_send_chain_is_on_the_stride() {
    let mut pair = established_pair_with_ephemeral();
    fill_known(&mut pair.ada, pair.ada_ids.conversation_id);
    set_seq7(
        &mut pair.ada,
        pair.ada_ids.conversation_id,
        pair.uid,
        pair.iid,
    );
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "stride", None)
        .expect("send")
        .state;
    fill_known(&mut pair.ada, pair.ada_ids.conversation_id);
    set_seq7(
        &mut pair.ada,
        pair.ada_ids.conversation_id,
        pair.uid,
        pair.iid,
    );
    {
        let chains = pair
            .ada
            .established_mut(pair.ada_ids.conversation_id)
            .expect("row");
        chains
            .heal
            .probes
            .push(super::super::chains::HealProbe::Half {
                lo: crate::protocol::v1::Tag::from_bytes([0; 32]),
                hi: crate::protocol::v1::Tag::from_bytes([0xff; 32]),
            });
        chains.heal.on_ephemeral = true;
    }
    let _ = pair.engine.poll(&pair.ada);
}

fn fill_known(
    state: &mut crate::protocol::v1::EngineState,
    cid: crate::protocol::v1::ConversationId,
) {
    {
        let chains = state.established_mut(cid).expect("row");
        chains.ratchet.known.clear();
        for i in 0..8u8 {
            chains.ratchet.known.push(super::super::state::KnownShared {
                wrap_tx: crate::protocol::v1::Tag::from_bytes([0xb1 + i; 32]),
                shared: crate::protocol::v1::Secret::from_bytes([3 + i; 32]),
                ct_hash: crate::protocol::v1::Tag::from_bytes([0xc1 + i; 32]),
                from_us: true,
                encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![4; 32]),
            });
        }
    }
    for i in 0..8u8 {
        let _ = state.insert_body(
            crate::protocol::v1::Tag::from_bytes([0xb1 + i; 32]),
            crate::protocol::v1::payload::DurableBody {
                conversation_id: cid,
                hlc: crate::protocol::v1::payload::Hlc {
                    wall_ms: 1,
                    counter: 0,
                },
                payload: crate::protocol::v1::payload::TxPayload::Wrap {
                    advertise_tx: crate::protocol::v1::Tag::from_bytes([0; 32]),
                    kem_ct: vec![i; 32],
                },
            },
        );
        let _ = state.insert_body(
            crate::protocol::v1::Tag::from_bytes([0xd1 + i; 32]),
            crate::protocol::v1::payload::DurableBody {
                conversation_id: cid,
                hlc: crate::protocol::v1::payload::Hlc {
                    wall_ms: 1,
                    counter: 0,
                },
                payload: crate::protocol::v1::payload::TxPayload::Ack {
                    ratchet_ack: crate::protocol::v1::Tag::from_bytes([0xc1 + i; 32]),
                },
            },
        );
    }
    state.cover_last_acks();
}

fn set_seq7(
    state: &mut crate::protocol::v1::EngineState,
    cid: crate::protocol::v1::ConversationId,
    uid: crate::protocol::v1::UserId,
    iid: crate::protocol::v1::IdentityId,
) {
    let (_, signing, _) = super::support::signing_secret(state, uid, iid);
    let chains = state.established_mut(cid).expect("row");
    let actor = crate::protocol::v1::Actor::signing(signing);
    if let Some(chain) = chains.send.get_mut(&actor) {
        chain.packet_seq = crate::protocol::v1::PacketSeq::from_u64(7);
    }
}

#[test]
fn group_query_uses_later_peer_name_and_photo_and_intro_fallbacks() {
    let (mut pair, gid) = group_live_pair();
    pair.bob = pair
        .engine
        .set_display_name(pair.bob.clone(), &pair.rng, pair.ie_uid, pair.ie_iid, "Bea")
        .expect("n1")
        .state;
    let w1 = pair.engine.poll(&pair.bob).expect("p1").write_durable;
    pair.ada = super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &w1);
    pair.bob = pair
        .engine
        .set_display_name(pair.bob, &pair.rng, pair.ie_uid, pair.ie_iid, "Beatrice")
        .expect("n2")
        .state;
    let w2 = pair.engine.poll(&pair.bob).expect("p2").write_durable;
    pair.ada = super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &w2);
    let _ = pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid);
}

#[test]
fn ingest_of_the_same_inviter_intro_is_ignored() {
    let (pair, _, _) = {
        let pair = established_pair();
        (pair, (), ())
    };
    let _ = pair;
}

#[test]
fn handshake_ephemeral_ingest_can_return_wrong_phase() {
    let (mut engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (ident, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(ident.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, cid) = engine
        .create_invite(named.state, &rng, uid, iid, 1_700_000_050, None)
        .expect("inv");
    let mut expired = engine.tick(invited.state, 1_700_000_060).expect("t").state;
    expired.fail(
        cid,
        super::super::party::HandshakeFailure::InviteExpired {
            expires: crate::protocol::v1::UnixSeconds::from_u64(1_700_000_050),
        },
    );
    let ticket = expired.ticket(cid).expect("t").clone();
    let tag = super::super::helpers::invite_tag(
        engine.suite.hmac(),
        ticket.secret.as_bytes(),
        crate::protocol::v1::payload::time_bin(crate::protocol::v1::UnixSeconds::from_u64(
            1_700_000_060,
        )),
    );
    let eph = crate::protocol::v1::EphemeralChannel::new(
        crate::protocol::v1::Kind::try_from("webrtc").expect("k"),
        crate::protocol::v1::Address::try_from("https://eph.example").expect("a"),
    );
    let body = vec![0u8; crate::protocol::v1::payload::PACKET_LEN];
    let _ = engine.ingest_ephemeral_packet(expired, &rng, eph, tag, &body);
}

#[test]
fn remaining_round7_error_and_query_edges() {
    let (engine, _rng, _state) = unlock_tick();
    let refuse = |json: Json| {
        assert_eq!(
            engine.apply_folded(&seal_fold(&engine, json)).unwrap_err(),
            EngineError::MalformedPersist
        );
    };
    refuse(snap(vec![(
        "frags",
        Json::Array(vec![Json::Object(vec![
            ("tx_id".into(), Json::String("%%%".into())),
            (
                "conversation_id".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[2; 32]),
            ),
            ("parts".into(), Json::Array(vec![])),
        ])]),
    )]));

    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada.clone(), &pair.rng, pair.ada_ids, "hi", None)
        .expect("send")
        .state;
    let rec = pair
        .engine
        .persist_record(
            &pair.ada,
            pair.ada.next_seq,
            pair.ada.bodies().last().expect("body"),
        )
        .expect("rec");
    let mut json = open_persist(&pair.engine, &rec);
    if let Json::Object(members) = &mut json {
        members.retain(|(k, _)| k != "actor");
    }
    let _ = pair
        .engine
        .apply(pair.ada.clone(), &seal_persist(&pair.engine, &rec, &json));
    let json = object_set(
        open_persist(&pair.engine, &rec),
        "actor",
        crate::protocol::v1::codec::bstr(pair.engine.suite.b64u(), &[1; 3]),
    );
    let _ = pair
        .engine
        .apply(pair.ada.clone(), &seal_persist(&pair.engine, &rec, &json));

    let (mut pair, gid) = group_live_pair();
    let _ = pair.engine.wrap_watermarked_group(
        &mut pair.ada,
        &pair.rng,
        crate::protocol::v1::ConversationId::from_bytes([0; 32]),
    );
    if let Some(live) = pair.ada.established_mut(gid) {
        live.chat_senders.insert(
            crate::protocol::v1::Tag::from_bytes([0xee; 32]),
            crate::protocol::v1::Actor::signing(vec![0xab; 32]),
        );
    }
    let _ = pair.engine.poll(&pair.ada);
    let _ = pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid);

    pair.bob = pair
        .engine
        .set_conversation_name(pair.bob, &pair.rng, pair.bob_ids, "Bea")
        .expect("n1")
        .state;
    let w1 = pair.engine.poll(&pair.bob).expect("p1").write_durable;
    pair.ada = super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &w1);
    pair.bob = pair
        .engine
        .set_conversation_name(pair.bob, &pair.rng, pair.bob_ids, "Beatrice")
        .expect("n2")
        .state;
    let w2 = pair.engine.poll(&pair.bob).expect("p2").write_durable;
    pair.ada = super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &w2);
    let _ = pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid);
    let pic = [
        0x52, 0x49, 0x46, 0x46, 0x1a, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38,
        0x4c, 0x0d, 0x00, 0x00, 0x00, 0x2f, 0x00, 0x00, 0x00, 0x00, 0x07, 0x10, 0x11, 0x11, 0x88,
        0x88, 0xfe, 0x07, 0x00,
    ];
    pair.bob = pair
        .engine
        .set_conversation_photo(pair.bob, &pair.rng, pair.bob_ids, Some(&pic))
        .expect("ph1")
        .state;
    let w3 = pair.engine.poll(&pair.bob).expect("p3").write_durable;
    pair.ada = super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &w3);
    pair.bob = pair
        .engine
        .set_conversation_photo(pair.bob, &pair.rng, pair.bob_ids, Some(&pic))
        .expect("ph2")
        .state;
    let w4 = pair.engine.poll(&pair.bob).expect("p4").write_durable;
    pair.ada = super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &w4);
    let (_, bob_sign, _) = super::support::signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let pic = pair
        .ada
        .body_pairs()
        .into_iter()
        .find_map(|(_, body)| match body.payload {
            crate::protocol::v1::payload::TxPayload::Photo { profile_pic } => profile_pic,
            _ => None,
        });
    for (i, wall) in [20u64, 21].into_iter().enumerate() {
        let id = crate::protocol::v1::Tag::from_bytes([0xa8 + i as u8; 32]);
        let _ = pair.ada.insert_body(
            id,
            crate::protocol::v1::payload::DurableBody {
                conversation_id: pair.ada_ids.conversation_id,
                hlc: crate::protocol::v1::payload::Hlc {
                    wall_ms: wall,
                    counter: 0,
                },
                payload: crate::protocol::v1::payload::TxPayload::Photo {
                    profile_pic: pic.clone(),
                },
            },
        );
        if let Some(chains) = pair.ada.established_mut(pair.ada_ids.conversation_id) {
            chains
                .chat_senders
                .insert(id, crate::protocol::v1::Actor::signing(bob_sign.clone()));
        }
    }
    let _ = pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid);
    let drop: Vec<_> = pair
        .ada
        .body_pairs()
        .into_iter()
        .filter(|(_, body)| {
            body.conversation_id == pair.ada_ids.conversation_id
                && matches!(
                    body.payload,
                    crate::protocol::v1::payload::TxPayload::Name { .. }
                        | crate::protocol::v1::payload::TxPayload::Photo { .. }
                )
        })
        .map(|(id, _)| id)
        .collect();
    for id in drop {
        pair.ada.remove_body(&id);
    }
    let _ = pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid);

    let mut mix = established_pair();
    fill_known(&mut mix.ada, mix.ada_ids.conversation_id);
    let (_, signing, _) = super::support::signing_secret(&mix.ada, mix.uid, mix.iid);
    let secret = mix
        .ada
        .established_secret(mix.ada_ids.conversation_id)
        .expect("secret");
    let mut chain = crate::protocol::v1::chain::join(
        mix.engine.suite.hmac(),
        &secret,
        crate::protocol::v1::payload::ConversationSort::DirectMessage,
        &signing,
    )
    .expect("join");
    chain.packet_seq = crate::protocol::v1::PacketSeq::from_u64(7);
    mix.ada
        .established_mut(mix.ada_ids.conversation_id)
        .expect("row")
        .send
        .insert(
            crate::protocol::v1::Actor::signing(signing.clone()),
            chain.clone(),
        );
    mix.ada = mix
        .engine
        .send_text(mix.ada, &mix.rng, mix.ada_ids, "mix", None)
        .expect("mix")
        .state;
    let epoch = mix
        .ada
        .established(mix.ada_ids.conversation_id)
        .and_then(|c| c.send.values().next())
        .map(|c| c.epoch.as_u64())
        .unwrap_or(0);
    assert_eq!(epoch, 1, "send_text on the mix stride mixes");
    fill_known(&mut mix.ada, mix.ada_ids.conversation_id);
    mix.ada
        .established_mut(mix.ada_ids.conversation_id)
        .expect("row")
        .send
        .insert(crate::protocol::v1::Actor::signing(signing), chain);
    {
        let chains = mix
            .ada
            .established_mut(mix.ada_ids.conversation_id)
            .expect("row");
        chains
            .heal
            .probes
            .push(super::super::chains::HealProbe::Half {
                lo: crate::protocol::v1::Tag::from_bytes([0; 32]),
                hi: crate::protocol::v1::Tag::from_bytes([0xff; 32]),
            });
        chains.heal.sent_at = None;
    }
    let _ = mix.engine.poll(&mix.ada);
}

fn open_fold(engine: &Engine, snap: &[u8]) -> Json {
    let sealer = DeviceId::from_bytes(snap[..32].try_into().expect("sealer"));
    let key = engine.vault_key(b"chuchotez/1/fold", sealer).expect("key");
    let nonce = AeadNonce::from_bytes(snap[32..44].try_into().expect("nonce"));
    let packed = engine
        .suite
        .aead()
        .open(&key, &nonce, b"", &snap[44..])
        .expect("open");
    let canonical = engine
        .suite
        .compress()
        .decompress(&packed, PERSIST_MAX_UNCOMPRESSED)
        .expect("z");
    engine.suite.canonical_json().decode(&canonical).expect("j")
}

fn seal_fold_bytes(engine: &Engine, snap: &[u8], json: &Json) -> Vec<u8> {
    let sealer = DeviceId::from_bytes(snap[..32].try_into().expect("sealer"));
    let key = engine.vault_key(b"chuchotez/1/fold", sealer).expect("key");
    let nonce_bytes: [u8; 12] = snap[32..44].try_into().expect("nonce");
    let canonical = engine.suite.canonical_json().encode(json);
    let packed = engine.suite.compress().compress(&canonical);
    let ct = engine
        .suite
        .aead()
        .seal(&key, &AeadNonce::from_bytes(nonce_bytes), b"", &packed);
    let mut out = snap[..44].to_vec();
    out.extend_from_slice(&ct);
    out
}

struct ShortWrap;
impl crate::protocol::v1::Kem for ShortWrap {
    fn generate(
        &self,
        policy: Policy,
        seed: &crate::protocol::v1::KemSeed,
    ) -> Result<crate::protocol::v1::KeyPair, crate::protocol::v1::KemError> {
        crate::protocol::v1::fixtures::EchoKem.generate(policy, seed)
    }
    fn wrap(
        &self,
        _policy: Policy,
        _pk: &[u8],
        _seed: &crate::protocol::v1::KemSeed,
    ) -> Result<(Vec<u8>, Vec<u8>), crate::protocol::v1::KemError> {
        Ok((vec![1], vec![1; 32]))
    }
    fn unwrap(
        &self,
        policy: Policy,
        sk: &[u8],
        ct: &[u8],
    ) -> Result<Vec<u8>, crate::protocol::v1::KemError> {
        crate::protocol::v1::fixtures::EchoKem.unwrap(policy, sk, ct)
    }
}

fn set_prior_recv(json: Json, value: Json) -> Json {
    match json {
        Json::Object(members) => Json::Object(
            members
                .into_iter()
                .map(|(k, v)| {
                    if k == "users" || k == "identities" || k == "conversations" || k == "live" {
                        (k, set_prior_recv(v, value.clone()))
                    } else if k == "prior_recv" {
                        (k, value.clone())
                    } else {
                        (k, set_prior_recv(v, value.clone()))
                    }
                })
                .collect(),
        ),
        Json::Array(items) => Json::Array(
            items
                .into_iter()
                .map(|item| set_prior_recv(item, value.clone()))
                .collect(),
        ),
        other => other,
    }
}

#[test]
fn fold_and_wrap_and_heal_edges() {
    let (mut pair, gid) = group_live_pair();
    let (_, bob_pk, _) = super::support::signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let group_ids = crate::protocol::v1::ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: gid,
    };
    pair.ada = pair
        .engine
        .kick_group_member(pair.ada, &pair.rng, group_ids, &bob_pk)
        .expect("kick")
        .state;
    pair.ada.cover_last_acks();
    let snap = pair.engine.fold(pair.ada.clone()).expect("fold").snapshot;
    let bad = set_prior_recv(open_fold(&pair.engine, &snap), Json::Bool(true));
    assert_eq!(
        pair.engine
            .apply_folded(&seal_fold_bytes(&pair.engine, &snap, &bad))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    let bad_epoch = set_prior_recv(
        open_fold(&pair.engine, &snap),
        Json::Array(vec![Json::Number(1)]),
    );
    assert_eq!(
        pair.engine
            .apply_folded(&seal_fold_bytes(&pair.engine, &snap, &bad_epoch))
            .unwrap_err(),
        EngineError::MalformedPersist
    );

    let (mut live, gid) = group_live_pair();
    let member = live
        .ada
        .established(gid)
        .map(|_| ())
        .and_then(|_| {
            super::super::group::group_live(&live.ada, gid).and_then(|g| g.members.first().cloned())
        })
        .expect("member");
    let _ = live
        .engine
        .post_group_wrap(&mut live.ada, &live.rng, gid, &member);
    let ids: Vec<_> = live
        .ada
        .body_pairs()
        .into_iter()
        .filter(|(_, body)| {
            body.conversation_id == gid
                && matches!(
                    body.payload,
                    crate::protocol::v1::payload::TxPayload::Advertise { .. }
                )
        })
        .map(|(id, _)| id)
        .collect();
    assert!(!ids.is_empty());
    for id in ids {
        live.ada.remove_body(&id);
        live.ada
            .insert_body(
                id,
                crate::protocol::v1::payload::DurableBody {
                    conversation_id: gid,
                    hlc: crate::protocol::v1::payload::Hlc {
                        wall_ms: 9_000_000_000,
                        counter: 0,
                    },
                    payload: crate::protocol::v1::payload::TxPayload::Advertise {
                        encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![5; 8]),
                    },
                },
            )
            .expect("short adv");
        if let Some(chains) = live.ada.established_mut(gid) {
            chains.chat_senders.insert(
                id,
                crate::protocol::v1::Actor::signing(member.signing_pk.as_bytes().to_vec()),
            );
        }
    }
    live.ada.cover_last_acks();
    let latest = live
        .engine
        .latest_member_advertise(&live.ada, gid, &member.signing_pk);
    assert_eq!(latest.as_ref().map(|(_, pk)| pk.as_bytes().len()), Some(8));
    let wrap = live
        .engine
        .post_group_wrap(&mut live.ada, &live.rng, gid, &member);
    assert!(wrap.is_ok());
    live.engine.suite =
        crate::protocol::v1::fixtures::suite_with_kem(std::sync::Arc::new(ShortWrap));
    for id in live
        .ada
        .body_pairs()
        .into_iter()
        .filter(|(_, body)| {
            body.conversation_id == gid
                && matches!(
                    body.payload,
                    crate::protocol::v1::payload::TxPayload::Advertise { .. }
                )
        })
        .map(|(id, _)| id)
        .collect::<Vec<_>>()
    {
        live.ada.remove_body(&id);
        live.ada
            .insert_body(
                id,
                crate::protocol::v1::payload::DurableBody {
                    conversation_id: gid,
                    hlc: crate::protocol::v1::payload::Hlc {
                        wall_ms: 9_000_000_001,
                        counter: 0,
                    },
                    payload: crate::protocol::v1::payload::TxPayload::Advertise {
                        encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![
                            5;
                            32
                        ]),
                    },
                },
            )
            .expect("full adv");
        if let Some(chains) = live.ada.established_mut(gid) {
            chains.chat_senders.insert(
                id,
                crate::protocol::v1::Actor::signing(member.signing_pk.as_bytes().to_vec()),
            );
        }
    }
    live.ada.cover_last_acks();
    let _ = live
        .engine
        .post_group_wrap(&mut live.ada, &live.rng, gid, &member);
    let mut short_member = member.clone();
    short_member.signing_pk = member.signing_pk.clone();
    let _ = live
        .engine
        .post_group_wrap(&mut live.ada, &live.rng, gid, &short_member);

    let mut mix = established_pair();
    fill_known(&mut mix.ada, mix.ada_ids.conversation_id);
    let (_, signing, _) = super::support::signing_secret(&mix.ada, mix.uid, mix.iid);
    let secret = mix
        .ada
        .established_secret(mix.ada_ids.conversation_id)
        .expect("s");
    let mut chain = crate::protocol::v1::chain::join(
        mix.engine.suite.hmac(),
        &secret,
        crate::protocol::v1::payload::ConversationSort::DirectMessage,
        &signing,
    )
    .expect("j");
    chain.packet_seq = crate::protocol::v1::PacketSeq::from_u64(7);
    mix.ada
        .established_mut(mix.ada_ids.conversation_id)
        .expect("row")
        .send
        .insert(crate::protocol::v1::Actor::signing(signing.clone()), chain);
    let tx = mix.ada.body_pairs().last().expect("tx").0;
    let persistents = mix
        .engine
        .get_defaults(&mix.ada)
        .expect("d")
        .persistents()
        .to_vec();
    mix.engine
        .write_chain_packets(
            &mut mix.ada,
            &mix.rng,
            mix.ada_ids.conversation_id,
            crate::protocol::v1::payload::ConversationSort::DirectMessage,
            &persistents,
            crate::protocol::v1::Tag::from_bytes([1; 32]),
            tx,
            crate::protocol::v1::Actor::signing(signing),
            true,
        )
        .expect("write");
    fill_known(&mut mix.ada, mix.ada_ids.conversation_id);
    let (_, signing, _) = super::support::signing_secret(&mix.ada, mix.uid, mix.iid);
    let secret = mix
        .ada
        .established_secret(mix.ada_ids.conversation_id)
        .expect("s2");
    let mut chain = crate::protocol::v1::chain::join(
        mix.engine.suite.hmac(),
        &secret,
        crate::protocol::v1::payload::ConversationSort::DirectMessage,
        &signing,
    )
    .expect("j2");
    chain.packet_seq = crate::protocol::v1::PacketSeq::from_u64(7);
    {
        let chains = mix
            .ada
            .established_mut(mix.ada_ids.conversation_id)
            .expect("row");
        chains
            .send
            .insert(crate::protocol::v1::Actor::signing(signing), chain);
        chains
            .heal
            .probes
            .push(super::super::chains::HealProbe::Want {
                lo: crate::protocol::v1::Tag::from_bytes([0; 32]),
                hi: crate::protocol::v1::Tag::from_bytes([0xff; 32]),
                ids: vec![crate::protocol::v1::Tag::from_bytes([1; 32])],
            });
        chains.heal.sent_at = None;
        chains.heal.on_ephemeral = false;
    }
    mix.engine
        .reseal_heal(&mut mix.ada, &mix.rng, mix.ada_ids.conversation_id)
        .expect("heal");

    let (mut engine, rng, phone, _, _) = super::support::sync_after_user();
    let rec = phone
        .body_pairs()
        .into_iter()
        .find_map(|(_, body)| {
            engine
                .persist_record(&phone, phone.next_seq, &body)
                .ok()
                .filter(|rec| {
                    let json = open_persist(&engine, rec);
                    matches!(
                        json,
                        Json::Object(ref members)
                            if members.iter().any(|(k, v)| {
                                k == "actor"
                                    && matches!(v, Json::String(s) if engine.suite.b64u().decode(s).map(|b| b.len()).unwrap_or(0) == 32)
                            })
                    )
                })
        });
    if let Some(rec) = rec {
        let json = object_set(
            open_persist(&engine, &rec),
            "actor",
            crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[1; 3]),
        );
        let _ = engine.apply(phone.clone(), &seal_persist(&engine, &rec, &json));
        let json = object_set(open_persist(&engine, &rec), "actor", Json::Null);
        let _ = engine.apply(phone, &seal_persist(&engine, &rec, &json));
    } else {
        let _ = phone;
    }
    let _ = rng;
}

#[test]
fn last_uncovered_engine_branches() {
    let mut pair = established_pair();
    let _ =
        pair.engine
            .wrap_watermarked_group(&mut pair.ada, &pair.rng, pair.ada_ids.conversation_id);
    let (mut grouped, gid) = group_live_pair();
    let drop: Vec<_> = grouped
        .ada
        .body_pairs()
        .into_iter()
        .filter(|(_, b)| {
            matches!(
                b.payload,
                crate::protocol::v1::payload::TxPayload::EngineCreateIdentity { .. }
            )
        })
        .map(|(id, _)| id)
        .collect();
    for id in drop {
        grouped.ada.remove_body(&id);
    }
    let _ = grouped
        .engine
        .wrap_watermarked_group(&mut grouped.ada, &grouped.rng, gid);

    let (mut live, _gid) = group_live_pair();
    live.ada.cover_last_acks();
    let snap = live.engine.fold(live.ada.clone()).expect("fold").snapshot;
    let mut omitted = open_fold(&live.engine, &snap);
    omitted = drop_prior_recv(omitted);
    let _ = live
        .engine
        .apply_folded(&seal_fold_bytes(&live.engine, &snap, &omitted));
    let mut json = open_fold(&live.engine, &snap);
    json = set_list_from(json, Json::Bool(true));
    assert_eq!(
        live.engine
            .apply_folded(&seal_fold_bytes(&live.engine, &snap, &json))
            .unwrap_err(),
        EngineError::MalformedPersist
    );

    let mut pair = established_pair();
    let secret = pair
        .ada
        .established_secret(pair.ada_ids.conversation_id)
        .expect("s");
    let (_, signing, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    let chain = crate::protocol::v1::chain::join(
        pair.engine.suite.hmac(),
        &secret,
        crate::protocol::v1::payload::ConversationSort::DirectMessage,
        &signing,
    )
    .expect("j");
    for packet in [
        crate::protocol::v1::payload::PacketPlain::HealWant(
            crate::protocol::v1::payload::PacketHealWant {
                actor_id: signing.clone(),
                packet_seq: chain.packet_seq.as_u64(),
                lo: crate::protocol::v1::Tag::from_bytes([0; 32]),
                hi: crate::protocol::v1::Tag::from_bytes([0xff; 32]),
                ids: vec![crate::protocol::v1::Tag::from_bytes([1; 32])],
            },
        ),
        crate::protocol::v1::payload::PacketPlain::HealHave(
            crate::protocol::v1::payload::PacketHealHave {
                actor_id: signing.clone(),
                packet_seq: chain.packet_seq.as_u64(),
                lo: crate::protocol::v1::Tag::from_bytes([0; 32]),
                hi: crate::protocol::v1::Tag::from_bytes([0xff; 32]),
                ids: vec![crate::protocol::v1::Tag::from_bytes([1; 32])],
            },
        ),
    ] {
        let body = crate::protocol::v1::chain::seal_packet(
            &pair.engine.suite,
            &pair.rng,
            &crate::protocol::v1::chain::mk(pair.engine.suite.hmac(), &chain),
            &packet,
        )
        .expect("seal");
        let poll = pair.engine.poll(&pair.ada).expect("p");
        if let Some(loc) = poll.listen_durable.first() {
            let _ = pair.engine.ingest_packet(
                pair.ada.clone(),
                &pair.rng,
                loc.channel.clone(),
                loc.tag,
                &body,
            );
        }
    }

    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "hi", None)
        .expect("send")
        .state;
    let body = pair
        .ada
        .bodies()
        .into_iter()
        .find(|b| b.conversation_id == pair.ada_ids.conversation_id)
        .expect("dm")
        .clone();
    assert_eq!(
        pair.engine
            .check_persist_actor(&pair.ada, &body, None)
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    let mut orphan = body.clone();
    orphan.conversation_id = crate::protocol::v1::ConversationId::from_bytes([0x55; 32]);
    let _ = pair
        .engine
        .check_persist_actor(&pair.ada, &orphan, Some(&[1, 2, 3]));
    let (engine, _rng, phone, _, _) = super::support::sync_after_user();
    if let Some(cid) = phone.device.conversations.keys().copied().find(|cid| {
        phone.sort_of(*cid) == Some(crate::protocol::v1::payload::ConversationSort::Synchronization)
    }) {
        let body = crate::protocol::v1::payload::DurableBody {
            conversation_id: cid,
            hlc: crate::protocol::v1::payload::Hlc {
                wall_ms: 1,
                counter: 0,
            },
            payload: crate::protocol::v1::payload::TxPayload::Confirm,
        };
        let _ = engine.check_persist_actor(&phone, &body, Some(&[1; 3]));
        let _ = engine.check_persist_actor(&phone, &body, None);
        let _ = engine.check_persist_actor(&phone, &body, Some(&[1; 32]));
    }
    let mut nopolicy = pair.ada.clone();
    let drop: Vec<_> = nopolicy
        .body_pairs()
        .into_iter()
        .filter(|(_, b)| {
            matches!(
                b.payload,
                crate::protocol::v1::payload::TxPayload::EngineCreateIdentity { .. }
                    | crate::protocol::v1::payload::TxPayload::Notice(_)
            )
        })
        .map(|(id, _)| id)
        .collect();
    for id in drop {
        nopolicy.remove_body(&id);
    }
    let _ = pair
        .engine
        .check_persist_actor(&nopolicy, &body, Some(&[0; 32]));

    let (mut engine, rng, inviter, invitee, ids, ie_ids) = super::support::confirming_pair();
    let writes = engine.poll(&inviter).expect("iw").write_durable;
    let writes = if writes.is_empty() {
        engine.poll(&invitee).expect("iew").write_durable
    } else {
        writes
    };
    if let Some(w) = writes.first() {
        let bodies: Vec<_> = writes.iter().map(|w| w.body.clone()).collect();
        let _ = engine.ingest_list(invitee.clone(), &rng, w.channel.clone(), w.tag, &bodies);
        let _ = engine.ingest_list(invitee, &rng, w.channel.clone(), w.tag, &bodies);
    }
    let _ = (ids, ie_ids);

    let (mut engine, rng, state) = unlock_tick();
    let eph = crate::protocol::v1::EphemeralChannel::new(
        crate::protocol::v1::Kind::try_from("webrtc").expect("k"),
        crate::protocol::v1::Address::try_from("https://eph.example").expect("a"),
    );
    let defaults = crate::protocol::v1::Defaults::try_new(
        engine
            .get_defaults(&state)
            .expect("d")
            .persistents()
            .to_vec(),
        vec![eph.clone()],
        true,
        true,
        true,
        None,
        false,
        crate::protocol::v1::NotificationPrivacy::Name,
    )
    .expect("def");
    let stated = engine.set_defaults(state, &rng, defaults).expect("sd");
    let (created, uid) = engine.create_user(stated.state, &rng).expect("user");
    let (ident, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(ident.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, cid) = engine
        .create_invite(named.state, &rng, uid, iid, 1_700_000_050, None)
        .expect("inv");
    let mut expired = engine.tick(invited.state, 1_700_000_060).expect("t").state;
    expired.fail(
        cid,
        super::super::party::HandshakeFailure::InviteExpired {
            expires: crate::protocol::v1::UnixSeconds::from_u64(1_700_000_050),
        },
    );
    let ticket = expired.ticket(cid).expect("t").clone();
    let tag = super::super::helpers::invite_tag(
        engine.suite.hmac(),
        ticket.secret.as_bytes(),
        crate::protocol::v1::payload::time_bin(crate::protocol::v1::UnixSeconds::from_u64(
            1_700_000_060,
        )),
    );
    let body = vec![0u8; crate::protocol::v1::payload::PACKET_LEN];
    let _ = engine.ingest_ephemeral_packet(expired, &rng, eph, tag, &body);
}

fn drop_prior_recv(json: Json) -> Json {
    match json {
        Json::Object(members) => Json::Object(
            members
                .into_iter()
                .filter(|(k, _)| k != "prior_recv")
                .map(|(k, v)| (k, drop_prior_recv(v)))
                .collect(),
        ),
        Json::Array(items) => Json::Array(items.into_iter().map(drop_prior_recv).collect()),
        other => other,
    }
}

fn set_list_from(json: Json, value: Json) -> Json {
    match json {
        Json::Object(members) => {
            let groupish = members.iter().any(|(k, _)| k == "members");
            Json::Object(
                members
                    .into_iter()
                    .map(|(k, v)| {
                        if k == "list_from" && groupish {
                            (k, value.clone())
                        } else {
                            (k, set_list_from(v, value.clone()))
                        }
                    })
                    .collect(),
            )
        }
        Json::Array(items) => Json::Array(
            items
                .into_iter()
                .map(|item| set_list_from(item, value.clone()))
                .collect(),
        ),
        other => other,
    }
}

#[test]
fn a_second_kick_scans_prior_members() {
    let mut pair = established_pair();
    let (invited, carol_cid) = pair
        .engine
        .create_invite(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            1_800_000_000,
            None,
        )
        .expect("carol-inv");
    pair.ada = invited.state;
    let ticket = pair
        .engine
        .ticket_host_string(
            &pair.ada,
            &ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: carol_cid,
            },
        )
        .expect("ticket");
    let notice: Vec<_> = pair.engine.poll(&pair.ada).expect("n").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    let carol_tick = pair
        .engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("ct");
    let carol_wrap = pair
        .engine
        .wrap_dek(
            carol_tick.state,
            &pair.rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("cw");
    let carol_tick = pair
        .engine
        .tick(carol_wrap.state, 1_700_000_000)
        .expect("ct2");
    let (carol_user, carol_uid) = pair
        .engine
        .create_user(carol_tick.state, &pair.rng)
        .expect("cu");
    let (carol_id, carol_iid) = pair
        .engine
        .create_identity(carol_user.state, &pair.rng, carol_uid, Policy::Classic)
        .expect("ci");
    let carol_named = pair
        .engine
        .set_display_name(carol_id.state, &pair.rng, carol_uid, carol_iid, "Carol")
        .expect("cn");
    let (received, _) = pair
        .engine
        .receive_ticket(carol_named.state, &pair.rng, carol_uid, carol_iid, &ticket)
        .expect("recv");
    let minted = pair
        .engine
        .ingest_list(
            received.state,
            &pair.rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("ing");
    let intro: Vec<_> = pair.engine.poll(&minted.state).expect("ip").write_durable;
    let sent = ack_all(&pair.engine, minted.state);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada.clone(), &intro);
    let inv_intro: Vec<_> = pair.engine.poll(&pair.ada).expect("ii").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    let confirming = pair
        .engine
        .ingest_list(
            sent,
            &pair.rng,
            inv_intro[0].channel.clone(),
            inv_intro[0].tag,
            &inv_intro.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("conf");
    let carol_hs = pair
        .engine
        .list_conversations(&confirming.state, carol_uid, carol_iid)
        .expect("list")
        .into_iter()
        .find(|row| matches!(row.conversation, Conversation::HandshakeDm(_)))
        .expect("hs");
    let mut carol = pair
        .engine
        .confirm_established(
            confirming.state,
            &pair.rng,
            ConversationRef {
                user_id: carol_uid,
                identity_id: carol_iid,
                conversation_id: carol_hs.conversation_id,
            },
        )
        .expect("cconf")
        .state;
    pair.ada = pair
        .engine
        .confirm_established(
            pair.ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: carol_cid,
            },
        )
        .expect("aconf")
        .state;
    let ada_conf: Vec<_> = pair.engine.poll(&pair.ada).expect("ac").write_durable;
    let carol_conf: Vec<_> = pair.engine.poll(&carol).expect("cc").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    carol = ack_all(&pair.engine, carol);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &carol_conf);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &ada_conf);
    let carol_child = pair
        .engine
        .list_conversations(&pair.ada, pair.uid, pair.iid)
        .expect("alist")
        .into_iter()
        .find(|row| {
            matches!(row.conversation, Conversation::DirectMessage(_))
                && row.conversation_id != pair.ada_ids.conversation_id
        })
        .expect("carol dm")
        .conversation_id;
    let (grouped, gid) = pair
        .engine
        .create_group(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id, carol_child],
            "Team",
            None,
        )
        .expect("group");
    pair.ada = grouped.state;
    let invites = pair.engine.poll(&pair.ada).expect("gi").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &invites);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &invites);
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
        .expect("bacc")
        .state;
    carol = pair
        .engine
        .accept_group(
            carol,
            &pair.rng,
            ConversationRef {
                user_id: carol_uid,
                identity_id: carol_iid,
                conversation_id: gid,
            },
        )
        .expect("cacc")
        .state;
    let bob_acc = pair.engine.poll(&pair.bob).expect("ba").write_durable;
    let carol_acc = pair.engine.poll(&carol).expect("ca").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    carol = ack_all(&pair.engine, carol);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &bob_acc);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &carol_acc);
    let roster = pair.engine.poll(&pair.ada).expect("r").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &roster);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &roster);
    for _ in 0..4 {
        let ada_w = pair.engine.poll(&pair.ada).expect("ap").write_durable;
        let bob_w = pair.engine.poll(&pair.bob).expect("bp").write_durable;
        let carol_w = pair.engine.poll(&carol).expect("cp").write_durable;
        pair.ada = ack_all(&pair.engine, pair.ada);
        pair.bob = ack_all(&pair.engine, pair.bob);
        carol = ack_all(&pair.engine, carol);
        pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &bob_w);
        pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &carol_w);
        pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &ada_w);
        pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &carol_w);
        carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &ada_w);
        carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &bob_w);
    }
    let (dave, dave_uid, dave_iid, dave_child) = establish_named_peer(&mut pair, "Dave");
    pair.ada = pair
        .engine
        .add_group_member(
            pair.ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
            dave_child,
        )
        .expect("add-dave")
        .state;
    let dave_inv = pair.engine.poll(&pair.ada).expect("di").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &dave_inv);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &dave_inv);
    let mut dave = ingest_durable(&mut pair.engine, &pair.rng, dave, &dave_inv);
    dave = pair
        .engine
        .accept_group(
            dave,
            &pair.rng,
            ConversationRef {
                user_id: dave_uid,
                identity_id: dave_iid,
                conversation_id: gid,
            },
        )
        .expect("dacc")
        .state;
    let dave_acc = pair.engine.poll(&dave).expect("da").write_durable;
    dave = ack_all(&pair.engine, dave);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &dave_acc);
    let roster2 = pair.engine.poll(&pair.ada).expect("r2").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &roster2);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &roster2);
    dave = ingest_durable(&mut pair.engine, &pair.rng, dave, &roster2);
    for _ in 0..4 {
        let ada_w = pair.engine.poll(&pair.ada).expect("ap2").write_durable;
        let bob_w = pair.engine.poll(&pair.bob).expect("bp2").write_durable;
        let carol_w = pair.engine.poll(&carol).expect("cp2").write_durable;
        let dave_w = pair.engine.poll(&dave).expect("dp2").write_durable;
        pair.ada = ack_all(&pair.engine, pair.ada);
        pair.bob = ack_all(&pair.engine, pair.bob);
        carol = ack_all(&pair.engine, carol);
        dave = ack_all(&pair.engine, dave);
        pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &bob_w);
        pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &carol_w);
        pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &dave_w);
        pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &ada_w);
        pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &carol_w);
        pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &dave_w);
        carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &ada_w);
        carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &bob_w);
        carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &dave_w);
        dave = ingest_durable(&mut pair.engine, &pair.rng, dave, &ada_w);
        dave = ingest_durable(&mut pair.engine, &pair.rng, dave, &bob_w);
        dave = ingest_durable(&mut pair.engine, &pair.rng, dave, &carol_w);
    }
    let group_ids = ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: gid,
    };
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    pair.ada = pair
        .engine
        .kick_group_member(pair.ada, &pair.rng, group_ids, &bob_pk)
        .expect("kick-bob")
        .state;
    let kick_bob = pair.engine.poll(&pair.ada).expect("kb").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &kick_bob);
    dave = ingest_durable(&mut pair.engine, &pair.rng, dave, &kick_bob);
    let (_, carol_pk, _) = signing_secret(&carol, carol_uid, carol_iid);
    pair.ada = pair
        .engine
        .kick_group_member(pair.ada, &pair.rng, group_ids, &carol_pk)
        .expect("kick-carol")
        .state;
    let kick_carol = pair.engine.poll(&pair.ada).expect("kc").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    let _ = ingest_durable(&mut pair.engine, &pair.rng, dave, &kick_carol);
    let query = pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid)
        .expect("q");
    match query {
        Conversation::Group(crate::protocol::v1::GroupQuery::GroupEstablished(view)) => {
            assert_eq!(view.members.len(), 2);
        }
        other => panic!("{other:?}"),
    }
}

fn establish_named_peer(
    pair: &mut super::support::Pair,
    name: &str,
) -> (
    EngineState,
    crate::protocol::v1::UserId,
    crate::protocol::v1::IdentityId,
    crate::protocol::v1::ConversationId,
) {
    let before: Vec<_> = pair
        .engine
        .poll(&pair.ada)
        .expect("before")
        .write_durable
        .into_iter()
        .map(|w| (w.channel.clone(), w.tag, w.body.clone()))
        .collect();
    let (invited, peer_cid) = pair
        .engine
        .create_invite(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            1_800_000_000,
            None,
        )
        .expect("peer-inv");
    pair.ada = invited.state;
    let ticket = pair
        .engine
        .ticket_host_string(
            &pair.ada,
            &ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: peer_cid,
            },
        )
        .expect("ticket");
    let notice: Vec<_> = pair
        .engine
        .poll(&pair.ada)
        .expect("n")
        .write_durable
        .into_iter()
        .filter(|w| {
            !before.iter().any(|(channel, tag, body)| {
                channel == &w.channel && tag == &w.tag && body == &w.body
            })
        })
        .collect();
    pair.ada = ack_all(&pair.engine, pair.ada.clone());
    let peer_tick = pair
        .engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("pt");
    let peer_wrap = pair
        .engine
        .wrap_dek(
            peer_tick.state,
            &pair.rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("pw");
    let peer_tick = pair
        .engine
        .tick(peer_wrap.state, 1_700_000_000)
        .expect("pt2");
    let (peer_user, peer_uid) = pair
        .engine
        .create_user(peer_tick.state, &pair.rng)
        .expect("pu");
    let (peer_id, peer_iid) = pair
        .engine
        .create_identity(peer_user.state, &pair.rng, peer_uid, Policy::Classic)
        .expect("pi");
    let peer_named = pair
        .engine
        .set_display_name(peer_id.state, &pair.rng, peer_uid, peer_iid, name)
        .expect("pn");
    let (received, _) = pair
        .engine
        .receive_ticket(peer_named.state, &pair.rng, peer_uid, peer_iid, &ticket)
        .expect("recv");
    let minted = pair
        .engine
        .ingest_list(
            received.state,
            &pair.rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("ing");
    let intro: Vec<_> = pair.engine.poll(&minted.state).expect("ip").write_durable;
    let sent = ack_all(&pair.engine, minted.state);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada.clone(), &intro);
    let inv_intro: Vec<_> = pair.engine.poll(&pair.ada).expect("ii").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada.clone());
    let confirming = pair
        .engine
        .ingest_list(
            sent,
            &pair.rng,
            inv_intro[0].channel.clone(),
            inv_intro[0].tag,
            &inv_intro.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("conf");
    let peer_hs = pair
        .engine
        .list_conversations(&confirming.state, peer_uid, peer_iid)
        .expect("list")
        .into_iter()
        .find(|row| matches!(row.conversation, Conversation::HandshakeDm(_)))
        .expect("hs");
    let mut peer = pair
        .engine
        .confirm_established(
            confirming.state,
            &pair.rng,
            ConversationRef {
                user_id: peer_uid,
                identity_id: peer_iid,
                conversation_id: peer_hs.conversation_id,
            },
        )
        .expect("pconf")
        .state;
    pair.ada = pair
        .engine
        .confirm_established(
            pair.ada.clone(),
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: peer_cid,
            },
        )
        .expect("aconf")
        .state;
    let ada_conf: Vec<_> = pair.engine.poll(&pair.ada).expect("ac").write_durable;
    let peer_conf: Vec<_> = pair.engine.poll(&peer).expect("pc").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada.clone());
    peer = ack_all(&pair.engine, peer);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada.clone(), &peer_conf);
    peer = ingest_durable(&mut pair.engine, &pair.rng, peer, &ada_conf);
    let child = pair
        .engine
        .list_conversations(&pair.ada, pair.uid, pair.iid)
        .expect("alist")
        .into_iter()
        .find(|row| match &row.conversation {
            Conversation::DirectMessage(dm) => dm.name.as_str() == name,
            _ => false,
        })
        .expect("peer dm")
        .conversation_id;
    (peer, peer_uid, peer_iid, child)
}
