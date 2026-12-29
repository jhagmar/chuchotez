use super::super::{ConversationRef, Engine, EngineState, FOLD_VERSION};
use crate::protocol::v1::fixtures::CounterRng;
use crate::protocol::v1::payload::{DurableBody, Hlc, TxPayload};
use crate::protocol::v1::{
    AEAD_NONCE_LEN, Actor, AeadNonce, ConversationId, EngineError, Json, Policy, Secret,
    UnixSeconds, UnlockSecret,
};

#[test]
fn watermark_expire_live_ack_and_fold_fields() {
    use super::super::super::chain::{join, mk, seal_packet};
    use super::super::super::payload::{
        ConversationSort, PacketPlain, PacketTyping, PacketXorAck, TxMedia, TxText,
    };
    use crate::protocol::v1::fixtures::{sample_durable, test_suite};
    use crate::protocol::v1::{
        Address, Defaults, EphemeralChannel, Kind, NotificationPrivacy, Tag,
    };
    let eph = EphemeralChannel::new(
        Kind::try_from("webrtc").expect("ek"),
        Address::try_from("https://eph.example").expect("ea"),
    );
    let defaults = Defaults::try_new(
        vec![sample_durable()],
        vec![eph.clone()],
        true,
        true,
        true,
        None,
        false,
        NotificationPrivacy::Name,
    )
    .expect("def");
    let mut engine = Engine::new(test_suite(), defaults);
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
    let mut exp = created.state.clone();
    let expired_tx = Tag::from_bytes([0x22; 32]);
    let expired_cid = ConversationId::from_bytes([0x22; 32]);
    exp.put_dm(
        uid,
        crate::protocol::v1::IdentityId::from_bytes([1; 32]),
        expired_cid,
        super::super::state::IdentityNode::direct(Secret::from_bytes([2; 32]), expired_cid),
    );
    exp.insert_body(
        expired_tx,
        DurableBody {
            conversation_id: expired_cid,
            hlc: Hlc {
                wall_ms: 0,
                counter: 0,
            },
            payload: TxPayload::Text(TxText {
                body: "x".into(),
                reply_to: None,
                expire_at: Some(UnixSeconds::from_u64(1)),
            }),
        },
    )
    .expect("tx");
    exp.persist_log.insert(exp.next_seq, expired_tx);
    exp.next_seq = exp.next_seq.saturating_add(1);
    let snap_e = engine.fold(exp).expect("fexp");
    let restored_e = engine.apply_folded(&snap_e.snapshot).expect("aexp");
    assert!(!restored_e.contains_body(&expired_tx));
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let (invited, cid) = engine
        .create_invite(created.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: cid,
    };
    let ticket_s = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let poll = engine.poll(&invited.state).expect("p");
    let w = &poll.write_durable[0];
    let bodies: Vec<Vec<u8>> = poll.write_durable.iter().map(|x| x.body.clone()).collect();
    let ie = engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("ie")
        .state;
    let (ie_u, ie_uid) = engine.create_user(ie, &rng).expect("ieu");
    let (ie_i, ie_iid) = engine
        .create_identity(ie_u.state, &rng, ie_uid, Policy::Classic)
        .expect("iei");
    let (recv, _) = engine
        .receive_ticket(ie_i.state, &rng, ie_uid, ie_iid, &ticket_s)
        .expect("recv");
    let ingested = engine
        .ingest_list(recv.state, &rng, w.channel.clone(), w.tag, &bodies)
        .expect("ing");
    let before = ingested.state.last_acks_snapshot();
    let xor = PacketPlain::XorAck(PacketXorAck {
        actor_id: Vec::new(),
        packet_seq: 0,
        set_xor: Tag::from_bytes([1; 32]),
    });
    let packed = engine.suite.b64u().decode(&ticket_s).expect("dec");
    let canonical = engine
        .suite
        .compress()
        .decompress(
            &packed,
            crate::protocol::v1::payload::TICKET_MAX_UNCOMPRESSED,
        )
        .expect("z");
    let json = engine.suite.canonical_json().decode(&canonical).expect("j");
    let ticket =
        super::super::super::codec::ticket_from_json(engine.suite.b64u(), &json).expect("ticket");
    let chain = join(
        engine.suite.hmac(),
        &ticket.secret,
        ConversationSort::HandshakeDm,
        &[],
    )
    .expect("join");
    let b_xor =
        seal_packet(&engine.suite, &rng, &mk(engine.suite.hmac(), &chain), &xor).expect("sx");
    assert_eq!(
        engine
            .ingest_ephemeral_packet(ingested.state.clone(), &rng, eph, w.tag, &b_xor)
            .unwrap_err(),
        EngineError::UnknownTag
    );
    assert_eq!(ingested.state.last_acks_snapshot(), before);
    let typing = PacketPlain::Typing(PacketTyping {
        actor_id: Vec::new(),
        packet_seq: 0,
        conversation_id: cid,
        composing: true,
    });
    let b_ty = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &chain),
        &typing,
    )
    .expect("sty");
    engine
        .ingest_packet(
            ingested.state.clone(),
            &rng,
            w.channel.clone(),
            w.tag,
            &b_ty,
        )
        .expect("ty");
    let mut ghost = ingested.state.clone();
    ghost
        .insert_body(
            Tag::from_bytes([0x33; 32]),
            DurableBody {
                conversation_id: cid,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Confirm,
            },
        )
        .expect("tx");
    engine.fold(ghost).expect("ghost");
    let mut empty_actors = ingested.state.clone();
    empty_actors.put_last_ack(cid, Actor::handshake(), Default::default());
    assert_eq!(
        engine.fold(empty_actors).unwrap_err(),
        EngineError::WrongPhase,
        "fold waits until a Persistent ack names the handshake txs"
    );
    let mut orphan = ingested.state.clone();
    orphan.persist_log.insert(
        crate::protocol::v1::PersistSeq::from_u64(999),
        Tag::from_bytes([0x44; 32]),
    );
    engine.fold(orphan).expect("orph");
    let mut media = ingested.state.clone();
    let media_cid = ConversationId::from_bytes([0x55; 32]);
    media.put_dm(
        uid,
        crate::protocol::v1::IdentityId::from_bytes([7; 32]),
        media_cid,
        super::super::state::IdentityNode::direct(Secret::from_bytes([8; 32]), media_cid),
    );
    media
        .insert_body(
            Tag::from_bytes([0x55; 32]),
            DurableBody {
                conversation_id: media_cid,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Media(TxMedia {
                    mime: "image/png".into(),
                    filename: "a.png".into(),
                    hash: Tag::from_bytes([3; 32]),
                    kind: Kind::try_from("nostr").expect("mk"),
                    address: Address::try_from("https://blob.example").expect("ma"),
                    tag: Tag::from_bytes([4; 32]),
                    caption: None,
                    reply_to: None,
                    expire_at: Some(UnixSeconds::from_u64(1)),
                }),
            },
        )
        .expect("tx");
    engine.fold(media).expect("fmedia");
    fn seal_fold(engine: &Engine, json: Json, seq: u64) -> Vec<u8> {
        let sealer = crate::protocol::v1::DeviceId::from_bytes([0; 32]);
        let key = engine
            .vault_key(b"chuchotez/1/fold", sealer)
            .expect("fold key");
        let canonical = engine.suite.canonical_json().encode(&json);
        let packed = engine.suite.compress().compress(&canonical);
        let mut nonce_bytes = [0u8; AEAD_NONCE_LEN];
        nonce_bytes[..4].copy_from_slice(&FOLD_VERSION.to_be_bytes());
        nonce_bytes[4..].copy_from_slice(&seq.to_be_bytes());
        let ct = engine
            .suite
            .aead()
            .seal(&key, &AeadNonce::from_bytes(nonce_bytes), b"", &packed);
        let mut snapshot = Vec::with_capacity(32 + AEAD_NONCE_LEN + ct.len());
        snapshot.extend_from_slice(sealer.as_bytes());
        snapshot.extend_from_slice(&nonce_bytes);
        snapshot.extend_from_slice(&ct);
        snapshot
    }
    assert_eq!(
        engine
            .apply_folded(&seal_fold(
                &engine,
                Json::Object(vec![
                    ("next_seq".into(), Json::Number(0)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    ("last_acks".into(), Json::Number(1)),
                ]),
                0
            ))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    assert_eq!(
        engine
            .apply_folded(&seal_fold(
                &engine,
                Json::Object(vec![
                    ("next_seq".into(), Json::Number(0)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    ("persist_log".into(), Json::Number(1)),
                ]),
                0
            ))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    assert_eq!(
        engine
            .apply_folded(&seal_fold(
                &engine,
                Json::Object(vec![
                    ("next_seq".into(), Json::Number(0)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    ("last_acks".into(), Json::Array(vec![Json::Number(1)])),
                ]),
                0
            ))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    assert_eq!(
        engine
            .apply_folded(&seal_fold(
                &engine,
                Json::Object(vec![
                    ("next_seq".into(), Json::Number(0)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    ("persist_log".into(), Json::Array(vec![Json::Number(1)])),
                ]),
                0
            ))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    let z = super::super::super::codec::bstr(engine.suite.b64u(), &[0u8; 32]);
    assert_eq!(
        engine
            .apply_folded(&seal_fold(
                &engine,
                Json::Object(vec![
                    ("next_seq".into(), Json::Number(0)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "last_acks".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("actor_id".into(), z.clone()),
                            ("tx_ids".into(), Json::Array(Vec::new())),
                        ])])
                    ),
                ]),
                0
            ))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    assert_eq!(
        engine
            .apply_folded(&seal_fold(
                &engine,
                Json::Object(vec![
                    ("next_seq".into(), Json::Number(0)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "last_acks".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), z.clone()),
                            ("tx_ids".into(), Json::Array(Vec::new())),
                        ])])
                    ),
                ]),
                0
            ))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    assert_eq!(
        engine
            .apply_folded(&seal_fold(
                &engine,
                Json::Object(vec![
                    ("next_seq".into(), Json::Number(0)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "last_acks".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), z.clone()),
                            ("actor_id".into(), z.clone()),
                            ("tx_ids".into(), Json::Number(1)),
                        ])])
                    ),
                ]),
                0
            ))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    assert_eq!(
        engine
            .apply_folded(&seal_fold(
                &engine,
                Json::Object(vec![
                    ("next_seq".into(), Json::Number(0)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "persist_log".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("seq".into(), Json::String("1".into())),
                            ("tx_id".into(), z.clone()),
                        ])])
                    ),
                ]),
                0
            ))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    assert_eq!(
        engine
            .apply_folded(&seal_fold(
                &engine,
                Json::Object(vec![
                    ("next_seq".into(), Json::Number(0)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "persist_log".into(),
                        Json::Array(vec![Json::Object(vec![("seq".into(), Json::Number(1))])])
                    ),
                ]),
                0
            ))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    let ticket_j = super::super::super::codec::ticket_to_json(engine.suite.b64u(), &ticket);
    assert_eq!(
        engine
            .apply_folded(&seal_fold(
                &engine,
                Json::Object(vec![
                    ("next_seq".into(), Json::Number(0)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "tickets".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), z.clone()),
                            ("ticket".into(), ticket_j.clone()),
                            ("list_from".into(), Json::Bool(true)),
                        ])]),
                    ),
                ]),
                0
            ))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    engine
        .apply_folded(&seal_fold(
            &engine,
            Json::Object(vec![
                ("next_seq".into(), Json::Number(0)),
                ("type".into(), Json::String("v1-engine-snapshot".into())),
                ("fold_seq".into(), Json::Number(0)),
                (
                    "users".into(),
                    Json::Array(vec![Json::Object(vec![
                        ("user_id".into(), z.clone()),
                        (
                            "identities".into(),
                            Json::Array(vec![Json::Object(vec![
                                ("identity_id".into(), z.clone()),
                                ("name".into(), Json::Null),
                                ("pic".into(), Json::Null),
                                (
                                    "conversations".into(),
                                    Json::Array(vec![Json::Object(vec![
                                        ("conversation_id".into(), z.clone()),
                                        (
                                            "handshake".into(),
                                            Json::Object(vec![
                                                ("role".into(), Json::String("invitee".into())),
                                                (
                                                    "phase".into(),
                                                    Json::String("ticket-received".into()),
                                                ),
                                                ("ticket".into(), ticket_j),
                                                ("list_from".into(), Json::Number(1)),
                                            ]),
                                        ),
                                        (
                                            "chains".into(),
                                            Json::Array(vec![Json::Object(vec![
                                                ("conversation_id".into(), z.clone()),
                                                ("actor_id".into(), z.clone()),
                                                ("root".into(), z.clone()),
                                                ("c".into(), z.clone()),
                                                ("epoch".into(), Json::Number(0)),
                                                ("packet_seq".into(), Json::Number(0)),
                                            ])]),
                                        ),
                                        (
                                            "recv_chains".into(),
                                            Json::Array(vec![Json::Object(vec![
                                                ("conversation_id".into(), z.clone()),
                                                ("actor_id".into(), z.clone()),
                                                ("root".into(), z.clone()),
                                                ("c".into(), z.clone()),
                                                ("epoch".into(), Json::Number(0)),
                                                ("packet_seq".into(), Json::Number(0)),
                                            ])]),
                                        ),
                                        (
                                            "skipped_mks".into(),
                                            Json::Array(vec![Json::Object(vec![
                                                ("actor_id".into(), z.clone()),
                                                (
                                                    "mks".into(),
                                                    Json::Array(vec![Json::Object(vec![
                                                        ("mk".into(), z.clone()),
                                                        ("expires_at".into(), Json::Number(9)),
                                                        ("tx_id".into(), z.clone()),
                                                    ])]),
                                                ),
                                            ])]),
                                        ),
                                        (
                                            "last_acks".into(),
                                            Json::Array(vec![Json::Object(vec![
                                                ("actor_id".into(), z.clone()),
                                                ("tx_ids".into(), Json::Array(vec![z.clone()])),
                                            ])]),
                                        ),
                                    ])]),
                                ),
                            ])]),
                        ),
                    ])]),
                ),
                (
                    "device".into(),
                    Json::Object(vec![
                        ("name".into(), Json::Null),
                        ("keys".into(), Json::Null),
                        ("conversations".into(), Json::Array(Vec::new())),
                    ]),
                ),
                (
                    "persist_log".into(),
                    Json::Array(vec![Json::Object(vec![
                        ("seq".into(), Json::Number(0)),
                        ("tx_id".into(), z),
                    ])]),
                ),
            ]),
            0,
        ))
        .expect("okparse");
}
