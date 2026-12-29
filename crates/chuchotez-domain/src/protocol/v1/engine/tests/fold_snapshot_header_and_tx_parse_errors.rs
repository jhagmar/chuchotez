use super::super::{Engine, EngineState, FOLD_VERSION};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::{AEAD_NONCE_LEN, AeadNonce, EngineError, Json, Policy, UnlockSecret};

#[test]
fn fold_snapshot_header_and_tx_parse_errors() {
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
            .apply_folded(&seal_fold(&engine, Json::Array(Vec::new()), 0))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    assert_eq!(
        engine
            .apply_folded(&seal_fold(
                &engine,
                Json::Object(vec![("next_seq".into(), Json::String("1".into()))]),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    ("ticked".into(), Json::Bool(true)),
                ]),
                0
            ))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    let with_null_tick = engine
        .apply_folded(&seal_fold(
            &engine,
            Json::Object(vec![
                ("next_seq".into(), Json::Number(1)),
                ("type".into(), Json::String("v1-engine-snapshot".into())),
                ("fold_seq".into(), Json::Number(0)),
                ("ticked".into(), Json::Null),
            ]),
            0,
        ))
        .expect("nulltick");
    assert!(with_null_tick.ticked.is_none());
    let omitted_tick = engine
        .apply_folded(&seal_fold(
            &engine,
            Json::Object(vec![
                ("next_seq".into(), Json::Number(2)),
                ("type".into(), Json::String("v1-engine-snapshot".into())),
                ("fold_seq".into(), Json::Number(0)),
            ]),
            0,
        ))
        .expect("omit");
    assert!(omitted_tick.ticked.is_none());
    assert_eq!(
        engine
            .apply_folded(&seal_fold(
                &engine,
                Json::Object(vec![
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    ("txs".into(), Json::Array(vec![Json::Number(1)])),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "txs".into(),
                        Json::Array(vec![Json::Object(vec![("tx_id".into(), Json::Number(1))])])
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    ("tickets".into(), Json::Array(vec![Json::Number(1)])),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "tickets".into(),
                        Json::Array(vec![Json::Object(vec![(
                            "conversation_id".into(),
                            Json::Number(1)
                        )])])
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    ("chains".into(), Json::Number(1)),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    ("chains".into(), Json::Array(vec![Json::Null])),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    ("recv_chains".into(), Json::Number(1)),
                    ("eph_recv_chains".into(), Json::Number(1)),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    ("skipped_mks".into(), Json::Number(1)),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    ("skipped_mks".into(), Json::Array(vec![Json::Null])),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "skipped_mks".into(),
                        Json::Array(vec![Json::Object(vec![(
                            "conversation_id".into(),
                            Json::Number(1)
                        ),])])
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    ("frags".into(), Json::Number(1)),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    ("frags".into(), Json::Array(vec![Json::Null])),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    ("bins".into(), Json::Number(1)),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    ("bins".into(), Json::Array(vec![Json::Null])),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "bins".into(),
                        Json::Array(vec![Json::Object(vec![("channel".into(), Json::Null)])])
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "skipped_mks".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), Json::String("00".repeat(32))),
                            ("actor_id".into(), Json::String("00".repeat(32))),
                            ("mks".into(), Json::Number(1)),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "skipped_mks".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), Json::String("00".repeat(32))),
                            ("actor_id".into(), Json::String("00".repeat(32))),
                            ("mks".into(), Json::Array(vec![Json::Null])),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "frags".into(),
                        Json::Array(vec![Json::Object(vec![("tx_id".into(), Json::Number(1))])])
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "frags".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("tx_id".into(), Json::String("00".repeat(32))),
                            ("conversation_id".into(), Json::String("00".repeat(32))),
                            ("last_i".into(), Json::Bool(true)),
                            ("parts".into(), Json::Array(Vec::new())),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "frags".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("tx_id".into(), Json::String("00".repeat(32))),
                            ("conversation_id".into(), Json::String("00".repeat(32))),
                            ("last_i".into(), Json::Null),
                            ("parts".into(), Json::Number(1)),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "frags".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("tx_id".into(), Json::String("00".repeat(32))),
                            ("conversation_id".into(), Json::String("00".repeat(32))),
                            ("last_i".into(), Json::Null),
                            ("parts".into(), Json::Array(vec![Json::Null])),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "bins".into(),
                        Json::Array(vec![Json::Object(vec![
                            (
                                "channel".into(),
                                Json::Object(vec![
                                    ("kind".into(), Json::Number(1)),
                                    ("address".into(), Json::String("x".into())),
                                ])
                            ),
                            ("tag_key".into(), Json::String("00".repeat(32))),
                            ("watermark".into(), Json::Null),
                            ("completed".into(), Json::Array(Vec::new())),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "bins".into(),
                        Json::Array(vec![Json::Object(vec![
                            (
                                "channel".into(),
                                Json::Object(vec![
                                    ("kind".into(), Json::String("nostr".into())),
                                    ("address".into(), Json::Number(1)),
                                ])
                            ),
                            ("tag_key".into(), Json::String("00".repeat(32))),
                            ("watermark".into(), Json::Null),
                            ("completed".into(), Json::Array(Vec::new())),
                        ])])
                    ),
                ]),
                0
            ))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    let hex32 = "00".repeat(32);
    let z32 = super::super::super::codec::bstr(engine.suite.b64u(), &[0u8; 32]);
    assert_eq!(
        engine
            .apply_folded(&seal_fold(
                &engine,
                Json::Object(vec![
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "skipped_mks".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), z32.clone()),
                            ("actor_id".into(), z32.clone()),
                            (
                                "mks".into(),
                                Json::Array(vec![Json::Object(vec![
                                    ("mk".into(), Json::String(hex32.clone())),
                                    ("expires_at".into(), Json::Bool(true)),
                                ])])
                            ),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "skipped_mks".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), z32.clone()),
                            ("actor_id".into(), Json::Number(1)),
                            ("mks".into(), Json::Array(Vec::new())),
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
                    ("next_seq".into(), Json::Number(1)),
                    ("type".into(), Json::String("v1-engine-snapshot".into())),
                    (
                        "skipped_mks".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), z32.clone()),
                            ("actor_id".into(), z32.clone()),
                            (
                                "mks".into(),
                                Json::Array(vec![Json::Object(vec![(
                                    "expires_at".into(),
                                    Json::Number(1)
                                )])])
                            ),
                        ])])
                    ),
                ]),
                0
            ))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    engine.lock();
}
