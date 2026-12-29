use super::super::{Engine, EngineState, FOLD_VERSION};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::{AEAD_NONCE_LEN, AeadNonce, EngineError, Json, Policy, UnlockSecret};

#[test]
fn fold_snapshot_chain_frag_and_failed_parse_errors() {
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
                                    ("mk".into(), Json::String("00".into())),
                                    ("expires_at".into(), Json::Number(1)),
                                    ("tx_id".into(), Json::Number(1)),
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
                            ("actor_id".into(), z32.clone()),
                            (
                                "mks".into(),
                                Json::Array(vec![Json::Object(vec![
                                    ("mk".into(), z32.clone()),
                                    ("expires_at".into(), Json::Number(1)),
                                    ("tx_id".into(), Json::Number(1)),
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
                        "frags".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("tx_id".into(), Json::String(hex32.clone())),
                            ("conversation_id".into(), Json::String("00".into())),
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
                            ("tx_id".into(), Json::String(hex32.clone())),
                            ("conversation_id".into(), Json::String(hex32.clone())),
                            ("last_i".into(), Json::Null),
                            (
                                "parts".into(),
                                Json::Array(vec![Json::Object(vec![(
                                    "i".into(),
                                    Json::Bool(true)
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
                            ("tx_id".into(), Json::String(hex32.clone())),
                            ("conversation_id".into(), Json::String(hex32.clone())),
                            ("last_i".into(), Json::Null),
                            (
                                "parts".into(),
                                Json::Array(vec![Json::Object(vec![
                                    ("i".into(), Json::Number(0)),
                                    ("frag".into(), Json::Number(1)),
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
    let ch = Json::Object(vec![
        ("kind".into(), Json::String("nostr".into())),
        ("address".into(), Json::String("wss://relay.example".into())),
    ]);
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
                            ("channel".into(), ch.clone()),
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
                            ("channel".into(), ch.clone()),
                            ("tag_key".into(), Json::String("00".into())),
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
                            ("channel".into(), ch.clone()),
                            ("tag_key".into(), Json::String(hex32.clone())),
                            ("watermark".into(), Json::Bool(true)),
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
                            ("channel".into(), ch.clone()),
                            ("tag_key".into(), Json::String(hex32.clone())),
                            ("watermark".into(), Json::Null),
                            ("completed".into(), Json::Number(1)),
                        ])])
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
                ("next_seq".into(), Json::Number(1)),
                ("type".into(), Json::String("v1-engine-snapshot".into())),
                ("fold_seq".into(), Json::Number(0)),
                (
                    "bins".into(),
                    Json::Array(vec![Json::Object(vec![
                        ("channel".into(), ch.clone()),
                        ("tag_key".into(), z32.clone()),
                        ("watermark".into(), Json::Null),
                        ("completed".into(), Json::Array(vec![Json::Number(3)])),
                    ])]),
                ),
            ]),
            0,
        ))
        .expect("okbin");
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
                            ("channel".into(), ch),
                            ("tag_key".into(), Json::String(hex32.clone())),
                            ("watermark".into(), Json::Number(3)),
                            ("completed".into(), Json::Array(vec![Json::Bool(true)])),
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
                    ("failed".into(), Json::Bool(true)),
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
                    ("owners".into(), Json::Bool(true)),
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
                    ("inviters".into(), Json::Bool(true)),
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
                    ("intake".into(), Json::Bool(true)),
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
                    ("shared_inviter".into(), Json::Bool(true)),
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
                    ("established".into(), Json::Bool(true)),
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
                    ("shared_invitee".into(), Json::Bool(true)),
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
                        "established".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), Json::String(hex32.clone())),
                            ("handshake_id".into(), Json::String(hex32.clone())),
                            ("secret".into(), Json::String(hex32.clone())),
                        ])]),
                    ),
                ]),
                0,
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
                        "established".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), Json::String(hex32.clone())),
                            ("secret".into(), Json::String(hex32.clone())),
                        ])]),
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
                        "established".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), Json::String(hex32.clone())),
                            ("handshake_id".into(), Json::String(hex32.clone())),
                            ("secret".into(), Json::String(hex32.clone())),
                            ("sync".into(), Json::String("x".into())),
                        ])]),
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
                    ("established".into(), Json::Array(vec![Json::Bool(true)])),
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
                    ("shared_inviter".into(), Json::Array(vec![Json::Bool(true)])),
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
                    ("intake".into(), Json::Array(vec![Json::Bool(true)])),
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
                    ("failed".into(), Json::Array(vec![Json::Bool(true)])),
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
                    ("owners".into(), Json::Array(vec![Json::Bool(true)])),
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
                        "failed".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), Json::String(hex32.clone())),
                            ("reason".into(), Json::String("nope".into())),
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
                        "failed".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), Json::String(hex32.clone())),
                            ("reason".into(), Json::String("PolicyNotAccepted".into())),
                            ("policy".into(), Json::String("nope".into())),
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
                    ("device_enc".into(), Json::Bool(true)),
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
                        "failed".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), Json::String(hex32.clone())),
                            ("reason".into(), Json::Number(1)),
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
                        "failed".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), Json::String(hex32.clone())),
                            ("reason".into(), Json::String("InviteExpired".into())),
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
                        "failed".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), Json::String(hex32.clone())),
                            ("reason".into(), Json::String("PolicyNotAccepted".into())),
                        ])])
                    ),
                ]),
                0
            ))
            .unwrap_err(),
        EngineError::MalformedPersist
    );
    engine.lock();
    assert_eq!(
        engine
            .set_device_name(EngineState::new(), &rng, "phone")
            .unwrap_err(),
        EngineError::Locked
    );
}
