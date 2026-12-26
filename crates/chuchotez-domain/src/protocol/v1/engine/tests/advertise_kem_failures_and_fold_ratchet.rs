use super::super::{Engine, EngineState};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::{DurableBody, Hlc, TxPayload};
use crate::protocol::v1::{ConversationId, EngineError, Json, Policy, Secret, UnlockSecret};

#[test]
fn advertise_kem_failures_and_fold_ratchet() {
    use super::super::state::KnownShared;
    use crate::protocol::v1::fixtures::suite_with_kem;
    use crate::protocol::v1::kem::Kem;
    use crate::protocol::v1::{KemError, Tag};

    use std::sync::Arc;

    struct BoomKem;
    impl Kem for BoomKem {
        fn generate(
            &self,
            _policy: Policy,
            _seed: &crate::protocol::v1::KemSeed,
        ) -> Result<crate::protocol::v1::KeyPair, KemError> {
            Err(KemError::KeyGen)
        }
        fn wrap(
            &self,
            _policy: Policy,
            _pk: &[u8],
            _seed: &crate::protocol::v1::KemSeed,
        ) -> Result<(Vec<u8>, Vec<u8>), KemError> {
            Err(KemError::Wrap)
        }
        fn unwrap(&self, _policy: Policy, _sk: &[u8], _ct: &[u8]) -> Result<Vec<u8>, KemError> {
            Err(KemError::Wrap)
        }
    }
    struct ShortWrap;
    impl Kem for ShortWrap {
        fn generate(
            &self,
            policy: Policy,
            seed: &crate::protocol::v1::KemSeed,
        ) -> Result<crate::protocol::v1::KeyPair, KemError> {
            crate::protocol::v1::fixtures::EchoKem.generate(policy, seed)
        }
        fn wrap(
            &self,
            _policy: Policy,
            _pk: &[u8],
            _seed: &crate::protocol::v1::KemSeed,
        ) -> Result<(Vec<u8>, Vec<u8>), KemError> {
            Ok((vec![1], vec![1; 32]))
        }
        fn unwrap(&self, policy: Policy, sk: &[u8], ct: &[u8]) -> Result<Vec<u8>, KemError> {
            crate::protocol::v1::fixtures::EchoKem.unwrap(policy, sk, ct)
        }
    }

    let _ = BoomKem.unwrap(Policy::Classic, &[], &[]);
    let _ = ShortWrap.wrap(
        Policy::Classic,
        &[],
        &crate::protocol::v1::KemSeed::from_bytes([1; 64]),
    );
    let _ = ShortWrap.unwrap(Policy::Classic, &[], &[1; 32]);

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
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let (invited, cid) = engine
        .create_invite(created.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let notice_tx = invited
        .state
        .body_pairs()
        .into_iter()
        .find(|(_, body)| matches!(body.payload, TxPayload::Notice(_)))
        .expect("notice")
        .0;
    let secret = invited.state.ticket(cid).expect("ticket").secret;
    let poll = engine.poll(&invited.state).expect("poll");
    let _channel = poll.write_durable[0].channel.clone();
    let _tag = poll.write_durable[0].tag;
    let dm = ConversationId::from_bytes([0xd1; 32]);
    let dm_secret = Secret::from_bytes([0xd2; 32]);

    let mut boom = Engine::new(suite_with_kem(Arc::new(BoomKem)), engine.defaults().clone());
    boom.dek = engine.dek.clone();
    let mut boom_state = invited.state.clone();
    let peer = vec![6u8; 32];
    let peer_hash = Tag::from_bytes(engine.suite.hash().hash(&peer));
    let _ = boom_state.insert_body(
        Tag::from_bytes([0x55; 32]),
        DurableBody {
            conversation_id: cid,
            hlc: Hlc {
                wall_ms: 0,
                counter: 0,
            },
            payload: TxPayload::Advertise {
                encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(peer),
            },
        },
    );
    let _ = boom_state.insert_body(
        Tag::from_bytes([0x56; 32]),
        DurableBody {
            conversation_id: cid,
            hlc: Hlc {
                wall_ms: 0,
                counter: 0,
            },
            payload: TxPayload::Ack {
                ratchet_ack: peer_hash,
            },
        },
    );
    let boom_len = boom_state.tx_count();
    boom.post_handshake_packets(&mut boom_state, &rng, cid, &secret, notice_tx)
        .expect("boom");
    assert_eq!(boom_state.tx_count(), boom_len);
    boom_state.put_dm(
        uid,
        iid,
        dm,
        super::super::state::IdentityNode::direct(dm_secret, cid),
    );
    let boom_pk = vec![6u8; 32];
    let boom_hash = Tag::from_bytes(boom.suite.hash().hash(&boom_pk));
    boom_state
        .insert_body(
            Tag::from_bytes([0x55; 32]),
            DurableBody {
                conversation_id: dm,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Advertise {
                    encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(boom_pk),
                },
            },
        )
        .expect("boom-ad");
    boom_state
        .insert_body(
            Tag::from_bytes([0x56; 32]),
            DurableBody {
                conversation_id: dm,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Ack {
                    ratchet_ack: boom_hash,
                },
            },
        )
        .expect("boom-ack");
    boom_state.established_mut(dm).expect("c").ratchet.since = 50;
    assert!(
        boom.mint_if_owed(&mut boom_state, &rng, dm, &dm_secret)
            .expect("boom-mint")
            .is_none()
    );

    let mut short = Engine::new(
        suite_with_kem(Arc::new(ShortWrap)),
        engine.defaults().clone(),
    );
    short
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("swrap");
    let mut short_state = invited.state.clone();
    short_state.put_dm(
        uid,
        iid,
        dm,
        super::super::state::IdentityNode::direct(dm_secret, cid),
    );
    let old_pk = vec![8u8; 32];
    let new_pk = vec![9u8; 32];
    short_state
        .established_mut(dm)
        .expect("c")
        .ratchet
        .known
        .push(KnownShared {
            wrap_tx: Tag::from_bytes([0x59; 32]),
            shared: Secret::from_bytes([8; 32]),
            ct_hash: Tag::from_bytes([0x5a; 32]),
            from_us: true,
            encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(old_pk.clone()),
        });
    short_state
        .insert_body(
            Tag::from_bytes([0x57; 32]),
            DurableBody {
                conversation_id: dm,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Advertise {
                    encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(old_pk),
                },
            },
        )
        .expect("tx");
    short_state
        .insert_body(
            Tag::from_bytes([0x58; 32]),
            DurableBody {
                conversation_id: dm,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Ack {
                    ratchet_ack: Tag::from_bytes(engine.suite.hash().hash(&[8u8; 32])),
                },
            },
        )
        .expect("tx");
    short_state
        .insert_body(
            Tag::from_bytes([0x5b; 32]),
            DurableBody {
                conversation_id: dm,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Advertise {
                    encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(new_pk.clone()),
                },
            },
        )
        .expect("tx");
    short_state
        .insert_body(
            Tag::from_bytes([0x5c; 32]),
            DurableBody {
                conversation_id: dm,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Ack {
                    ratchet_ack: Tag::from_bytes(engine.suite.hash().hash(&new_pk)),
                },
            },
        )
        .expect("tx");
    short_state.established_mut(dm).expect("c").ratchet.since = 50;
    let unused_before = short_state.established(dm).expect("c").ratchet.unused.len();
    short
        .mint_if_owed(&mut short_state, &rng, dm, &dm_secret)
        .expect("short");
    assert!(short_state.established(dm).expect("c").ratchet.unused.len() > unused_before);

    let b64 = engine.suite.b64u();
    let z = super::super::super::codec::bstr(b64, &[0u8; 32]);
    let mut parsed = EngineState::new();
    let dm = |ratchet: Json| {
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
                                "direct_message".into(),
                                Json::Object(vec![
                                    ("secret".into(), z.clone()),
                                    ("parent".into(), z.clone()),
                                ]),
                            ),
                            ("ratchet".into(), ratchet),
                        ])]),
                    ),
                ])]),
            ),
        ])])
    };
    for ratchet in [
        Json::Number(1),
        Json::Object(vec![("since".into(), Json::Bool(true))]),
        Json::Object(vec![
            ("since".into(), Json::Number(1)),
            ("minted".into(), Json::Number(1)),
        ]),
        Json::Object(vec![
            ("since".into(), Json::Number(1)),
            ("minted".into(), Json::Array(vec![Json::Number(1)])),
        ]),
        Json::Object(vec![
            ("since".into(), Json::Number(1)),
            ("minted".into(), Json::Array(Vec::new())),
            ("unused".into(), Json::Number(1)),
        ]),
        Json::Object(vec![
            ("since".into(), Json::Number(1)),
            ("minted".into(), Json::Array(Vec::new())),
            ("unused".into(), Json::Array(vec![Json::Number(1)])),
        ]),
        Json::Object(vec![
            ("since".into(), Json::Number(1)),
            ("minted".into(), Json::Array(Vec::new())),
            ("unused".into(), Json::Array(vec![Json::Object(vec![])])),
        ]),
        Json::Object(vec![
            ("since".into(), Json::Number(1)),
            ("minted".into(), Json::Array(Vec::new())),
            ("unused".into(), Json::Array(Vec::new())),
            ("known".into(), Json::Number(1)),
        ]),
        Json::Object(vec![
            ("since".into(), Json::Number(1)),
            ("minted".into(), Json::Array(Vec::new())),
            ("unused".into(), Json::Array(Vec::new())),
            ("known".into(), Json::Array(vec![Json::Number(1)])),
        ]),
        Json::Object(vec![
            ("since".into(), Json::Number(1)),
            ("minted".into(), Json::Array(Vec::new())),
            ("unused".into(), Json::Array(Vec::new())),
            (
                "known".into(),
                Json::Array(vec![Json::Object(vec![(
                    "from_us".into(),
                    Json::Number(1),
                )])]),
            ),
        ]),
    ] {
        assert!(super::super::fold_tree::install_users(b64, &mut parsed, &dm(ratchet)).is_err());
    }
    struct HugeCompress;
    impl crate::protocol::v1::Compress for HugeCompress {
        fn compress(&self, _data: &[u8]) -> Vec<u8> {
            vec![0; 10_000]
        }
        fn decompress(
            &self,
            data: &[u8],
            _limit: usize,
        ) -> Result<Vec<u8>, crate::protocol::v1::CompressError> {
            Ok(data.to_vec())
        }
    }
    let _ = crate::protocol::v1::Compress::decompress(&HugeCompress, &[1, 2], 8).expect("dec");
    let mut huge = Engine::new(
        crate::protocol::v1::Suite::new(
            Arc::new(crate::protocol::v1::fixtures::XorHmac),
            Arc::new(HugeCompress),
            Arc::new(crate::protocol::v1::fixtures::HexB64),
            Arc::new(crate::protocol::v1::fixtures::XorAead),
            Arc::new(crate::protocol::v1::fixtures::DetJson),
            Arc::new(crate::protocol::v1::fixtures::EchoKem),
            Arc::new(crate::protocol::v1::fixtures::EchoSign),
            Arc::new(crate::protocol::v1::fixtures::XorHash),
            Arc::new(crate::protocol::v1::fixtures::EchoArgon),
        ),
        engine.defaults().clone(),
    );
    huge.wrap_dek(
        EngineState::new(),
        &rng,
        Policy::Classic,
        &UnlockSecret::Passphrase("passpass".into()),
    )
    .expect("hwrap");
    let mut huge_state = invited.state.clone();
    assert_eq!(
        huge.post_handshake_packets(&mut huge_state, &rng, cid, &secret, notice_tx)
            .unwrap_err(),
        EngineError::BodyTooLarge
    );
}
