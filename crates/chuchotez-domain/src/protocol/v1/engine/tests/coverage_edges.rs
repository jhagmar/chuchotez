//! Cover remaining engine branches required by the 100% line floor.

use super::support::{established_pair, seal_dm_packet};
use crate::protocol::v1::fixtures::{CounterRng, suite_with_kem, test_engine};
use crate::protocol::v1::kem::{Kem, KemError};
use crate::protocol::v1::payload::{
    ConversationSort, DurableBody, Hlc, PacketPlain, PacketTxFragMore, TxPayload,
};
use crate::protocol::v1::{
    ConversationId, EngineError, KemSeed, KeyPair, Policy, Secret, Tag, UnlockSecret,
};
use std::sync::Arc;

struct FailUnwrap;
impl Kem for FailUnwrap {
    fn generate(&self, policy: Policy, seed: &KemSeed) -> Result<KeyPair, KemError> {
        crate::protocol::v1::fixtures::EchoKem.generate(policy, seed)
    }
    fn wrap(
        &self,
        policy: Policy,
        pk: &[u8],
        seed: &KemSeed,
    ) -> Result<(Vec<u8>, Vec<u8>), KemError> {
        crate::protocol::v1::fixtures::EchoKem.wrap(policy, pk, seed)
    }
    fn unwrap(&self, _policy: Policy, _sk: &[u8], _ct: &[u8]) -> Result<Vec<u8>, KemError> {
        Err(KemError::Wrap)
    }
}

struct ShortShared;
impl Kem for ShortShared {
    fn generate(&self, policy: Policy, seed: &KemSeed) -> Result<KeyPair, KemError> {
        crate::protocol::v1::fixtures::EchoKem.generate(policy, seed)
    }
    fn wrap(
        &self,
        policy: Policy,
        pk: &[u8],
        seed: &KemSeed,
    ) -> Result<(Vec<u8>, Vec<u8>), KemError> {
        crate::protocol::v1::fixtures::EchoKem.wrap(policy, pk, seed)
    }
    fn unwrap(&self, _policy: Policy, _sk: &[u8], _ct: &[u8]) -> Result<Vec<u8>, KemError> {
        Ok(vec![1; 16])
    }
}

fn wrap_body(cid: ConversationId, advertise: Tag, kem_len: usize) -> DurableBody {
    DurableBody {
        conversation_id: cid,
        hlc: Hlc {
            wall_ms: 1,
            counter: 0,
        },
        payload: TxPayload::Wrap {
            advertise_tx: advertise,
            kem_ct: vec![9; kem_len],
        },
    }
}

#[test]
fn absorb_skips_unwrap_failures_and_short_shareds() {
    let mut pair = established_pair();
    let cid = pair.ada_ids.conversation_id;
    let advertise = Tag::from_bytes([0xa1; 32]);
    let wrap_tx = Tag::from_bytes([0xa2; 32]);
    let kem_len = crate::protocol::v1::kem::kem_ct_len(Policy::Classic);
    pair.ada
        .established_mut(cid)
        .expect("row")
        .ratchet
        .unused
        .push(super::super::chains::UnusedSk {
            tx_id: advertise,
            pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
            sk: vec![1; 32],
        });
    pair.ada
        .insert_body(wrap_tx, wrap_body(cid, advertise, kem_len))
        .expect("wrap");
    let mut fail = super::super::Engine::new(
        suite_with_kem(Arc::new(FailUnwrap)),
        pair.engine.defaults().clone(),
    );
    fail.dek = pair.engine.dek.clone();
    fail.absorb_peer_wraps(&mut pair.ada, cid);
    assert_eq!(
        pair.ada.established(cid).expect("row").ratchet.unused.len(),
        1
    );
    let mut short = super::super::Engine::new(
        suite_with_kem(Arc::new(ShortShared)),
        pair.engine.defaults().clone(),
    );
    short.dek = pair.engine.dek.clone();
    short.absorb_peer_wraps(&mut pair.ada, cid);
    assert_eq!(
        pair.ada.established(cid).expect("row").ratchet.unused.len(),
        1
    );
}

#[test]
fn mint_if_owed_skips_a_handshake_row() {
    let pair = established_pair();
    let (invited, cid) = pair
        .engine
        .create_invite(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            1_800_000_000,
            None,
        )
        .expect("inv");
    let secret = invited.state.ticket(cid).expect("ticket").secret;
    let mut state = invited.state;
    assert!(
        pair.engine
            .mint_if_owed(&mut state, &pair.rng, cid, &secret)
            .expect("mint")
            .is_none()
    );
}

#[test]
fn drop_mixed_shared_is_a_no_op_without_an_agreed_wrap() {
    let mut pair = established_pair();
    pair.engine
        .drop_mixed_shared(&mut pair.ada, pair.ada_ids.conversation_id, true, 0);
    pair.engine
        .drop_mixed_shared(&mut pair.ada, ConversationId::from_bytes([9; 32]), true, 0);
}

#[test]
fn handshake_and_established_ingest_cap_incomplete_fragments() {
    use super::super::super::chain::{join, mk, seal_packet};
    use super::super::helpers::invite_tag;
    use crate::protocol::v1::payload::time_bin;

    let mut engine = test_engine();
    let rng = CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            crate::protocol::v1::EngineState::new(),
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
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, cid) = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let mut state = invited.state;
    for i in 0..32u8 {
        let mut id = [0u8; 32];
        id[0] = i;
        state.frags.insert(
            Tag::from_bytes(id),
            super::super::state::FragSet {
                conversation_id: cid,
                parts: std::collections::BTreeMap::new(),
                last_i: None,
            },
        );
    }
    let ticket = state.ticket(cid).expect("ticket").clone();
    let chain = join(
        engine.suite.hmac(),
        &ticket.secret,
        ConversationSort::HandshakeDm,
        &[],
    )
    .expect("join");
    let packet = PacketPlain::TxFragMore(PacketTxFragMore {
        actor_id: Vec::new(),
        packet_seq: 0,
        tx_id: Tag::from_bytes([0xee; 32]),
        frag_i: 0,
        frag: vec![1, 2, 3],
    });
    let sealed = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &chain),
        &packet,
    )
    .expect("seal");
    let now = state.ticked.expect("tick");
    let tag = invite_tag(engine.suite.hmac(), ticket.secret.as_bytes(), time_bin(now));
    let channel = ticket.persistents[0].clone();
    let ingested = engine
        .ingest_packet(state, &rng, channel, tag, &sealed)
        .expect("cap");
    assert_eq!(ingested.state.frags.len(), 32);

    let mut pair = established_pair();
    let dm = pair.ada_ids.conversation_id;
    for i in 0..32u8 {
        let mut id = [1u8; 32];
        id[0] = i;
        pair.bob.frags.insert(
            Tag::from_bytes(id),
            super::super::state::FragSet {
                conversation_id: dm,
                parts: std::collections::BTreeMap::new(),
                last_i: None,
            },
        );
    }
    let body = DurableBody {
        conversation_id: dm,
        hlc: Hlc {
            wall_ms: 1,
            counter: 0,
        },
        payload: TxPayload::Text(crate::protocol::v1::payload::TxText {
            body: "x".repeat(400),
            reply_to: None,
            expire_at: None,
        }),
    };
    let (channel, tag, sealed) = seal_dm_packet(
        &pair.engine,
        &pair.ada,
        &pair.rng,
        dm,
        Tag::from_bytes([7; 32]),
        &body,
    );
    pair.bob = pair
        .engine
        .ingest_packet(pair.bob, &pair.rng, channel, tag, &sealed[0])
        .expect("est cap")
        .state;
    assert!(pair.bob.frags.len() <= 33);
}

#[test]
fn heal_fallback_and_missing_route_are_quiet() {
    let mut pair = established_pair();
    let cid = pair.ada_ids.conversation_id;
    {
        let chains = pair.ada.chains_mut(cid).expect("chains");
        chains.heal.on_ephemeral = true;
        chains.heal.fell_back = false;
        chains.heal.sent_at = Some(crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000));
        chains.heal.ready.clear();
        chains
            .heal
            .probes
            .push(super::super::state::HealProbe::Half {
                lo: Tag::from_bytes([0; 32]),
                hi: Tag::from_bytes([0xff; 32]),
            });
    }
    pair.ada.ticked = Some(crate::protocol::v1::UnixSeconds::from_u64(1_700_000_004));
    pair.engine
        .reseal_heal(&mut pair.ada, &pair.rng, cid)
        .expect("reseal");
    pair.engine
        .reseal_heal(
            &mut pair.ada,
            &pair.rng,
            ConversationId::from_bytes([3; 32]),
        )
        .expect("missing");
    let mut bare = pair.ada.clone();
    let parent = bare.established_parent(cid).expect("parent");
    let _ = bare.drop_conversation(parent);
    pair.engine.commit_ready(&mut bare, cid);
    pair.engine
        .retransmit(&mut bare, &pair.rng, cid, &[Tag::from_bytes([1; 32])])
        .expect("gone");
}

#[test]
fn established_receive_drops_a_mixed_shared() {
    let mut pair = established_pair();
    let ada_cid = pair.ada_ids.conversation_id;
    let bob_cid = pair.bob_ids.conversation_id;
    for i in 0..8u8 {
        let wrap_tx = Tag::from_bytes([0xb1 + i; 32]);
        let ct_hash = Tag::from_bytes([0xc1 + i; 32]);
        for (state, cid, from_us) in [
            (&mut pair.ada, ada_cid, true),
            (&mut pair.bob, bob_cid, false),
        ] {
            state.established_mut(cid).expect("row").ratchet.known.push(
                super::super::chains::KnownShared {
                    wrap_tx,
                    shared: Secret::from_bytes([3 + i; 32]),
                    ct_hash,
                    from_us,
                    encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![4; 32]),
                },
            );
            state
                .insert_body(
                    wrap_tx,
                    DurableBody {
                        conversation_id: cid,
                        hlc: Hlc {
                            wall_ms: 1,
                            counter: 0,
                        },
                        payload: TxPayload::Wrap {
                            advertise_tx: Tag::from_bytes([0; 32]),
                            kem_ct: vec![i; 32],
                        },
                    },
                )
                .expect("wrap");
            state
                .insert_body(
                    Tag::from_bytes([0xd1 + i; 32]),
                    DurableBody {
                        conversation_id: cid,
                        hlc: Hlc {
                            wall_ms: 1,
                            counter: 0,
                        },
                        payload: TxPayload::Ack {
                            ratchet_ack: ct_hash,
                        },
                    },
                )
                .expect("ack");
        }
    }
    pair.ada.cover_last_acks();
    pair.bob.cover_last_acks();
    for i in 0..9 {
        let sent = pair
            .engine
            .send_text(pair.ada, &pair.rng, pair.ada_ids, &format!("mix-{i}"), None)
            .expect("send");
        pair.ada = sent.state;
        let writes: Vec<_> = pair.engine.poll(&pair.ada).expect("p").write_durable;
        pair.ada = super::support::ack_all(&pair.engine, pair.ada);
        pair.bob = super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    }
    assert_eq!(
        pair.ada
            .established(ada_cid)
            .expect("ada")
            .ratchet
            .known
            .len(),
        7
    );
    assert_eq!(
        pair.bob
            .established(bob_cid)
            .expect("bob")
            .ratchet
            .known
            .len(),
        7
    );
}

#[test]
fn apply_folded_refuses_more_than_thirty_two_fragment_sets() {
    use super::super::FOLD_VERSION;
    use crate::protocol::v1::{AEAD_NONCE_LEN, AeadNonce, Json};
    let mut engine = test_engine();
    let rng = CounterRng::new();
    engine
        .wrap_dek(
            crate::protocol::v1::EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let sealer = crate::protocol::v1::DeviceId::from_bytes([0; 32]);
    let key = engine
        .vault_key(b"chuchotez/1/fold", sealer)
        .expect("fold key");
    let z = crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[0u8; 32]);
    let mut frags = Vec::new();
    for i in 0..33u8 {
        let mut id = [0u8; 32];
        id[0] = i;
        frags.push(Json::Object(vec![
            (
                "tx_id".into(),
                crate::protocol::v1::codec::bstr(engine.suite.b64u(), &id),
            ),
            ("conversation_id".into(), z.clone()),
            ("last_i".into(), Json::Null),
            ("parts".into(), Json::Array(Vec::new())),
        ]));
    }
    let json = Json::Object(vec![
        ("next_seq".into(), Json::Number(1)),
        ("type".into(), Json::String("v1-engine-snapshot".into())),
        ("frags".into(), Json::Array(frags)),
    ]);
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
    assert_eq!(
        engine.apply_folded(&snapshot).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn apply_folded_accepts_fragment_sets_across_two_conversations() {
    use super::super::FOLD_VERSION;
    use crate::protocol::v1::{AEAD_NONCE_LEN, AeadNonce, Json};
    let mut engine = test_engine();
    let rng = CounterRng::new();
    engine
        .wrap_dek(
            crate::protocol::v1::EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let sealer = crate::protocol::v1::DeviceId::from_bytes([0; 32]);
    let key = engine
        .vault_key(b"chuchotez/1/fold", sealer)
        .expect("fold key");
    let mut frags = Vec::new();
    for cid_byte in [1u8, 2u8] {
        let cid = crate::protocol::v1::codec::bstr(engine.suite.b64u(), &[cid_byte; 32]);
        for i in 0..20u8 {
            let mut id = [0u8; 32];
            id[0] = cid_byte;
            id[1] = i;
            frags.push(Json::Object(vec![
                (
                    "tx_id".into(),
                    crate::protocol::v1::codec::bstr(engine.suite.b64u(), &id),
                ),
                ("conversation_id".into(), cid.clone()),
                ("last_i".into(), Json::Null),
                ("parts".into(), Json::Array(Vec::new())),
            ]));
        }
    }
    let json = Json::Object(vec![
        ("next_seq".into(), Json::Number(1)),
        ("type".into(), Json::String("v1-engine-snapshot".into())),
        ("fold_seq".into(), Json::Number(0)),
        ("frags".into(), Json::Array(frags)),
    ]);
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
    engine
        .apply_folded(&snapshot)
        .expect("fold may keep 32 incomplete fragment sets per conversation");
}
