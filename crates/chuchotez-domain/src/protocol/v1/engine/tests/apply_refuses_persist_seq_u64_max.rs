//! Apply refuses persist seq 2^64-1.

use super::support::unlock_tick;
use crate::protocol::v1::{AeadNonce, Engine, EngineError};

#[test]
fn apply_refuses_persist_seq_u64_max() {
    let (engine, rng, state) = unlock_tick();
    let created = engine.create_user(state, &rng).expect("user");
    let rec = created.0.persist()[0].clone();
    let sealer = Engine::sealer_id(&created.0.state).expect("sealer");
    let key = engine
        .vault_key(b"chuchotez/1/persist", sealer)
        .expect("key");
    let nonce_bytes: [u8; 12] = rec[32..44].try_into().expect("nonce");
    let packed = engine
        .suite
        .aead()
        .open(&key, &AeadNonce::from_bytes(nonce_bytes), b"", &rec[44..])
        .expect("open");
    let mut max_nonce = nonce_bytes;
    max_nonce[4..].copy_from_slice(&u64::MAX.to_be_bytes());
    let ct = engine
        .suite
        .aead()
        .seal(&key, &AeadNonce::from_bytes(max_nonce), b"", &packed);
    let mut forged = Vec::new();
    forged.extend_from_slice(&rec[..32]);
    forged.extend_from_slice(&max_nonce);
    forged.extend_from_slice(&ct);
    let mut engine = engine;
    assert_eq!(
        engine.apply(created.0.state, &forged).unwrap_err(),
        EngineError::MalformedPersist,
        "persist seq is 0 <= seq < 2^64-1"
    );
}
