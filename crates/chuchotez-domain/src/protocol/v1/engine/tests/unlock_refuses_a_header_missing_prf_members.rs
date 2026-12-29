//! Unlock refuses a VaultHeader that omits required members.

use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::VAULT_MAX_UNCOMPRESSED;
use crate::protocol::v1::{EngineError, EngineState, Json, Policy, UnlockSecret};

#[test]
fn unlock_refuses_a_header_missing_prf_members() {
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
    let packed = engine
        .suite
        .compress()
        .decompress(&wrapped.header, VAULT_MAX_UNCOMPRESSED)
        .expect("z");
    let json = engine.suite.canonical_json().decode(&packed).expect("j");
    let Json::Object(members) = json else {
        panic!("header");
    };
    let kept: Vec<_> = members
        .into_iter()
        .filter(|(k, _)| k != "prf_nonce" && k != "prf_wrapped_dek")
        .collect();
    let header = engine
        .suite
        .compress()
        .compress(&engine.suite.canonical_json().encode(&Json::Object(kept)));
    engine.lock();
    assert_eq!(
        engine
            .unlock(&header, &UnlockSecret::Passphrase("passpass".into()))
            .unwrap_err(),
        EngineError::UnlockFailed,
        "J inverse refuses missing VaultHeader members"
    );
}
