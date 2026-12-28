//! vault header fold lock and rewrap.

use super::support::unlock_tick;
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::{VAULT_M, VAULT_MAX_UNCOMPRESSED, VAULT_P, VAULT_T};
use crate::protocol::v1::{EngineError, EngineState, Json, Policy, UnlockSecret};
use crate::protocol::{Random32, Rng};
use std::cell::Cell;

struct SaltRng {
    n: Cell<u8>,
}

impl Rng for SaltRng {
    fn random32(&self) -> Random32 {
        let i = self.n.get();
        self.n.set(i.wrapping_add(1));
        Random32::from_bytes([i; 32])
    }
}

#[test]
fn two_folds_of_the_same_state_use_distinct_nonces() {
    let (engine, rng, state) = unlock_tick();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let first = engine.fold(created.state.clone()).expect("fold-a");
    let second = engine.fold(created.state).expect("fold-b");
    assert_ne!(
        &first.snapshot[32..44],
        &second.snapshot[32..44],
        "each fold seals under a unique FD01 nonce"
    );
}

#[test]
fn failed_wrap_dek_leaves_the_engine_locked() {
    let mut engine = test_engine();
    let rng = CounterRng::new();
    assert_eq!(
        engine
            .wrap_dek(
                EngineState::new(),
                &rng,
                Policy::Classic,
                &UnlockSecret::Passphrase("short".into()),
            )
            .unwrap_err(),
        EngineError::UnlockFailed
    );
    assert_eq!(
        engine.tick(EngineState::new(), 1).unwrap_err(),
        EngineError::Locked
    );
}

#[test]
fn rewrap_keeps_the_other_vault_secret() {
    let mut engine = test_engine();
    let rng = CounterRng::new();
    let pass = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("pass");
    let prf = engine
        .wrap_dek(
            pass.state,
            &rng,
            Policy::Classic,
            &UnlockSecret::Prf([8; 32]),
        )
        .expect("prf");
    engine.lock();
    engine
        .unlock(&prf.header, &UnlockSecret::Prf([8; 32]))
        .expect("PRF wrap opens after a PRF rewrap");
    engine.lock();
    assert_eq!(
        engine
            .unlock(&prf.header, &UnlockSecret::Passphrase("passpass".into()))
            .unwrap_err(),
        EngineError::UnlockFailed,
        "a PRF rewrap mints a fresh salt, so the previous passphrase wrap is dropped"
    );
}

#[test]
fn wrap_dek_refuses_a_non_nfc_passphrase() {
    let mut engine = test_engine();
    let rng = CounterRng::new();
    assert!(
        engine
            .wrap_dek(
                EngineState::new(),
                &rng,
                Policy::Classic,
                &UnlockSecret::Passphrase("passpasse\u{0301}".into()),
            )
            .is_err(),
        "passphrase is Unicode NFC"
    );
}

#[test]
fn unlock_refuses_a_short_passphrase() {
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
    assert_eq!(
        engine
            .unlock(&wrapped.header, &UnlockSecret::Passphrase("short".into()))
            .unwrap_err(),
        EngineError::UnlockFailed
    );
}

#[test]
fn unlock_refuses_a_vault_header_with_an_extra_member() {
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
    let raw = engine
        .suite
        .compress()
        .decompress(&wrapped.header, VAULT_MAX_UNCOMPRESSED)
        .expect("z");
    let json = engine.suite.canonical_json().decode(&raw).expect("j");
    let Json::Object(mut members) = json else {
        panic!("header");
    };
    members.push(("extra".into(), Json::Bool(true)));
    let packed = engine
        .suite
        .compress()
        .compress(&engine.suite.canonical_json().encode(&Json::Object(members)));
    engine.lock();
    assert_eq!(
        engine
            .unlock(&packed, &UnlockSecret::Passphrase("passpass".into()))
            .unwrap_err(),
        EngineError::UnlockFailed
    );
}

#[test]
fn apply_folded_refuses_a_forged_tx_id() {
    let (engine, rng, state) = unlock_tick();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let folded = engine.fold(created.state).expect("fold");
    let sealer =
        crate::protocol::v1::DeviceId::from_bytes(folded.snapshot[..32].try_into().unwrap());
    let nonce =
        crate::protocol::v1::AeadNonce::from_bytes(folded.snapshot[32..44].try_into().unwrap());
    let key = engine
        .vault_key(b"chuchotez/1/fold", sealer)
        .expect("fold key");
    let packed = engine
        .suite
        .aead()
        .open(&key, &nonce, b"", &folded.snapshot[44..])
        .expect("open");
    let canonical = engine
        .suite
        .compress()
        .decompress(
            &packed,
            crate::protocol::v1::payload::PERSIST_MAX_UNCOMPRESSED,
        )
        .expect("z");
    let mut json = engine.suite.canonical_json().decode(&canonical).expect("j");
    let Json::Object(members) = &mut json else {
        panic!("snap");
    };
    let txs = members
        .iter_mut()
        .find(|(k, _)| k == "txs")
        .map(|(_, v)| v)
        .expect("txs");
    let Json::Array(rows) = txs else {
        panic!("txs");
    };
    let Json::Object(row) = &mut rows[0] else {
        panic!("row");
    };
    let tx = row.iter_mut().find(|(k, _)| k == "tx_id").expect("id");
    tx.1 = Json::String(engine.suite.b64u().encode(&[0x11; 32]));
    let packed = engine
        .suite
        .compress()
        .compress(&engine.suite.canonical_json().encode(&json));
    let ct = engine.suite.aead().seal(&key, &nonce, b"", &packed);
    let mut snapshot = folded.snapshot[..44].to_vec();
    snapshot.extend_from_slice(&ct);
    assert_eq!(
        engine.apply_folded(&snapshot).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn apply_folded_refuses_an_extra_snapshot_member() {
    let (engine, rng, state) = unlock_tick();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let folded = engine.fold(created.state).expect("fold");
    let sealer =
        crate::protocol::v1::DeviceId::from_bytes(folded.snapshot[..32].try_into().unwrap());
    let nonce =
        crate::protocol::v1::AeadNonce::from_bytes(folded.snapshot[32..44].try_into().unwrap());
    let key = engine
        .vault_key(b"chuchotez/1/fold", sealer)
        .expect("fold key");
    let packed = engine
        .suite
        .aead()
        .open(&key, &nonce, b"", &folded.snapshot[44..])
        .expect("open");
    let canonical = engine
        .suite
        .compress()
        .decompress(
            &packed,
            crate::protocol::v1::payload::PERSIST_MAX_UNCOMPRESSED,
        )
        .expect("z");
    let json = engine.suite.canonical_json().decode(&canonical).expect("j");
    let Json::Object(mut members) = json else {
        panic!("snap");
    };
    members.push(("extra".into(), Json::Bool(true)));
    let packed = engine
        .suite
        .compress()
        .compress(&engine.suite.canonical_json().encode(&Json::Object(members)));
    let ct = engine.suite.aead().seal(&key, &nonce, b"", &packed);
    let mut snapshot = folded.snapshot[..44].to_vec();
    snapshot.extend_from_slice(&ct);
    assert_eq!(
        engine.apply_folded(&snapshot).unwrap_err(),
        EngineError::MalformedPersist
    );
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
fn rewrap_mints_a_fresh_salt() {
    let mut engine = test_engine();
    let rng = SaltRng { n: Cell::new(1) };
    let pass = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("pass");
    let first_salt = header_members(&engine, &pass.header)
        .into_iter()
        .find(|(k, _)| k == "salt")
        .map(|(_, v)| v)
        .expect("salt");
    let again = engine
        .wrap_dek(
            pass.state,
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("newpass1".into()),
        )
        .expect("rewrap");
    let second_salt = header_members(&engine, &again.header)
        .into_iter()
        .find(|(k, _)| k == "salt")
        .map(|(_, v)| v)
        .expect("salt");
    assert_ne!(
        first_salt, second_salt,
        "changing the passphrase writes a new header whose salt is fresh"
    );
}

#[test]
fn rewrap_after_unlock_keeps_the_other_vault_secret() {
    let mut engine = test_engine();
    let rng = CounterRng::new();
    let pass = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("pass");
    let prf = engine
        .wrap_dek(
            pass.state,
            &rng,
            Policy::Classic,
            &UnlockSecret::Prf([8; 32]),
        )
        .expect("prf");
    engine.lock();
    engine
        .unlock(&prf.header, &UnlockSecret::Prf([8; 32]))
        .expect("unlock");
    let rewrapped = engine
        .wrap_dek(
            prf.state,
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("newpass1".into()),
        )
        .expect("rewrap");
    engine.lock();
    engine
        .unlock(&rewrapped.header, &UnlockSecret::Prf([8; 32]))
        .expect("PRF wrap remains after a passphrase rewrap that follows unlock");
}

#[test]
fn fold_nonce_does_not_repeat_after_engine_reload() {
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
    let (created, _) = engine.create_user(ticked.state, &rng).expect("user");
    let first = engine.fold(created.state).expect("fold-a");
    let mut reloaded = test_engine();
    reloaded
        .unlock(
            &wrapped.header,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("unlock");
    let restored = reloaded.apply_folded(&first.snapshot).expect("apply");
    let second = reloaded.fold(restored).expect("fold-b");
    assert_ne!(
        &first.snapshot[32..44],
        &second.snapshot[32..44],
        "a reloaded Engine does not reuse an FD01 nonce under the same fold_key"
    );
}

fn wrapped_passphrase() -> (crate::protocol::v1::Engine, Vec<u8>) {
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
    (engine, wrapped.header)
}

#[test]
fn unlock_refuses_a_vault_header_whose_m_is_not_v1() {
    let (mut engine, header) = wrapped_passphrase();
    let mut members = header_members(&engine, &header);
    for (k, v) in &mut members {
        if k == "m" {
            *v = Json::Number(1);
        }
    }
    let packed = pack_header(&engine, members);
    engine.lock();
    assert_eq!(
        engine
            .unlock(&packed, &UnlockSecret::Passphrase("passpass".into()))
            .unwrap_err(),
        EngineError::UnlockFailed,
        "unlock refuses a header whose m is not the v1 Argon2id memory"
    );
    assert_eq!(VAULT_M, 19456);
}

#[test]
fn unlock_refuses_a_vault_header_whose_type_is_not_v1() {
    let (mut engine, header) = wrapped_passphrase();
    let mut members = header_members(&engine, &header);
    for (k, v) in &mut members {
        if k == "type" {
            *v = Json::String("v0-vault-header".into());
        }
    }
    let packed = pack_header(&engine, members);
    engine.lock();
    assert_eq!(
        engine
            .unlock(&packed, &UnlockSecret::Passphrase("passpass".into()))
            .unwrap_err(),
        EngineError::UnlockFailed,
        "unlock refuses a header whose type is not v1-vault-header"
    );
}

#[test]
fn unlock_refuses_a_vault_header_whose_t_or_p_is_not_v1() {
    let (mut engine, header) = wrapped_passphrase();
    for key in ["t", "p"] {
        let mut members = header_members(&engine, &header);
        for (k, v) in &mut members {
            if k == key {
                *v = Json::Number(9);
            }
        }
        let packed = pack_header(&engine, members);
        engine.lock();
        assert_eq!(
            engine
                .unlock(&packed, &UnlockSecret::Passphrase("passpass".into()))
                .unwrap_err(),
            EngineError::UnlockFailed
        );
    }
    assert_eq!(VAULT_T, 2);
    assert_eq!(VAULT_P, 1);
}
