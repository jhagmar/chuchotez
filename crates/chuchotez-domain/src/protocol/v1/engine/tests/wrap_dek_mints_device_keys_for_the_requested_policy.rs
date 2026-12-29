//! wrapDek mints this device's keys for the requested Policy.

use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::{EngineState, Policy, UnlockSecret, kem_pk_len};

#[test]
fn wrap_dek_mints_device_keys_for_the_requested_policy() {
    let mut engine = test_engine();
    let rng = CounterRng::new();
    let classic = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("classic");
    let hybrid = engine
        .wrap_dek(
            classic.state,
            &rng,
            Policy::Hybrid,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("hybrid");
    let pk_len = hybrid
        .state
        .device
        .keys
        .as_ref()
        .expect("keys")
        .enc
        .public_bytes()
        .len();
    assert_eq!(
        pk_len,
        kem_pk_len(Policy::Hybrid),
        "wrapDek mints this device's keys for that Policy"
    );
}
