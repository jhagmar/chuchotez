//! NFC refuses a precomposed starter followed by a composing mark.

use super::support::established_pair;
use crate::protocol::v1::{EngineError, EngineState, Policy, UnlockSecret};

#[test]
fn send_text_refuses_non_nfc_precomposed_starter() {
    let pair = established_pair();
    assert_eq!(
        pair.engine
            .send_text(pair.ada, &pair.rng, pair.ada_ids, "\u{00DC}\u{0304}", None)
            .unwrap_err(),
        EngineError::MalformedPayload,
        "TxText.body is NFC; U+00DC U+0304 is not NFC"
    );
}

#[test]
fn wrap_dek_refuses_non_nfc_precomposed_starter_passphrase() {
    let mut engine = crate::protocol::v1::fixtures::test_engine();
    let rng = crate::protocol::v1::fixtures::CounterRng::new();
    assert_eq!(
        engine
            .wrap_dek(
                EngineState::new(),
                &rng,
                Policy::Classic,
                &UnlockSecret::Passphrase("pass\u{00DC}\u{0304}word".into()),
            )
            .unwrap_err(),
        EngineError::UnlockFailed
    );
}
