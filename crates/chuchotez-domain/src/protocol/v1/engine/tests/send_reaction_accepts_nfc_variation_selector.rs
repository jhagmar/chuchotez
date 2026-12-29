//! sendReaction accepts an NFC emoji with a variation selector.

use super::support::established_pair;
use crate::protocol::v1::payload::TxPayload;

#[test]
fn send_reaction_accepts_nfc_variation_selector() {
    let pair = established_pair();
    let sent = pair
        .engine
        .send_text(pair.ada.clone(), &pair.rng, pair.ada_ids, "hi", None)
        .expect("text");
    let target = sent
        .state
        .bodies()
        .into_iter()
        .find(|tx| matches!(tx.payload, TxPayload::Text(_)))
        .map(|tx| {
            pair.engine.tx_id(
                &sent
                    .state
                    .established_secret(pair.ada_ids.conversation_id)
                    .expect("sec"),
                &tx.payload,
            )
        })
        .expect("tx");
    pair.engine
        .send_reaction(
            sent.state,
            &pair.rng,
            pair.ada_ids,
            target,
            "\u{2764}\u{FE0F}",
            true,
        )
        .expect("NFC emoji with VS16 is legal");
}
