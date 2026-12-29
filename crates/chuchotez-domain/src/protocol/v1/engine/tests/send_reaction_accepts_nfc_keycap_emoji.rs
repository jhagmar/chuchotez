//! sendReaction accepts an NFC keycap emoji.

use super::support::established_pair;
use crate::protocol::v1::payload::TxPayload;

#[test]
fn send_reaction_accepts_nfc_keycap_emoji() {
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
            "1\u{FE0F}\u{20E3}",
            true,
        )
        .expect("NFC keycap emoji is legal");
}
