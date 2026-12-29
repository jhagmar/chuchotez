//! sendMedia accepts an NFC filename that contains a combining mark.

use super::support::established_pair;
use crate::protocol::v1::{Address, Kind, MediaDraft};

#[test]
fn send_media_accepts_nfc_filename_with_a_combining_mark() {
    let pair = established_pair();
    pair.engine
        .send_media(
            pair.ada,
            &pair.rng,
            pair.ada_ids,
            &[MediaDraft {
                media_bytes: b"abc".to_vec(),
                mime: "image/png".into(),
                filename: "\u{05D0}\u{05BF}.png".into(),
                kind: Kind::try_from("blossom").expect("k"),
                address: Address::try_from("https://blob.example").expect("a"),
            }],
            None,
            None,
        )
        .expect("NFC filename with a combining mark is legal");
}
