//! Proofs for codec bounds found in the audit.

use super::super::Json;
use super::payload_from_json;

struct Hex;
impl super::super::Base64Url for Hex {
    fn encode(&self, src: &[u8]) -> String {
        src.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn decode(&self, src: &str) -> Result<Vec<u8>, super::super::Base64UrlError> {
        if !src.len().is_multiple_of(2) {
            return Err(super::super::Base64UrlError::Invalid);
        }
        let mut out = Vec::new();
        let b = src.as_bytes();
        let mut i = 0;
        while i < b.len() {
            let hi = match b[i] {
                b'0'..=b'9' => b[i] - b'0',
                b'a'..=b'f' => b[i] - b'a' + 10,
                _ => return Err(super::super::Base64UrlError::Invalid),
            };
            let lo = match b[i + 1] {
                b'0'..=b'9' => b[i + 1] - b'0',
                b'a'..=b'f' => b[i + 1] - b'a' + 10,
                _ => return Err(super::super::Base64UrlError::Invalid),
            };
            out.push((hi << 4) | lo);
            i += 2;
        }
        Ok(out)
    }
}

#[test]
fn payload_from_json_refuses_non_nfc_emoji() {
    let json = Json::Object(vec![
        ("type".into(), Json::String("v1-reaction".into())),
        ("target".into(), Json::String("07".repeat(32))),
        ("emoji".into(), Json::String("\u{212B}".into())),
        ("add".into(), Json::Bool(true)),
    ]);
    assert!(
        payload_from_json(&Hex, &json).is_err(),
        "TxReaction.emoji is NFC"
    );
}

#[test]
fn notice_refuses_wrong_length_intake_pk() {
    let json = Json::Object(vec![
        ("type".into(), Json::String("v1-handshake-notice".into())),
        ("policy".into(), Json::String("Classic".into())),
        ("intake_pk".into(), Json::String("00".into())),
        (
            "persistents".into(),
            Json::Array(vec![Json::Object(vec![
                ("kind".into(), Json::String("nostr".into())),
                ("address".into(), Json::String("wss://relay.example".into())),
            ])]),
        ),
        ("ephemerals".into(), Json::Array(Vec::new())),
        ("expires".into(), Json::Number(1)),
    ]);
    assert!(
        payload_from_json(&Hex, &json).is_err(),
        "Classic PublicKey is 32 bytes"
    );
}
