use super::super::payload::{Ticket, TxPayload, VaultHeader};
use super::super::{
    Address, Base64Url, Base64UrlError, ConversationId, DeviceId, DurableChannel, IdentityId, Json,
    Kind, Secret, Tag, TagKey, UnixSeconds, UserId,
};
use super::{
    durable_json, extra_ok, get, get_bool, get_str, get_tag, get_u64, id32, parse_durable_list,
    parse_ephemeral_list, parse_hlc, parse_obj, parse_opt_str, payload_from_json, payload_type,
    ticket_from_json, ticket_to_json, vault_header_to_json,
};

struct Hex;
impl Base64Url for Hex {
    fn encode(&self, src: &[u8]) -> String {
        src.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn decode(&self, src: &str) -> Result<Vec<u8>, Base64UrlError> {
        if !src.len().is_multiple_of(2) {
            return Err(Base64UrlError::Invalid);
        }
        let mut out = Vec::new();
        let b = src.as_bytes();
        let mut i = 0;
        while i < b.len() {
            let hi = match b[i] {
                b'0'..=b'9' => b[i] - b'0',
                b'a'..=b'f' => b[i] - b'a' + 10,
                _ => return Err(Base64UrlError::Invalid),
            };
            let lo = match b[i + 1] {
                b'0'..=b'9' => b[i + 1] - b'0',
                b'a'..=b'f' => b[i + 1] - b'a' + 10,
                _ => return Err(Base64UrlError::Invalid),
            };
            out.push((hi << 4) | lo);
            i += 2;
        }
        Ok(out)
    }
}

#[test]
fn ticket_roundtrip() {
    let ch = DurableChannel::new(
        Kind::try_from("nostr").expect("k"),
        Address::try_from("wss://relay.example").expect("a"),
    );
    let ticket = Ticket {
        secret: Secret::from_bytes([9; 32]),
        persistents: vec![ch.clone()],
        expires: UnixSeconds::from_u64(99),
    };
    let json = ticket_to_json(&Hex, &ticket);
    let back = ticket_from_json(&Hex, &json).expect("parse");
    assert_eq!(back.expires, UnixSeconds::from_u64(99));
    assert!(Hex.decode("a").is_err());
    assert!(Hex.decode("zz").is_err());
    assert!(Hex.decode("0g").is_err());
    assert_eq!(payload_type(&TxPayload::Confirm), "v1-handshake-confirm");
    assert!(id32(vec![1u8], TagKey::from_bytes).is_err());
    assert!(id32(vec![1u8], UserId::from_bytes).is_err());
    assert!(id32(vec![1u8], IdentityId::from_bytes).is_err());
    assert!(id32(vec![1u8], ConversationId::from_bytes).is_err());
    assert!(id32(vec![1u8], DeviceId::from_bytes).is_err());
    assert!(id32(vec![0u8; 32], Tag::from_bytes).is_ok());
    assert!(super::parse_name("Ada").is_ok());
    assert!(super::parse_name("").is_err());
    assert_eq!(payload_type(&TxPayload::EngineInit), "v1-engine-init");
    assert_eq!(payload_type(&TxPayload::GroupLeave), "v1-group-leave");
    assert_eq!(payload_type(&TxPayload::Reject), "v1-handshake-reject");
    assert!(ticket_from_json(&Hex, &Json::Null).is_err());
    assert!(ticket_from_json(&Hex, &Json::Object(vec![("type".into(), Json::Number(1))])).is_err());
    let mut bad = ticket_to_json(&Hex, &ticket);
    fn shove_extra(j: &mut Json) {
        let Json::Object(m) = j else {
            return;
        };
        m.push(("extra".into(), Json::Null));
    }
    shove_extra(&mut bad);
    shove_extra(&mut Json::Null);
    assert!(ticket_from_json(&Hex, &bad).is_err());
    let empty = Json::Object(vec![
        ("type".into(), Json::String("v1-handshake-ticket".into())),
        ("secret".into(), Json::String("00".repeat(32))),
        ("persistents".into(), Json::Array(Vec::new())),
        ("expires".into(), Json::Number(1)),
    ]);
    assert!(ticket_from_json(&Hex, &empty).is_err());
    let many_ch = DurableChannel::new(
        Kind::try_from("nostr").expect("k"),
        Address::try_from("wss://relay.example").expect("a"),
    );
    let many = Json::Object(vec![
        ("type".into(), Json::String("v1-handshake-ticket".into())),
        ("secret".into(), Json::String("00".repeat(32))),
        (
            "persistents".into(),
            Json::Array(
                (0..5)
                    .map(|i| {
                        let ch = DurableChannel::new(
                            Kind::try_from("nostr").expect("k"),
                            Address::try_from(format!("wss://relay{i}.example").as_str())
                                .expect("a"),
                        );
                        durable_json(&ch)
                    })
                    .collect(),
            ),
        ),
        ("expires".into(), Json::Number(1)),
    ]);
    let _ = many_ch;
    assert!(ticket_from_json(&Hex, &many).is_err());
    let eph = Json::Object(vec![
        ("kind".into(), Json::String("webrtc".into())),
        ("address".into(), Json::String("https://eph.example".into())),
    ]);
    assert!(parse_ephemeral_list(&Json::Array(vec![eph; 5])).is_err());
    assert!(
        extra_ok(
            &[
                ("type".into(), Json::String("v1-dm-ticket".into())),
                ("type".into(), Json::String("v1-dm-ticket".into())),
            ],
            &["type", "secret", "persistents", "expires"],
        )
        .is_err(),
        "J inverse refuses a duplicate object key"
    );
    let wrong_ty = Json::Object(vec![
        ("type".into(), Json::String("nope".into())),
        ("secret".into(), Json::String("00".repeat(32))),
        ("persistents".into(), Json::Array(vec![durable_json(&ch)])),
        ("expires".into(), Json::Number(1)),
    ]);
    assert!(ticket_from_json(&Hex, &wrong_ty).is_err());
    let empty_p = Json::Object(vec![
        ("type".into(), Json::String("v1-handshake-ticket".into())),
        ("secret".into(), Json::String("00".repeat(32))),
        ("persistents".into(), Json::Array(Vec::new())),
        ("expires".into(), Json::Number(1)),
    ]);
    assert!(ticket_from_json(&Hex, &empty_p).is_err());
    assert!(parse_durable_list(&Json::Null).is_err());
    assert!(parse_ephemeral_list(&Json::Null).is_err());
    assert!(parse_obj(&Json::Null).is_err());
    assert!(get(&[], "x").is_err());
    assert!(get_str(&[("k".into(), Json::Number(1))], "k").is_err());
    assert!(get_u64(&[("k".into(), Json::Bool(true))], "k").is_err());
    assert!(get_bool(&[("k".into(), Json::String("x".into()))], "k").is_err());
    assert!(get_tag(&Hex, &[("k".into(), Json::String("aa".into()))], "k").is_err());
    assert!(parse_hlc(&Json::Null).is_err());
    assert!(extra_ok(&[("z".into(), Json::Null)], &["a"]).is_err());
    let header = VaultHeader {
        salt: [1; 16],
        m: 8,
        t: 1,
        p: 1,
        passphrase_nonce: None,
        passphrase_wrapped_dek: None,
        prf_nonce: None,
        prf_wrapped_dek: None,
    };
    let _ = vault_header_to_json(&Hex, &header);
    assert!(
        payload_from_json(
            &Hex,
            &Json::Object(vec![("type".into(), Json::String("unknown".into()))])
        )
        .is_err()
    );
    assert!(parse_opt_str(&Json::Null).unwrap().is_none());
    assert_eq!(
        parse_opt_str(&Json::String("x".into())).unwrap().as_deref(),
        Some("x")
    );
}
