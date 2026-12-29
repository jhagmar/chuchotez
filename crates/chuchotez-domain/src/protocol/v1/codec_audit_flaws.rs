//! Proofs for codec bounds found in the audit.

use super::super::Json;
use super::super::payload::{GroupMember, TxGroupRoster, TxPayload};
use super::payload_from_json;
use crate::protocol::v1::Base64Url;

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
fn hex_decode_refuses_odd_and_non_hex() {
    assert!(Hex.decode("0").is_err());
    assert!(Hex.decode("gg").is_err());
    assert!(Hex.decode("0g").is_err());
    assert_eq!(Hex.decode("0a").expect("hex"), vec![10]);
    assert_eq!(Hex.encode(&[10]), "0a");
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

#[test]
fn identity_parse_refuses_wrong_policy_key_lengths() {
    let json = Json::Object(vec![
        (
            "type".into(),
            Json::String("v1-engine-create-identity".into()),
        ),
        ("user_id".into(), Json::String("01".repeat(32))),
        ("identity_id".into(), Json::String("02".repeat(32))),
        ("policy".into(), Json::String("Classic".into())),
        (
            "encryption".into(),
            Json::Object(vec![
                ("pk".into(), Json::String("01".into())),
                ("sk".into(), Json::String("02".into())),
            ]),
        ),
        (
            "signing".into(),
            Json::Object(vec![
                ("pk".into(), Json::String("03".into())),
                ("sk".into(), Json::String("04".into())),
            ]),
        ),
    ]);
    assert!(
        payload_from_json(&Hex, &json).is_err(),
        "TxEngineCreateIdentity key lengths follow Policy"
    );
}

#[test]
fn roster_refuses_empty_or_oversize_members() {
    let empty = super::payload_to_json(
        &Hex,
        &TxPayload::GroupRoster(TxGroupRoster {
            group_id: crate::protocol::v1::ConversationId::from_bytes([5; 32]),
            epoch: 1,
            members: Vec::new(),
            sig: vec![1],
        }),
    );
    assert!(
        payload_from_json(&Hex, &empty).is_err(),
        "TxGroupRoster.members is [1*32]"
    );
    let too_many = super::payload_to_json(
        &Hex,
        &TxPayload::GroupRoster(TxGroupRoster {
            group_id: crate::protocol::v1::ConversationId::from_bytes([5; 32]),
            epoch: 1,
            members: (0..33)
                .map(|i| GroupMember {
                    signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![i as u8]),
                    encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![
                        i as u8,
                    ]),
                    send_tag_key: crate::protocol::v1::TagKey::from_bytes([i as u8; 32]),
                    eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([i as u8; 32]),
                })
                .collect(),
            sig: vec![1],
        }),
    );
    assert!(
        payload_from_json(&Hex, &too_many).is_err(),
        "TxGroupRoster.members is [1*32]"
    );
}

#[test]
fn reaction_parse_accepts_nfc_keycap_emoji() {
    let json = Json::Object(vec![
        ("type".into(), Json::String("v1-reaction".into())),
        ("target".into(), Json::String("01".repeat(32))),
        ("emoji".into(), Json::String("1\u{FE0F}\u{20E3}".into())),
        ("add".into(), Json::Bool(true)),
    ]);
    assert!(
        payload_from_json(&Hex, &json).is_ok(),
        "TxReaction.emoji is NFC"
    );
}

#[test]
fn intro_parse_refuses_wrong_policy_key_length() {
    use super::payload_to_json;
    use crate::protocol::v1::payload::{TxInviterIntro, TxPayload};
    use crate::protocol::v1::{DisplayName, OnWirePrefs, TagKey};
    let intro = TxPayload::InviterIntro(TxInviterIntro {
        name: DisplayName::try_from("Ada").expect("n"),
        profile_pic: None,
        send_tag_key: TagKey::from_bytes([1; 32]),
        eph_send_tag_key: TagKey::from_bytes([2; 32]),
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![3; 32]),
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![4; 32]),
        seed_ct: vec![5; 32],
        prefs: OnWirePrefs {
            read_receipts: true,
            online_visible: true,
            send_typing: true,
            disappear_after: None,
            wake: None,
        },
    });
    let mut json = payload_to_json(&Hex, &intro);
    if let Json::Object(members) = &mut json
        && let Some((_, slot)) = members.iter_mut().find(|(k, _)| k == "encryption_pk")
    {
        *slot = Json::String("01".into());
    }
    assert!(
        payload_from_json(&Hex, &json).is_err(),
        "TxInviterIntro.encryption_pk length follows Policy"
    );
}

fn mutate_bstr(json: &mut Json, key: &str, value: &str) {
    if let Json::Object(members) = json
        && let Some((_, slot)) = members.iter_mut().find(|(k, _)| k == key)
    {
        *slot = Json::String(value.into());
    }
}

#[test]
fn group_payload_parse_refuses_wrong_policy_lengths() {
    use super::payload_to_json;
    use crate::protocol::v1::payload::{
        GroupMember, TxGroupInvite, TxGroupRoster, TxGroupWrap, TxPayload,
    };
    use crate::protocol::v1::{
        Address, ConversationId, DisplayName, DurableChannel, Kind, Tag, TagKey,
    };

    let mut invite = payload_to_json(
        &Hex,
        &TxPayload::GroupInvite(TxGroupInvite {
            group_id: ConversationId::from_bytes([5; 32]),
            owner_signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
            owner_send_tag_key: TagKey::from_bytes([4; 32]),
            owner_eph_send_tag_key: TagKey::from_bytes([5; 32]),
            persistents: vec![DurableChannel::new(
                Kind::try_from("nostr").expect("k"),
                Address::try_from("wss://relay.example").expect("a"),
            )],
            ephemerals: Vec::new(),
            name: DisplayName::try_from("Team").expect("n"),
            photo: None,
            invitee_signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![2; 32]),
            group_secret_ct: vec![3; 92],
        }),
    );
    mutate_bstr(&mut invite, "owner_signing_pk", "01");
    assert!(
        payload_from_json(&Hex, &invite).is_err(),
        "TxGroupInvite.owner_signing_pk length follows Policy"
    );

    let mut roster = payload_to_json(
        &Hex,
        &TxPayload::GroupRoster(TxGroupRoster {
            group_id: ConversationId::from_bytes([5; 32]),
            epoch: 1,
            members: vec![GroupMember {
                signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
                encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![2; 32]),
                send_tag_key: TagKey::from_bytes([4; 32]),
                eph_send_tag_key: TagKey::from_bytes([5; 32]),
            }],
            sig: vec![9; 64],
        }),
    );
    mutate_bstr(&mut roster, "sig", "01");
    assert!(
        payload_from_json(&Hex, &roster).is_err(),
        "TxGroupRoster.sig length follows Policy"
    );

    let mut wrap = payload_to_json(
        &Hex,
        &TxPayload::Wrap {
            advertise_tx: Tag::from_bytes([1; 32]),
            kem_ct: vec![2; 32],
        },
    );
    mutate_bstr(&mut wrap, "kem_ct", "01");
    assert!(
        payload_from_json(&Hex, &wrap).is_err(),
        "TxWrap.kem_ct length follows Policy"
    );

    let mut group_wrap = payload_to_json(
        &Hex,
        &TxPayload::GroupWrap(TxGroupWrap {
            to: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
            from: crate::protocol::v1::SigningPublicKey::from_bytes(vec![2; 32]),
            kem_ct: vec![3; 32],
            advertise_tx: Tag::from_bytes([4; 32]),
        }),
    );
    mutate_bstr(&mut group_wrap, "kem_ct", "01");
    assert!(
        payload_from_json(&Hex, &group_wrap).is_err(),
        "TxGroupWrap.kem_ct length follows Policy"
    );

    let mut kick = payload_to_json(
        &Hex,
        &TxPayload::GroupKick {
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
        },
    );
    mutate_bstr(&mut kick, "signing_pk", "01");
    assert!(
        payload_from_json(&Hex, &kick).is_err(),
        "TxGroupKick.signing_pk length follows Policy"
    );
}

#[test]
fn advertise_parse_refuses_wrong_policy_key_length() {
    let json = Json::Object(vec![
        ("type".into(), Json::String("v1-advertise".into())),
        ("encaps_pk".into(), Json::String("01".into())),
    ]);
    assert!(
        payload_from_json(&Hex, &json).is_err(),
        "TxAdvertise.encaps_pk length follows Policy"
    );
}

#[test]
fn prefs_parse_refuses_disappear_after_zero() {
    let json = Json::Object(vec![
        ("type".into(), Json::String("v1-prefs".into())),
        ("read_receipts".into(), Json::Bool(true)),
        ("online_visible".into(), Json::Bool(true)),
        ("send_typing".into(), Json::Bool(true)),
        ("disappear_after".into(), Json::Number(0)),
        ("wake".into(), Json::Null),
    ]);
    assert!(
        payload_from_json(&Hex, &json).is_err(),
        "disappear_after is nil or a positive duration"
    );
}

#[test]
fn sync_dek_parse_refuses_a_short_or_oversize_ct() {
    let short = Json::Object(vec![
        ("type".into(), Json::String("v1-sync-dek".into())),
        ("ct".into(), Json::String("01".into())),
    ]);
    assert!(
        payload_from_json(&Hex, &short).is_err(),
        "TxSyncDek.ct is kem_ct, a 12-byte nonce, and an AEAD of the DEK"
    );
    let over = Json::Object(vec![
        ("type".into(), Json::String("v1-sync-dek".into())),
        ("ct".into(), Json::String("01".repeat(200))),
    ]);
    assert!(payload_from_json(&Hex, &over).is_err());
}
