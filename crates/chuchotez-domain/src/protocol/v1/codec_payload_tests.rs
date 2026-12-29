use super::super::defaults::{Defaults, DisplayName, NotificationPrivacy, OnWirePrefs, ProfilePic};
use super::super::payload::{
    DurableBody, GroupMember, Hlc, TxEdit, TxGroupInvite, TxGroupRoster, TxGroupWrap,
    TxInviteeIntro, TxInviterIntro, TxMedia, TxNotice, TxPayload, TxReaction, TxText, VaultHeader,
};
use super::super::{
    Address, Base64Url, Base64UrlError, ConversationId, DeviceId, DurableChannel, EphemeralChannel,
    IdentityId, Json, KeyPair, Kind, SigningKeyPair, Tag, TagKey, UnixSeconds, UserId, Wake,
};
use super::{
    durable_body_from_json, durable_body_to_json, id32, parse_opt_str, parse_opt_tag,
    parse_opt_u64, parse_pic, payload_from_json, payload_to_json, vault_header_to_json,
};
use crate::protocol::Policy;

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

fn webp() -> ProfilePic {
    let mut b = vec![0u8; 16];
    b[0..4].copy_from_slice(b"RIFF");
    b[8..12].copy_from_slice(b"WEBP");
    ProfilePic::try_from(b.as_slice()).expect("webp")
}

fn name() -> DisplayName {
    DisplayName::try_from("Ada").expect("n")
}

fn ch() -> DurableChannel {
    DurableChannel::new(
        Kind::try_from("nostr").expect("k"),
        Address::try_from("wss://relay.example").expect("a"),
    )
}

fn eph() -> EphemeralChannel {
    EphemeralChannel::new(
        Kind::try_from("webrtc").expect("k"),
        Address::try_from("stun:stun.example").expect("a"),
    )
}

fn prefs() -> OnWirePrefs {
    OnWirePrefs {
        read_receipts: true,
        online_visible: true,
        send_typing: false,
        disappear_after: None,
        wake: None,
    }
}

fn roundtrip(payload: TxPayload) {
    let json = payload_to_json(&Hex, &payload);
    let back = payload_from_json(&Hex, &json).expect("round");
    assert_eq!(back, payload);
    let body = DurableBody {
        conversation_id: ConversationId::from_bytes([2; 32]),
        hlc: Hlc {
            wall_ms: 1,
            counter: 2,
        },
        payload,
    };
    let bj = durable_body_to_json(&Hex, &body);
    let bb = durable_body_from_json(&Hex, &bj).expect("body");
    assert_eq!(bb, body);
}

#[test]
fn payload_roundtrips() {
    let tag = Tag::from_bytes([3; 32]);
    let tk = TagKey::from_bytes([4; 32]);
    roundtrip(TxPayload::Confirm);
    roundtrip(TxPayload::Reject);
    roundtrip(TxPayload::EngineInit);
    roundtrip(TxPayload::GroupLeave);
    roundtrip(TxPayload::Notice(TxNotice {
        policy: Policy::Hybrid,
        intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 1216]),
        persistents: vec![ch()],
        ephemerals: vec![eph()],
        expires: UnixSeconds::from_u64(9),
    }));
    roundtrip(TxPayload::InviterIntro(TxInviterIntro {
        name: name(),
        profile_pic: Some(webp()),
        send_tag_key: tk,
        eph_send_tag_key: tk,
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![9; 32]),
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![8; 32]),
        seed_ct: vec![7; 32],
        prefs: prefs(),
    }));
    roundtrip(TxPayload::InviteeIntro(TxInviteeIntro {
        name: name(),
        profile_pic: None,
        send_tag_key: tk,
        eph_send_tag_key: tk,
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![9; 32]),
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![8; 32]),
        intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![6; 32]),
        seed_ct: vec![7; 32],
        prefs: prefs(),
    }));
    roundtrip(TxPayload::Text(TxText {
        body: "hi".into(),
        reply_to: Some(tag),
        expire_at: Some(UnixSeconds::from_u64(3)),
    }));
    roundtrip(TxPayload::Text(TxText {
        body: "hi".into(),
        reply_to: None,
        expire_at: None,
    }));
    roundtrip(TxPayload::Edit(TxEdit {
        target: tag,
        body: "x".into(),
    }));
    roundtrip(TxPayload::Remove { target: tag });
    roundtrip(TxPayload::Reaction(TxReaction {
        target: tag,
        emoji: "👍".into(),
        add: true,
    }));
    roundtrip(TxPayload::Read { up_to: tag });
    roundtrip(TxPayload::Delivered { up_to: tag });
    roundtrip(TxPayload::Media(TxMedia {
        mime: "image/png".into(),
        filename: "a.png".into(),
        hash: tag,
        kind: Kind::try_from("blossom").expect("k"),
        address: Address::try_from("https://blob.example").expect("a"),
        tag,
        caption: Some("c".into()),
        reply_to: Some(tag),
        expire_at: Some(UnixSeconds::from_u64(9)),
    }));
    roundtrip(TxPayload::Advertise {
        encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
    });
    roundtrip(TxPayload::Wrap {
        advertise_tx: Tag::from_bytes([0; 32]),
        kem_ct: vec![2; 32],
    });
    roundtrip(TxPayload::Ack { ratchet_ack: tag });
    roundtrip(TxPayload::Name { name: name() });
    roundtrip(TxPayload::Photo {
        profile_pic: Some(webp()),
    });
    roundtrip(TxPayload::Photo { profile_pic: None });
    roundtrip(TxPayload::Prefs(prefs()));
    roundtrip(TxPayload::GroupInvite(TxGroupInvite {
        group_id: ConversationId::from_bytes([5; 32]),
        owner_signing_pk: crate::protocol::v1::sign::SigningPublicKey::from_bytes(vec![1; 32]),
        owner_send_tag_key: tk,
        owner_eph_send_tag_key: tk,
        persistents: vec![ch()],
        ephemerals: Vec::new(),
        name: name(),
        photo: None,
        invitee_signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![2; 32]),
        group_secret_ct: vec![3; 92],
    }));
    roundtrip(TxPayload::GroupAccept {
        group_id: ConversationId::from_bytes([5; 32]),
        send_tag_key: tk,
        eph_send_tag_key: tk,
    });
    roundtrip(TxPayload::GroupReject {
        group_id: ConversationId::from_bytes([5; 32]),
    });
    roundtrip(TxPayload::GroupRoster(TxGroupRoster {
        group_id: ConversationId::from_bytes([5; 32]),
        epoch: 1,
        members: vec![GroupMember {
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
            encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![2; 32]),
            send_tag_key: tk,
            eph_send_tag_key: tk,
        }],
        sig: vec![9; 64],
    }));
    roundtrip(TxPayload::GroupWrap(TxGroupWrap {
        to: crate::protocol::v1::sign::SigningPublicKey::from_bytes(vec![1; 32]),
        from: crate::protocol::v1::sign::SigningPublicKey::from_bytes(vec![2; 32]),
        kem_ct: vec![3; 32],
        advertise_tx: tag,
    }));
    roundtrip(TxPayload::GroupKick {
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
    });
    roundtrip(TxPayload::EngineCreateUser {
        user_id: UserId::from_bytes([1; 32]),
    });
    roundtrip(TxPayload::EngineDeleteUser {
        user_id: UserId::from_bytes([1; 32]),
    });
    roundtrip(TxPayload::EngineCreateIdentity {
        user_id: UserId::from_bytes([1; 32]),
        identity_id: IdentityId::from_bytes([2; 32]),
        policy: Policy::Classic,
        encryption: KeyPair::from_parts(vec![1; 32], vec![2; 32]),
        signing: SigningKeyPair::from_parts(vec![3; 32], vec![4; 32]),
    });
    roundtrip(TxPayload::EngineDeleteIdentity {
        user_id: UserId::from_bytes([1; 32]),
        identity_id: IdentityId::from_bytes([2; 32]),
    });
    roundtrip(TxPayload::EngineUnsetDisplayName {
        user_id: UserId::from_bytes([1; 32]),
        identity_id: IdentityId::from_bytes([2; 32]),
    });
    roundtrip(TxPayload::EngineSetDisplayName {
        user_id: UserId::from_bytes([1; 32]),
        identity_id: IdentityId::from_bytes([2; 32]),
        name: name(),
    });
    roundtrip(TxPayload::EngineSetProfilePic {
        user_id: UserId::from_bytes([1; 32]),
        identity_id: IdentityId::from_bytes([2; 32]),
        profile_pic: None,
    });
    let defaults = Defaults::try_new(
        vec![ch()],
        vec![eph()],
        true,
        true,
        true,
        Some(8),
        false,
        NotificationPrivacy::Preview,
    )
    .expect("d");
    roundtrip(TxPayload::EngineSetDefaults { defaults });
    roundtrip(TxPayload::EngineSetDeviceName { name: name() });
    roundtrip(TxPayload::EngineKickDevice {
        device_id: DeviceId::from_bytes([9; 32]),
    });
    roundtrip(TxPayload::SyncDek {
        ct: vec![
            1;
            crate::protocol::v1::kem_ct_len(crate::protocol::v1::Policy::Classic)
                + 12
                + 32
                + 16
        ],
    });
    let wake = Wake::try_new(
        "https://push.example/x",
        &[3u8; 65],
        &[4u8; 16],
        Some(vec![1]),
    )
    .expect("w");
    let mut p = prefs();
    p.wake = Some(wake);
    p.disappear_after = Some(9);
    roundtrip(TxPayload::Prefs(p));
    assert!(Hex.decode("g0").is_err());
    assert!(Hex.decode("0g").is_err());
    assert!(Hex.decode("0").is_err());
    assert!(
        payload_from_json(
            &Hex,
            &Json::Object(vec![("type".into(), Json::String("v1-text".into()))])
        )
        .is_err()
    );
    assert!(
        durable_body_from_json(
            &Hex,
            &Json::Object(vec![
                ("type".into(), Json::String("nope".into())),
                ("conversation_id".into(), Json::String("00".repeat(32))),
                (
                    "hlc".into(),
                    Json::Object(vec![
                        ("wall_ms".into(), Json::Number(1)),
                        ("counter".into(), Json::Number(0)),
                    ])
                ),
                (
                    "payload".into(),
                    Json::Object(vec![("type".into(), Json::String("v1-engine-init".into()))])
                ),
            ])
        )
        .is_err()
    );
    assert!(id32::<Tag, _>(vec![1, 2], Tag::from_bytes).is_err());
    assert!(parse_pic(&Hex, &Json::Number(1)).is_err());
    assert!(parse_opt_tag(&Hex, &Json::Number(1)).is_err());
    assert!(parse_opt_u64(&Json::Bool(true)).is_err());
    assert!(parse_opt_str(&Json::Number(1)).is_err());
    assert!(payload_from_json(&Hex, &Json::Null).is_err());
    assert!(
        payload_from_json(
            &Hex,
            &Json::Object(vec![("type".into(), Json::String("nope".into()))])
        )
        .is_err()
    );
    assert!(durable_body_from_json(&Hex, &Json::Null).is_err());
    let header = VaultHeader {
        salt: [2; 16],
        m: 8,
        t: 1,
        p: 1,
        passphrase_nonce: Some([3; 12]),
        passphrase_wrapped_dek: Some(vec![1, 2]),
        prf_nonce: Some([4; 12]),
        prf_wrapped_dek: Some(vec![3, 4]),
    };
    let _ = vault_header_to_json(&Hex, &header);
    roundtrip(TxPayload::Media(TxMedia {
        mime: "image/png".into(),
        filename: "a.png".into(),
        hash: tag,
        kind: Kind::try_from("blossom").expect("k"),
        address: Address::try_from("https://blob.example").expect("a"),
        tag,
        caption: None,
        reply_to: None,
        expire_at: None,
    }));
    let null_vapid =
        Wake::try_new("https://push.example/x", &[3u8; 65], &[4u8; 16], None).expect("w0");
    let mut prefs_null = prefs();
    prefs_null.wake = Some(null_vapid);
    roundtrip(TxPayload::Prefs(prefs_null));
    fn extra(j: Json) -> Json {
        match j {
            Json::Object(mut m) => {
                m.push(("nope".into(), Json::Bool(true)));
                Json::Object(m)
            }
            other => other,
        }
    }
    fn map_obj(j: &mut Json, f: fn(&mut Vec<(String, Json)>)) {
        let Json::Object(m) = j else {
            return;
        };
        f(m);
    }
    #[allow(clippy::ptr_arg)]
    fn members_to_number(m: &mut Vec<(String, Json)>) {
        for (k, v) in m.iter_mut() {
            if k == "members" {
                *v = Json::Number(1);
            }
        }
    }
    let _ = extra(Json::Null);
    map_obj(&mut Json::Null, members_to_number);
    for p in [
        TxPayload::Notice(TxNotice {
            policy: Policy::Classic,
            intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
            persistents: vec![ch()],
            ephemerals: vec![eph()],
            expires: UnixSeconds::from_u64(1),
        }),
        TxPayload::InviterIntro(TxInviterIntro {
            name: name(),
            profile_pic: None,
            send_tag_key: tk,
            eph_send_tag_key: tk,
            encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![2; 32]),
            seed_ct: vec![3; 32],
            prefs: prefs(),
        }),
        TxPayload::InviteeIntro(TxInviteeIntro {
            name: name(),
            profile_pic: None,
            send_tag_key: tk,
            eph_send_tag_key: tk,
            encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![2; 32]),
            intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![3; 32]),
            seed_ct: vec![4; 32],
            prefs: prefs(),
        }),
        TxPayload::Media(TxMedia {
            mime: "image/png".into(),
            filename: "a.png".into(),
            hash: tag,
            kind: Kind::try_from("blossom").expect("k"),
            address: Address::try_from("https://blob.example").expect("a"),
            tag,
            caption: None,
            reply_to: None,
            expire_at: None,
        }),
        TxPayload::GroupInvite(TxGroupInvite {
            group_id: ConversationId::from_bytes([5; 32]),
            owner_signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
            owner_send_tag_key: tk,
            owner_eph_send_tag_key: tk,
            persistents: vec![ch()],
            ephemerals: Vec::new(),
            name: name(),
            photo: None,
            invitee_signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![2; 32]),
            group_secret_ct: vec![3; 92],
        }),
        TxPayload::EngineCreateIdentity {
            user_id: UserId::from_bytes([1; 32]),
            identity_id: IdentityId::from_bytes([2; 32]),
            policy: Policy::Classic,
            encryption: KeyPair::from_parts(vec![1; 32], vec![2; 32]),
            signing: SigningKeyPair::from_parts(vec![3; 32], vec![4; 32]),
        },
        TxPayload::EngineSetDefaults {
            defaults: Defaults::try_new(
                vec![ch()],
                Vec::new(),
                true,
                true,
                true,
                None,
                false,
                NotificationPrivacy::Name,
            )
            .expect("d"),
        },
    ] {
        assert!(payload_from_json(&Hex, &extra(payload_to_json(&Hex, &p))).is_err());
    }
    let mut roster = payload_to_json(
        &Hex,
        &TxPayload::GroupRoster(TxGroupRoster {
            group_id: ConversationId::from_bytes([5; 32]),
            epoch: 1,
            members: vec![GroupMember {
                signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
                encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![2; 32]),
                send_tag_key: tk,
                eph_send_tag_key: tk,
            }],
            sig: vec![9; 64],
        }),
    );
    map_obj(&mut roster, members_to_number);
    assert!(payload_from_json(&Hex, &roster).is_err());
    let mut member_extra = payload_to_json(
        &Hex,
        &TxPayload::GroupRoster(TxGroupRoster {
            group_id: ConversationId::from_bytes([5; 32]),
            epoch: 1,
            members: vec![GroupMember {
                signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
                encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![2; 32]),
                send_tag_key: tk,
                eph_send_tag_key: tk,
            }],
            sig: vec![9; 64],
        }),
    );
    map_obj(&mut member_extra, |m| {
        for (k, v) in m.iter_mut() {
            if k == "members"
                && let Json::Array(items) = v
                && let Json::Object(im) = &mut items[0]
            {
                im.push(("nope".into(), Json::Bool(true)));
            }
        }
    });
    assert!(payload_from_json(&Hex, &member_extra).is_err());
    let mut prefs_j = payload_to_json(&Hex, &TxPayload::Prefs(prefs()));
    map_obj(&mut prefs_j, |m| {
        for (k, v) in m.iter_mut() {
            if k == "disappear_after" {
                *v = Json::Bool(true);
            }
        }
    });
    assert!(payload_from_json(&Hex, &prefs_j).is_err());
    assert!(
        payload_from_json(
            &Hex,
            &extra(payload_to_json(&Hex, &TxPayload::Prefs(prefs())))
        )
        .is_err()
    );
    let mut wake_bad_vapid = payload_to_json(
        &Hex,
        &TxPayload::Prefs({
            let mut p = prefs();
            p.wake = Some(
                Wake::try_new("https://push.example/x", &[3u8; 65], &[4u8; 16], None).expect("w"),
            );
            p
        }),
    );
    map_obj(&mut wake_bad_vapid, |m| {
        for (k, v) in m.iter_mut() {
            if k == "wake"
                && let Json::Object(w) = v
            {
                for (wk, wv) in w.iter_mut() {
                    if wk == "vapid_pk" {
                        *wv = Json::Number(1);
                    }
                }
            }
        }
    });
    assert!(payload_from_json(&Hex, &wake_bad_vapid).is_err());
    let mut wake_extra = payload_to_json(
        &Hex,
        &TxPayload::Prefs({
            let mut p = prefs();
            p.wake = Some(
                Wake::try_new("https://push.example/x", &[3u8; 65], &[4u8; 16], None).expect("w"),
            );
            p
        }),
    );
    map_obj(&mut wake_extra, |m| {
        for (k, v) in m.iter_mut() {
            if k == "wake"
                && let Json::Object(w) = v
            {
                w.push(("nope".into(), Json::Bool(true)));
            }
        }
    });
    assert!(payload_from_json(&Hex, &wake_extra).is_err());
    let mut def_j = payload_to_json(
        &Hex,
        &TxPayload::EngineSetDefaults {
            defaults: Defaults::try_new(
                vec![ch()],
                Vec::new(),
                true,
                true,
                true,
                None,
                false,
                NotificationPrivacy::Name,
            )
            .expect("d"),
        },
    );
    map_obj(&mut def_j, |m| {
        for (k, v) in m.iter_mut() {
            if k == "defaults"
                && let Json::Object(d) = v
            {
                for (dk, dv) in d.iter_mut() {
                    if dk == "disappear_after" {
                        *dv = Json::Bool(true);
                    }
                }
            }
        }
    });
    assert!(payload_from_json(&Hex, &def_j).is_err());
    let mut def_extra = payload_to_json(
        &Hex,
        &TxPayload::EngineSetDefaults {
            defaults: Defaults::try_new(
                vec![ch()],
                Vec::new(),
                true,
                true,
                true,
                None,
                false,
                NotificationPrivacy::Name,
            )
            .expect("d"),
        },
    );
    map_obj(&mut def_extra, |m| {
        for (k, v) in m.iter_mut() {
            if k == "defaults"
                && let Json::Object(d) = v
            {
                d.push(("nope".into(), Json::Bool(true)));
            }
        }
    });
    assert!(payload_from_json(&Hex, &def_extra).is_err());
    let mut body_j = durable_body_to_json(
        &Hex,
        &DurableBody {
            conversation_id: ConversationId::from_bytes([1; 32]),
            hlc: Hlc {
                wall_ms: 1,
                counter: 0,
            },
            payload: TxPayload::EngineInit,
        },
    );
    map_obj(&mut body_j, |m| {
        for (k, v) in m.iter_mut() {
            if k == "conversation_id" {
                *v = Json::String("aa".into());
            }
        }
    });
    assert!(durable_body_from_json(&Hex, &body_j).is_err());
}

#[test]
fn payload_from_json_refuses_oversize_text_body() {
    let body = "a".repeat(16_385);
    let json = Json::Object(vec![
        ("type".into(), Json::String("v1-text".into())),
        ("body".into(), Json::String(body)),
        ("reply_to".into(), Json::Null),
        ("expire_at".into(), Json::Null),
    ]);
    assert!(
        payload_from_json(&Hex, &json).is_err(),
        "TxText.body UTF-8 length is 1..=16384"
    );
}

#[test]
fn payload_from_json_refuses_an_empty_text_body() {
    let json = Json::Object(vec![
        ("type".into(), Json::String("v1-text".into())),
        ("body".into(), Json::String(String::new())),
        ("reply_to".into(), Json::Null),
        ("expire_at".into(), Json::Null),
    ]);
    assert!(
        payload_from_json(&Hex, &json).is_err(),
        "TxText.body UTF-8 length is 1..=16384"
    );
}

#[test]
fn payload_from_json_refuses_oversize_reaction_emoji() {
    let json = Json::Object(vec![
        ("type".into(), Json::String("v1-reaction".into())),
        ("target".into(), Json::String("00".repeat(32))),
        ("emoji".into(), Json::String("a".repeat(33))),
        ("add".into(), Json::Bool(true)),
    ]);
    assert!(
        payload_from_json(&Hex, &json).is_err(),
        "TxReaction.emoji UTF-8 length is 1..=32"
    );
}
