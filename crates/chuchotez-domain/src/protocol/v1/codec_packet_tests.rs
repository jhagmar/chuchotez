use super::super::payload::{
    PACKET_PAD_LEN, PacketHealHalfXor, PacketHealHave, PacketHealWant, PacketPlain, PacketPresence,
    PacketPresenceActive, PacketTxFragLast, PacketTxFragMore, PacketTyping, PacketTypingActive,
    PacketXorAck, pad, unpad,
};
use super::super::{Base64Url, Base64UrlError, ConversationId, EngineError, Json, Tag};
use super::{bstr, packed_packet, packet_from_json, packet_to_json, packet_type};

use crate::protocol::v1::fixtures::{DetJson, IdentityCompress};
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
fn hex_decode_rejects_odd_and_non_hex() {
    assert!(Hex.decode("abc").is_err());
    assert!(Hex.decode("g0").is_err());
    assert!(Hex.decode("0g").is_err());
    assert_eq!(Hex.decode("0a").expect("hex"), vec![0x0a]);
}

#[test]
fn packet_roundtrips() {
    let actor = vec![7u8; 32];
    let tag = Tag::from_bytes([3; 32]);
    let inf = Tag::from_bytes([0xff; 32]);
    let cid = ConversationId::from_bytes([4; 32]);
    let packets = [
        PacketPlain::TxFragMore(PacketTxFragMore {
            actor_id: actor.clone(),
            packet_seq: 1,
            tx_id: tag,
            frag_i: 0,
            frag: vec![9, 8, 7],
        }),
        PacketPlain::TxFragMore(PacketTxFragMore {
            actor_id: actor.clone(),
            packet_seq: 2,
            tx_id: tag,
            frag_i: 62,
            frag: Vec::new(),
        }),
        PacketPlain::TxFragLast(PacketTxFragLast {
            actor_id: actor.clone(),
            packet_seq: 3,
            tx_id: tag,
            frag_i: 0,
            frag: vec![1],
            set_xor: tag,
        }),
        PacketPlain::TxFragLast(PacketTxFragLast {
            actor_id: actor.clone(),
            packet_seq: 4,
            tx_id: tag,
            frag_i: 63,
            frag: vec![2],
            set_xor: inf,
        }),
        PacketPlain::XorAck(PacketXorAck {
            actor_id: actor.clone(),
            packet_seq: 5,
            set_xor: tag,
        }),
        PacketPlain::HealHalfXor(PacketHealHalfXor {
            actor_id: actor.clone(),
            packet_seq: 6,
            lo: tag,
            hi: inf,
            xor: tag,
        }),
        PacketPlain::HealWant(PacketHealWant {
            actor_id: actor.clone(),
            packet_seq: 7,
            lo: tag,
            hi: inf,
            ids: Vec::new(),
        }),
        PacketPlain::HealWant(PacketHealWant {
            actor_id: actor.clone(),
            packet_seq: 8,
            lo: tag,
            hi: inf,
            ids: vec![tag; 32],
        }),
        PacketPlain::HealHave(PacketHealHave {
            actor_id: actor.clone(),
            packet_seq: 9,
            lo: tag,
            hi: inf,
            ids: vec![tag],
        }),
        PacketPlain::Typing(PacketTyping {
            actor_id: actor.clone(),
            packet_seq: 10,
            conversation_id: cid,
            composing: true,
        }),
        PacketPlain::TypingActive(PacketTypingActive {
            actor_id: actor.clone(),
            packet_seq: 11,
            conversation_id: cid,
            last_active: 99,
            composing: false,
        }),
        PacketPlain::Presence(PacketPresence {
            actor_id: actor.clone(),
            packet_seq: 12,
            conversation_id: cid,
        }),
        PacketPlain::PresenceActive(PacketPresenceActive {
            actor_id: actor.clone(),
            packet_seq: 13,
            conversation_id: cid,
            last_active: 100,
        }),
    ];
    fn extra(j: Json) -> Json {
        match j {
            Json::Object(mut m) => {
                m.push(("nope".into(), Json::Bool(true)));
                Json::Object(m)
            }
            other => other,
        }
    }
    for p in &packets {
        let j = packet_to_json(&Hex, p);
        assert_eq!(packet_from_json(&Hex, &j).expect("round"), *p);
        assert!(packet_from_json(&Hex, &extra(j)).is_err());
    }
    let _ = extra(Json::Null);
    assert_eq!(packet_type(&packets[0]), "v1-packet-tx-frag-more");
    assert!(format!("{:?}", packets[5]).contains("HealHalfXor"));
    fn on_obj(j: &mut Json, f: fn(&mut Vec<(String, Json)>)) {
        let Json::Object(m) = j else {
            return;
        };
        f(m);
    }
    #[allow(clippy::ptr_arg)]
    fn drop_cid(m: &mut Vec<(String, Json)>) {
        m.retain(|(k, _)| k != "conversation_id");
    }
    #[allow(clippy::ptr_arg)]
    fn set_type_nope(m: &mut Vec<(String, Json)>) {
        for (k, v) in m.iter_mut() {
            if k == "type" {
                *v = Json::String("v1-nope".into());
            }
        }
    }
    #[allow(clippy::ptr_arg)]
    fn set_version_2(m: &mut Vec<(String, Json)>) {
        for (k, v) in m.iter_mut() {
            if k == "version" {
                *v = Json::Number(2);
            }
        }
    }
    #[allow(clippy::ptr_arg)]
    fn set_frag_63(m: &mut Vec<(String, Json)>) {
        for (k, v) in m.iter_mut() {
            if k == "frag_i" {
                *v = Json::Number(63);
            }
        }
    }
    #[allow(clippy::ptr_arg)]
    fn set_frag_64(m: &mut Vec<(String, Json)>) {
        for (k, v) in m.iter_mut() {
            if k == "frag_i" {
                *v = Json::Number(64);
            }
        }
    }
    #[allow(clippy::ptr_arg)]
    fn push_id(m: &mut Vec<(String, Json)>) {
        for (k, v) in m.iter_mut() {
            if k == "ids"
                && let Json::Array(a) = v
            {
                a.push(bstr(&Hex, Tag::from_bytes([3; 32]).as_bytes()));
            }
        }
    }
    #[allow(clippy::ptr_arg)]
    fn ids_number(m: &mut Vec<(String, Json)>) {
        for (k, v) in m.iter_mut() {
            if k == "ids" {
                *v = Json::Array(vec![Json::Number(1)]);
            }
        }
    }
    #[allow(clippy::ptr_arg)]
    fn ids_bool(m: &mut Vec<(String, Json)>) {
        for (k, v) in m.iter_mut() {
            if k == "ids" {
                *v = Json::Bool(true);
            }
        }
    }
    #[allow(clippy::ptr_arg)]
    fn short_cid(m: &mut Vec<(String, Json)>) {
        for (k, v) in m.iter_mut() {
            if k == "conversation_id" {
                *v = Json::String("aa".into());
            }
        }
    }
    on_obj(&mut Json::Null, drop_cid);
    let mut missing = packet_to_json(&Hex, &packets[11]);
    on_obj(&mut missing, drop_cid);
    assert!(packet_from_json(&Hex, &missing).is_err());
    let mut unknown = packet_to_json(&Hex, &packets[4]);
    on_obj(&mut unknown, set_type_nope);
    assert!(packet_from_json(&Hex, &unknown).is_err());
    let mut ver = packet_to_json(&Hex, &packets[4]);
    on_obj(&mut ver, set_version_2);
    assert!(packet_from_json(&Hex, &ver).is_err());
    let mut more_i = packet_to_json(&Hex, &packets[0]);
    on_obj(&mut more_i, set_frag_63);
    assert!(packet_from_json(&Hex, &more_i).is_err());
    let mut last_i = packet_to_json(&Hex, &packets[2]);
    on_obj(&mut last_i, set_frag_64);
    assert!(packet_from_json(&Hex, &last_i).is_err());
    let mut ids_long = packet_to_json(&Hex, &packets[7]);
    on_obj(&mut ids_long, push_id);
    assert!(packet_from_json(&Hex, &ids_long).is_err());
    let mut ids_num = packet_to_json(&Hex, &packets[8]);
    on_obj(&mut ids_num, ids_number);
    assert!(packet_from_json(&Hex, &ids_num).is_err());
    let mut ids_ty = packet_to_json(&Hex, &packets[8]);
    on_obj(&mut ids_ty, ids_bool);
    assert!(packet_from_json(&Hex, &ids_ty).is_err());
    let mut bad_cid = packet_to_json(&Hex, &packets[11]);
    on_obj(&mut bad_cid, short_cid);
    assert!(packet_from_json(&Hex, &bad_cid).is_err());
    let small = packed_packet(&DetJson, &Hex, &IdentityCompress, &packets[11]).expect("pack");
    assert!(small.len() < PACKET_PAD_LEN);
    let padded = pad(&small, PACKET_PAD_LEN).expect("pad");
    assert_eq!(unpad(&padded), small.as_slice());
    let huge = PacketPlain::TxFragMore(PacketTxFragMore {
        actor_id: actor,
        packet_seq: 99,
        tx_id: tag,
        frag_i: 0,
        frag: vec![1; 600],
    });
    assert_eq!(
        packed_packet(&DetJson, &Hex, &IdentityCompress, &huge),
        Err(EngineError::BodyTooLarge)
    );
}
