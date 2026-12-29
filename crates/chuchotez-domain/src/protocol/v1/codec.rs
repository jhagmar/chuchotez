//! JSON mapping `J` for Ticket, DurableBody, PacketPlain, and VaultHeader.

use super::channel::{Address, DurableChannel, EphemeralChannel, Kind};
use super::compress::Compress;
use super::defaults::{Defaults, DisplayName, NotificationPrivacy, OnWirePrefs, ProfilePic, Wake};
use super::error::EngineError;
use super::json::CanonicalJson;
use super::limits::{CHAT_CHAR_MAX, CHAT_UTF8_MAX, EMOJI_MAX_LEN, FILENAME_MAX_LEN, MIME_MAX_LEN};
use super::payload::{
    DurableBody, GroupMember, Hlc, PACKET_PAD_LEN, PacketHealHalfXor, PacketHealHave,
    PacketHealWant, PacketPlain, PacketPresence, PacketPresenceActive, PacketTxFragLast,
    PacketTxFragMore, PacketTyping, PacketTypingActive, PacketXorAck, Ticket, TxEdit,
    TxGroupInvite, TxGroupRoster, TxGroupWrap, TxInviteeIntro, TxInviterIntro, TxMedia, TxNotice,
    TxPayload, TxReaction, TxText, VaultHeader, parse_policy, policy_str,
};
use super::unicode::is_nfc;
use super::{
    Base64Url, ConversationId, DeviceId, IdentityId, Json, KeyPair, Secret, SigningKeyPair, Tag,
    TagKey, UnixSeconds, UserId,
};
use crate::protocol::Policy;

fn chat_body_ok(value: &str) -> Result<(), ()> {
    let chars = value.chars().count();
    if value.is_empty() || value.len() > CHAT_UTF8_MAX || chars > CHAT_CHAR_MAX || !is_nfc(value) {
        return Err(());
    }
    Ok(())
}

fn emoji_ok(emoji: &str) -> Result<(), ()> {
    if emoji.is_empty() || emoji.len() > EMOJI_MAX_LEN || !is_nfc(emoji) {
        return Err(());
    }
    Ok(())
}

fn media_name_ok(value: &str, max: usize) -> Result<(), ()> {
    if value.is_empty() || value.len() > max || !is_nfc(value) {
        return Err(());
    }
    Ok(())
}

pub(crate) fn bstr(b64u: &dyn Base64Url, bytes: &[u8]) -> Json {
    Json::String(b64u.encode(bytes))
}

pub(crate) fn durable_json(ch: &DurableChannel) -> Json {
    Json::Object(vec![
        ("kind".into(), Json::String(ch.kind().as_str().into())),
        ("address".into(), Json::String(ch.address().as_str().into())),
    ])
}

pub(crate) fn ephemeral_json(ch: &EphemeralChannel) -> Json {
    Json::Object(vec![
        ("kind".into(), Json::String(ch.kind().as_str().into())),
        ("address".into(), Json::String(ch.address().as_str().into())),
    ])
}

fn parse_obj(value: &Json) -> Result<&[(String, Json)], ()> {
    match value {
        Json::Object(m) => Ok(m),
        _ => Err(()),
    }
}

fn get<'a>(members: &'a [(String, Json)], key: &str) -> Result<&'a Json, ()> {
    members
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
        .ok_or(())
}

fn get_str<'a>(members: &'a [(String, Json)], key: &str) -> Result<&'a str, ()> {
    match get(members, key)? {
        Json::String(s) => Ok(s),
        _ => Err(()),
    }
}

fn get_u64(members: &[(String, Json)], key: &str) -> Result<u64, ()> {
    match get(members, key)? {
        Json::Number(n) => Ok(*n),
        _ => Err(()),
    }
}

fn get_bool(members: &[(String, Json)], key: &str) -> Result<bool, ()> {
    match get(members, key)? {
        Json::Bool(b) => Ok(*b),
        _ => Err(()),
    }
}

fn get_bstr(b64u: &dyn Base64Url, members: &[(String, Json)], key: &str) -> Result<Vec<u8>, ()> {
    b64u.decode(get_str(members, key)?).map_err(|_| ())
}

fn get_tag(b64u: &dyn Base64Url, members: &[(String, Json)], key: &str) -> Result<Tag, ()> {
    let bytes = get_bstr(b64u, members, key)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| ())?;
    Ok(Tag::from_bytes(arr))
}

fn extra_ok(members: &[(String, Json)], keys: &[&str]) -> Result<(), ()> {
    for (i, (k, _)) in members.iter().enumerate() {
        if !keys.contains(&k.as_str()) {
            return Err(());
        }
        if members[..i].iter().any(|(prev, _)| prev == k) {
            return Err(());
        }
    }
    Ok(())
}

pub(crate) fn ticket_to_json(b64u: &dyn Base64Url, ticket: &Ticket) -> Json {
    Json::Object(vec![
        ("type".into(), Json::String("v1-handshake-ticket".into())),
        ("secret".into(), bstr(b64u, ticket.secret.as_bytes())),
        (
            "persistents".into(),
            Json::Array(ticket.persistents.iter().map(durable_json).collect()),
        ),
        ("expires".into(), Json::Number(ticket.expires.as_u64())),
    ])
}

pub(crate) fn ticket_from_json(b64u: &dyn Base64Url, value: &Json) -> Result<Ticket, ()> {
    let m = parse_obj(value)?;
    extra_ok(m, &["type", "secret", "persistents", "expires"])?;
    if get_str(m, "type")? != "v1-handshake-ticket" {
        return Err(());
    }
    let secret_bytes = get_bstr(b64u, m, "secret")?;
    let secret = Secret::from_bytes(secret_bytes.try_into().map_err(|_| ())?);
    let persistents = parse_durable_list(get(m, "persistents")?)?;
    Ok(Ticket {
        secret,
        persistents,
        expires: UnixSeconds::from_u64(get_u64(m, "expires")?),
    })
}

pub(crate) fn parse_durable_list(value: &Json) -> Result<Vec<DurableChannel>, ()> {
    let Json::Array(items) = value else {
        return Err(());
    };
    let channels: Vec<DurableChannel> =
        items.iter().map(parse_durable).collect::<Result<_, _>>()?;
    if channels.is_empty() || channels.len() > 4 {
        return Err(());
    }
    for (i, channel) in channels.iter().enumerate() {
        if channels[..i].contains(channel) {
            return Err(());
        }
    }
    Ok(channels)
}

fn parse_durable(value: &Json) -> Result<DurableChannel, ()> {
    let m = parse_obj(value)?;
    extra_ok(m, &["kind", "address"])?;
    let kind = Kind::try_from(get_str(m, "kind")?).map_err(|_| ())?;
    let address = Address::try_from(get_str(m, "address")?).map_err(|_| ())?;
    Ok(DurableChannel::new(kind, address))
}

pub(crate) fn parse_ephemeral_list(value: &Json) -> Result<Vec<EphemeralChannel>, ()> {
    let Json::Array(items) = value else {
        return Err(());
    };
    let channels: Vec<EphemeralChannel> = items
        .iter()
        .map(parse_ephemeral)
        .collect::<Result<_, _>>()?;
    if channels.len() > 4 {
        return Err(());
    }
    for (i, channel) in channels.iter().enumerate() {
        if channels[..i].contains(channel) {
            return Err(());
        }
    }
    Ok(channels)
}

fn parse_ephemeral(value: &Json) -> Result<EphemeralChannel, ()> {
    let m = parse_obj(value)?;
    extra_ok(m, &["kind", "address"])?;
    let kind = Kind::try_from(get_str(m, "kind")?).map_err(|_| ())?;
    let address = Address::try_from(get_str(m, "address")?).map_err(|_| ())?;
    Ok(EphemeralChannel::new(kind, address))
}

pub(crate) fn hlc_json(hlc: &Hlc) -> Json {
    Json::Object(vec![
        ("wall_ms".into(), Json::Number(hlc.wall_ms)),
        ("counter".into(), Json::Number(hlc.counter)),
    ])
}

fn parse_hlc(value: &Json) -> Result<Hlc, ()> {
    let m = parse_obj(value)?;
    extra_ok(m, &["wall_ms", "counter"])?;
    Ok(Hlc {
        wall_ms: get_u64(m, "wall_ms")?,
        counter: get_u64(m, "counter")?,
    })
}

pub(crate) fn payload_type(payload: &TxPayload) -> &'static str {
    match payload {
        TxPayload::Notice(_) => "v1-handshake-notice",
        TxPayload::InviterIntro(_) => "v1-handshake-inviter-intro",
        TxPayload::SyncInviterIntro(_) => "v1-sync-inviter-intro",
        TxPayload::SyncInviteeIntro(_) => "v1-sync-invitee-intro",
        TxPayload::InviteeIntro(_) => "v1-handshake-invitee-intro",
        TxPayload::Confirm => "v1-handshake-confirm",
        TxPayload::Reject => "v1-handshake-reject",
        TxPayload::Text(_) => "v1-text",
        TxPayload::Edit(_) => "v1-edit",
        TxPayload::Remove { .. } => "v1-remove",
        TxPayload::Reaction(_) => "v1-reaction",
        TxPayload::Read { .. } => "v1-read",
        TxPayload::Delivered { .. } => "v1-delivered",
        TxPayload::Media(_) => "v1-media",
        TxPayload::Advertise { .. } => "v1-advertise",
        TxPayload::Wrap { .. } => "v1-wrap",
        TxPayload::Ack { .. } => "v1-ack",
        TxPayload::Name { .. } => "v1-name",
        TxPayload::Photo { .. } => "v1-photo",
        TxPayload::Prefs(_) => "v1-prefs",
        TxPayload::GroupInvite(_) => "v1-group-invite",
        TxPayload::GroupAccept { .. } => "v1-group-accept",
        TxPayload::GroupReject { .. } => "v1-group-reject",
        TxPayload::GroupRoster(_) => "v1-group-roster",
        TxPayload::GroupWrap(_) => "v1-group-wrap",
        TxPayload::GroupLeave => "v1-group-leave",
        TxPayload::GroupKick { .. } => "v1-group-kick",
        TxPayload::EngineInit => "v1-engine-init",
        TxPayload::EngineSetDefaults { .. } => "v1-engine-set-defaults",
        TxPayload::EngineCreateUser { .. } => "v1-engine-create-user",
        TxPayload::EngineCreateIdentity { .. } => "v1-engine-create-identity",
        TxPayload::EngineDeleteUser { .. } => "v1-engine-delete-user",
        TxPayload::EngineDeleteIdentity { .. } => "v1-engine-delete-identity",
        TxPayload::EngineSetDisplayName { .. } => "v1-engine-set-display-name",
        TxPayload::EngineUnsetDisplayName { .. } => "v1-engine-unset-display-name",
        TxPayload::EngineSetProfilePic { .. } => "v1-engine-set-profile-pic",
        TxPayload::EngineSetDeviceName { .. } => "v1-engine-set-device-name",
        TxPayload::EngineKickDevice { .. } => "v1-engine-kick-device",
        TxPayload::SyncDek { .. } => "v1-sync-dek",
    }
}

fn opt_bstr(b64u: &dyn Base64Url, bytes: Option<&[u8]>) -> Json {
    match bytes {
        Some(b) => bstr(b64u, b),
        None => Json::Null,
    }
}

pub(crate) fn payload_to_json(b64u: &dyn Base64Url, payload: &TxPayload) -> Json {
    let mut members = vec![("type".into(), Json::String(payload_type(payload).into()))];
    match payload {
        TxPayload::Notice(n) => {
            members.push(("policy".into(), Json::String(policy_str(n.policy).into())));
            members.push(("intake_pk".into(), bstr(b64u, &n.intake_pk)));
            members.push((
                "persistents".into(),
                Json::Array(n.persistents.iter().map(durable_json).collect()),
            ));
            members.push((
                "ephemerals".into(),
                Json::Array(n.ephemerals.iter().map(ephemeral_json).collect()),
            ));
            members.push(("expires".into(), Json::Number(n.expires.as_u64())));
        }
        TxPayload::Confirm | TxPayload::Reject | TxPayload::EngineInit | TxPayload::GroupLeave => {}
        TxPayload::EngineCreateUser { user_id } => {
            members.push(("user_id".into(), bstr(b64u, user_id.as_bytes())));
        }
        TxPayload::EngineDeleteUser { user_id } => {
            members.push(("user_id".into(), bstr(b64u, user_id.as_bytes())));
        }
        TxPayload::EngineCreateIdentity {
            user_id,
            identity_id,
            policy,
            encryption,
            signing,
        } => {
            members.push(("user_id".into(), bstr(b64u, user_id.as_bytes())));
            members.push(("identity_id".into(), bstr(b64u, identity_id.as_bytes())));
            members.push(("policy".into(), Json::String(policy_str(*policy).into())));
            members.push((
                "encryption".into(),
                Json::Object(vec![
                    ("pk".into(), bstr(b64u, encryption.public_bytes())),
                    ("sk".into(), bstr(b64u, encryption.secret_bytes())),
                ]),
            ));
            members.push((
                "signing".into(),
                Json::Object(vec![
                    ("pk".into(), bstr(b64u, signing.public_bytes())),
                    ("sk".into(), bstr(b64u, signing.secret_bytes())),
                ]),
            ));
        }
        TxPayload::EngineDeleteIdentity {
            user_id,
            identity_id,
        }
        | TxPayload::EngineUnsetDisplayName {
            user_id,
            identity_id,
        } => {
            members.push(("user_id".into(), bstr(b64u, user_id.as_bytes())));
            members.push(("identity_id".into(), bstr(b64u, identity_id.as_bytes())));
        }
        TxPayload::EngineSetDisplayName {
            user_id,
            identity_id,
            name,
        } => {
            members.push(("user_id".into(), bstr(b64u, user_id.as_bytes())));
            members.push(("identity_id".into(), bstr(b64u, identity_id.as_bytes())));
            members.push(("name".into(), Json::String(name.as_str().into())));
        }
        TxPayload::EngineSetProfilePic {
            user_id,
            identity_id,
            profile_pic,
        } => {
            members.push(("user_id".into(), bstr(b64u, user_id.as_bytes())));
            members.push(("identity_id".into(), bstr(b64u, identity_id.as_bytes())));
            members.push((
                "profile_pic".into(),
                opt_bstr(b64u, profile_pic.as_ref().map(ProfilePic::as_bytes)),
            ));
        }
        TxPayload::EngineSetDefaults { defaults } => {
            members.push(("defaults".into(), defaults_json(defaults)));
        }
        TxPayload::EngineSetDeviceName { name } => {
            members.push(("name".into(), Json::String(name.as_str().into())));
        }
        TxPayload::EngineKickDevice { device_id } => {
            members.push(("device_id".into(), bstr(b64u, device_id.as_bytes())));
        }
        TxPayload::SyncDek { ct } => {
            members.push(("ct".into(), bstr(b64u, ct)));
        }
        TxPayload::Text(t) => {
            members.push(("body".into(), Json::String(t.body.clone())));
            members.push((
                "reply_to".into(),
                t.reply_to
                    .as_ref()
                    .map(|x| bstr(b64u, x.as_bytes()))
                    .unwrap_or(Json::Null),
            ));
            members.push((
                "expire_at".into(),
                t.expire_at
                    .map(|t| Json::Number(t.as_u64()))
                    .unwrap_or(Json::Null),
            ));
        }
        TxPayload::Edit(e) => {
            members.push(("target".into(), bstr(b64u, e.target.as_bytes())));
            members.push(("body".into(), Json::String(e.body.clone())));
        }
        TxPayload::Remove { target } => {
            members.push(("target".into(), bstr(b64u, target.as_bytes())));
        }
        TxPayload::Reaction(r) => {
            members.push(("target".into(), bstr(b64u, r.target.as_bytes())));
            members.push(("emoji".into(), Json::String(r.emoji.clone())));
            members.push(("add".into(), Json::Bool(r.add)));
        }
        TxPayload::Read { up_to } | TxPayload::Delivered { up_to } => {
            members.push(("up_to".into(), bstr(b64u, up_to.as_bytes())));
        }
        TxPayload::Name { name } => {
            members.push(("name".into(), Json::String(name.as_str().into())));
        }
        TxPayload::Photo { profile_pic } => {
            members.push((
                "profile_pic".into(),
                opt_bstr(b64u, profile_pic.as_ref().map(ProfilePic::as_bytes)),
            ));
        }
        TxPayload::Advertise { encaps_pk } => {
            members.push(("encaps_pk".into(), bstr(b64u, encaps_pk)));
        }
        TxPayload::Wrap {
            advertise_tx,
            kem_ct,
        } => {
            members.push(("advertise_tx".into(), bstr(b64u, advertise_tx.as_bytes())));
            members.push(("kem_ct".into(), bstr(b64u, kem_ct)));
        }
        TxPayload::Ack { ratchet_ack } => {
            members.push(("ratchet_ack".into(), bstr(b64u, ratchet_ack.as_bytes())));
        }
        TxPayload::GroupAccept {
            group_id,
            send_tag_key,
            eph_send_tag_key,
        } => {
            members.push(("group_id".into(), bstr(b64u, group_id.as_bytes())));
            members.push(("send_tag_key".into(), bstr(b64u, send_tag_key.as_bytes())));
            members.push((
                "eph_send_tag_key".into(),
                bstr(b64u, eph_send_tag_key.as_bytes()),
            ));
        }
        TxPayload::GroupReject { group_id } => {
            members.push(("group_id".into(), bstr(b64u, group_id.as_bytes())));
        }
        TxPayload::GroupKick { signing_pk } => {
            members.push(("signing_pk".into(), bstr(b64u, signing_pk)));
        }
        TxPayload::InviterIntro(i) => members.extend(intro_fields(b64u, i, false)),
        TxPayload::InviteeIntro(i) => members.extend(invitee_fields(b64u, i)),
        TxPayload::SyncInviterIntro(s) => {
            members.extend(intro_fields(b64u, &s.intro, false));
            members.push(("device_id".into(), bstr(b64u, s.device_id.as_bytes())));
        }
        TxPayload::SyncInviteeIntro(s) => {
            members.extend(invitee_fields(b64u, &s.intro));
            members.push(("device_id".into(), bstr(b64u, s.device_id.as_bytes())));
        }
        TxPayload::Media(m) => members.extend(media_fields(b64u, m)),
        TxPayload::Prefs(p) => members.extend(prefs_fields(b64u, p)),
        TxPayload::GroupInvite(g) => members.extend(group_invite_fields(b64u, g)),
        TxPayload::GroupRoster(r) => members.extend(roster_fields(b64u, r)),
        TxPayload::GroupWrap(w) => {
            members.push(("to".into(), bstr(b64u, &w.to)));
            members.push(("from".into(), bstr(b64u, &w.from)));
            members.push(("kem_ct".into(), bstr(b64u, &w.kem_ct)));
            members.push(("advertise_tx".into(), bstr(b64u, w.advertise_tx.as_bytes())));
        }
    }
    Json::Object(members)
}

fn intro_fields(b64u: &dyn Base64Url, i: &TxInviterIntro, _invitee: bool) -> Vec<(String, Json)> {
    vec![
        ("name".into(), Json::String(i.name.as_str().into())),
        (
            "profile_pic".into(),
            opt_bstr(b64u, i.profile_pic.as_ref().map(ProfilePic::as_bytes)),
        ),
        ("send_tag_key".into(), bstr(b64u, i.send_tag_key.as_bytes())),
        (
            "eph_send_tag_key".into(),
            bstr(b64u, i.eph_send_tag_key.as_bytes()),
        ),
        ("encryption_pk".into(), bstr(b64u, &i.encryption_pk)),
        ("signing_pk".into(), bstr(b64u, &i.signing_pk)),
        ("seed_ct".into(), bstr(b64u, &i.seed_ct)),
        ("prefs".into(), prefs_object(b64u, &i.prefs)),
    ]
}

fn invitee_fields(b64u: &dyn Base64Url, i: &TxInviteeIntro) -> Vec<(String, Json)> {
    vec![
        ("name".into(), Json::String(i.name.as_str().into())),
        (
            "profile_pic".into(),
            opt_bstr(b64u, i.profile_pic.as_ref().map(ProfilePic::as_bytes)),
        ),
        ("send_tag_key".into(), bstr(b64u, i.send_tag_key.as_bytes())),
        (
            "eph_send_tag_key".into(),
            bstr(b64u, i.eph_send_tag_key.as_bytes()),
        ),
        ("encryption_pk".into(), bstr(b64u, &i.encryption_pk)),
        ("signing_pk".into(), bstr(b64u, &i.signing_pk)),
        ("intake_pk".into(), bstr(b64u, &i.intake_pk)),
        ("seed_ct".into(), bstr(b64u, &i.seed_ct)),
        ("prefs".into(), prefs_object(b64u, &i.prefs)),
    ]
}

fn prefs_object(b64u: &dyn Base64Url, p: &OnWirePrefs) -> Json {
    Json::Object(prefs_fields(b64u, p))
}

fn prefs_fields(b64u: &dyn Base64Url, p: &OnWirePrefs) -> Vec<(String, Json)> {
    vec![
        ("read_receipts".into(), Json::Bool(p.read_receipts)),
        ("online_visible".into(), Json::Bool(p.online_visible)),
        ("send_typing".into(), Json::Bool(p.send_typing)),
        (
            "disappear_after".into(),
            p.disappear_after.map(Json::Number).unwrap_or(Json::Null),
        ),
        (
            "wake".into(),
            p.wake
                .as_ref()
                .map(|w| wake_json(b64u, w))
                .unwrap_or(Json::Null),
        ),
    ]
}

fn wake_json(b64u: &dyn Base64Url, w: &Wake) -> Json {
    Json::Object(vec![
        ("endpoint".into(), Json::String(w.endpoint().into())),
        ("p256dh".into(), bstr(b64u, w.p256dh())),
        ("auth".into(), bstr(b64u, w.auth())),
        (
            "vapid_pk".into(),
            w.vapid_pk().map(|v| bstr(b64u, v)).unwrap_or(Json::Null),
        ),
    ])
}

fn defaults_json(d: &Defaults) -> Json {
    Json::Object(vec![
        (
            "persistents".into(),
            Json::Array(d.persistents().iter().map(durable_json).collect()),
        ),
        (
            "ephemerals".into(),
            Json::Array(d.ephemerals().iter().map(ephemeral_json).collect()),
        ),
        ("read_receipts".into(), Json::Bool(d.read_receipts())),
        ("online_visible".into(), Json::Bool(d.online_visible())),
        ("send_typing".into(), Json::Bool(d.send_typing())),
        (
            "disappear_after".into(),
            d.disappear_after().map(Json::Number).unwrap_or(Json::Null),
        ),
        ("publish_wake".into(), Json::Bool(d.publish_wake())),
        (
            "notification_privacy".into(),
            Json::String(d.notification_privacy().as_str().into()),
        ),
    ])
}

fn media_fields(b64u: &dyn Base64Url, m: &TxMedia) -> Vec<(String, Json)> {
    vec![
        ("mime".into(), Json::String(m.mime.clone())),
        ("filename".into(), Json::String(m.filename.clone())),
        ("hash".into(), bstr(b64u, m.hash.as_bytes())),
        ("kind".into(), Json::String(m.kind.as_str().into())),
        ("address".into(), Json::String(m.address.as_str().into())),
        ("tag".into(), bstr(b64u, m.tag.as_bytes())),
        (
            "caption".into(),
            m.caption
                .as_ref()
                .map(|c| Json::String(c.clone()))
                .unwrap_or(Json::Null),
        ),
        (
            "reply_to".into(),
            m.reply_to
                .as_ref()
                .map(|x| bstr(b64u, x.as_bytes()))
                .unwrap_or(Json::Null),
        ),
        (
            "expire_at".into(),
            m.expire_at
                .map(|t| Json::Number(t.as_u64()))
                .unwrap_or(Json::Null),
        ),
    ]
}

fn group_invite_fields(b64u: &dyn Base64Url, g: &TxGroupInvite) -> Vec<(String, Json)> {
    vec![
        ("group_id".into(), bstr(b64u, g.group_id.as_bytes())),
        ("owner_signing_pk".into(), bstr(b64u, &g.owner_signing_pk)),
        (
            "owner_send_tag_key".into(),
            bstr(b64u, g.owner_send_tag_key.as_bytes()),
        ),
        (
            "owner_eph_send_tag_key".into(),
            bstr(b64u, g.owner_eph_send_tag_key.as_bytes()),
        ),
        (
            "persistents".into(),
            Json::Array(g.persistents.iter().map(durable_json).collect()),
        ),
        (
            "ephemerals".into(),
            Json::Array(g.ephemerals.iter().map(ephemeral_json).collect()),
        ),
        ("name".into(), Json::String(g.name.as_str().into())),
        (
            "photo".into(),
            opt_bstr(b64u, g.photo.as_ref().map(ProfilePic::as_bytes)),
        ),
        (
            "invitee_signing_pk".into(),
            bstr(b64u, &g.invitee_signing_pk),
        ),
        ("group_secret_ct".into(), bstr(b64u, &g.group_secret_ct)),
    ]
}

fn roster_fields(b64u: &dyn Base64Url, r: &TxGroupRoster) -> Vec<(String, Json)> {
    vec![
        ("group_id".into(), bstr(b64u, r.group_id.as_bytes())),
        ("epoch".into(), Json::Number(r.epoch)),
        (
            "members".into(),
            Json::Array(
                r.members
                    .iter()
                    .map(|m| {
                        Json::Object(vec![
                            ("signing_pk".into(), bstr(b64u, &m.signing_pk)),
                            ("encryption_pk".into(), bstr(b64u, &m.encryption_pk)),
                            ("send_tag_key".into(), bstr(b64u, m.send_tag_key.as_bytes())),
                            (
                                "eph_send_tag_key".into(),
                                bstr(b64u, m.eph_send_tag_key.as_bytes()),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("sig".into(), bstr(b64u, &r.sig)),
    ]
}

pub(crate) fn durable_body_to_json(b64u: &dyn Base64Url, body: &DurableBody) -> Json {
    Json::Object(vec![
        ("type".into(), Json::String("v1-durable-body".into())),
        (
            "conversation_id".into(),
            bstr(b64u, body.conversation_id.as_bytes()),
        ),
        ("hlc".into(), hlc_json(&body.hlc)),
        ("payload".into(), payload_to_json(b64u, &body.payload)),
    ])
}

pub(crate) fn vault_header_to_json(b64u: &dyn Base64Url, header: &VaultHeader) -> Json {
    Json::Object(vec![
        ("type".into(), Json::String("v1-vault-header".into())),
        ("salt".into(), bstr(b64u, &header.salt)),
        ("m".into(), Json::Number(u64::from(header.m))),
        ("t".into(), Json::Number(u64::from(header.t))),
        ("p".into(), Json::Number(u64::from(header.p))),
        (
            "passphrase_nonce".into(),
            header
                .passphrase_nonce
                .map(|n| bstr(b64u, &n))
                .unwrap_or(Json::Null),
        ),
        (
            "passphrase_wrapped_dek".into(),
            header
                .passphrase_wrapped_dek
                .as_ref()
                .map(|b| bstr(b64u, b))
                .unwrap_or(Json::Null),
        ),
        (
            "prf_nonce".into(),
            header
                .prf_nonce
                .map(|n| bstr(b64u, &n))
                .unwrap_or(Json::Null),
        ),
        (
            "prf_wrapped_dek".into(),
            header
                .prf_wrapped_dek
                .as_ref()
                .map(|b| bstr(b64u, b))
                .unwrap_or(Json::Null),
        ),
    ])
}

#[inline(never)]
fn id32<T, F>(bytes: Vec<u8>, wrap: F) -> Result<T, ()>
where
    F: Fn([u8; 32]) -> T,
{
    Ok(wrap(bytes.try_into().map_err(|_| ())?))
}

fn parse_keypair(b64u: &dyn Base64Url, value: &Json) -> Result<KeyPair, ()> {
    let m = parse_obj(value)?;
    extra_ok(m, &["pk", "sk"])?;
    Ok(KeyPair::from_parts(
        get_bstr(b64u, m, "pk")?,
        get_bstr(b64u, m, "sk")?,
    ))
}

fn parse_sign_pair(b64u: &dyn Base64Url, value: &Json) -> Result<SigningKeyPair, ()> {
    let m = parse_obj(value)?;
    extra_ok(m, &["pk", "sk"])?;
    Ok(SigningKeyPair::from_parts(
        get_bstr(b64u, m, "pk")?,
        get_bstr(b64u, m, "sk")?,
    ))
}

fn parse_wake(b64u: &dyn Base64Url, value: &Json) -> Result<Wake, ()> {
    let m = parse_obj(value)?;
    extra_ok(m, &["endpoint", "p256dh", "auth", "vapid_pk"])?;
    let vapid = match get(m, "vapid_pk")? {
        Json::Null => None,
        Json::String(s) => Some(b64u.decode(s).map_err(|_| ())?),
        _ => return Err(()),
    };
    Wake::try_new(
        get_str(m, "endpoint")?,
        &get_bstr(b64u, m, "p256dh")?,
        &get_bstr(b64u, m, "auth")?,
        vapid,
    )
    .map_err(|_| ())
}

fn parse_prefs(b64u: &dyn Base64Url, value: &Json) -> Result<OnWirePrefs, ()> {
    let m = parse_obj(value)?;
    extra_ok(
        m,
        &[
            "read_receipts",
            "online_visible",
            "send_typing",
            "disappear_after",
            "wake",
        ],
    )?;
    let disappear = match get(m, "disappear_after")? {
        Json::Null => None,
        Json::Number(0) => return Err(()),
        Json::Number(n) => Some(*n),
        _ => return Err(()),
    };
    let wake = match get(m, "wake")? {
        Json::Null => None,
        v => Some(parse_wake(b64u, v)?),
    };
    Ok(OnWirePrefs {
        read_receipts: get_bool(m, "read_receipts")?,
        online_visible: get_bool(m, "online_visible")?,
        send_typing: get_bool(m, "send_typing")?,
        disappear_after: disappear,
        wake,
    })
}

fn parse_defaults(value: &Json) -> Result<Defaults, ()> {
    let m = parse_obj(value)?;
    extra_ok(
        m,
        &[
            "persistents",
            "ephemerals",
            "read_receipts",
            "online_visible",
            "send_typing",
            "disappear_after",
            "publish_wake",
            "notification_privacy",
        ],
    )?;
    let disappear = match get(m, "disappear_after")? {
        Json::Null => None,
        Json::Number(n) => Some(*n),
        _ => return Err(()),
    };
    let privacy = NotificationPrivacy::parse(get_str(m, "notification_privacy")?).ok_or(())?;
    Defaults::try_new(
        parse_durable_list(get(m, "persistents")?)?,
        parse_ephemeral_list(get(m, "ephemerals")?)?,
        get_bool(m, "read_receipts")?,
        get_bool(m, "online_visible")?,
        get_bool(m, "send_typing")?,
        disappear,
        get_bool(m, "publish_wake")?,
        privacy,
    )
    .map_err(|_| ())
}

#[inline(never)]
fn parse_name(s: &str) -> Result<DisplayName, ()> {
    DisplayName::try_from(s).map_err(|_| ())
}

fn parse_pic(b64u: &dyn Base64Url, value: &Json) -> Result<Option<ProfilePic>, ()> {
    match value {
        Json::Null => Ok(None),
        Json::String(s) => {
            let bytes = b64u.decode(s).map_err(|_| ())?;
            Ok(Some(
                ProfilePic::try_from(bytes.as_slice()).map_err(|_| ())?,
            ))
        }
        _ => Err(()),
    }
}

fn parse_opt_tag(b64u: &dyn Base64Url, value: &Json) -> Result<Option<Tag>, ()> {
    match value {
        Json::Null => Ok(None),
        Json::String(s) => {
            let bytes = b64u.decode(s).map_err(|_| ())?;
            id32(bytes, Tag::from_bytes).map(Some)
        }
        _ => Err(()),
    }
}

fn parse_opt_u64(value: &Json) -> Result<Option<u64>, ()> {
    match value {
        Json::Null => Ok(None),
        Json::Number(n) => Ok(Some(*n)),
        _ => Err(()),
    }
}

fn parse_opt_str(value: &Json) -> Result<Option<String>, ()> {
    match value {
        Json::Null => Ok(None),
        Json::String(s) => Ok(Some(s.clone())),
        _ => Err(()),
    }
}

fn take_enc(
    b64u: &dyn Base64Url,
    m: &[(String, Json)],
    key: &str,
) -> Result<crate::protocol::v1::EncryptionPublicKey, ()> {
    #[rustfmt::skip]
    let pk = crate::protocol::v1::EncryptionPublicKey::from_bytes(get_bstr(b64u, m, key)?);
    Ok(pk)
}

fn take_sign(
    b64u: &dyn Base64Url,
    m: &[(String, Json)],
    key: &str,
) -> Result<crate::protocol::v1::SigningPublicKey, ()> {
    #[rustfmt::skip]
    let pk = crate::protocol::v1::SigningPublicKey::from_bytes(get_bstr(b64u, m, key)?);
    Ok(pk)
}

fn any_kem_pk(len: usize) -> bool {
    [Policy::Classic, Policy::PostQuantum, Policy::Hybrid]
        .into_iter()
        .any(|policy| len == super::kem::kem_pk_len(policy))
}

fn any_kem_ct(len: usize) -> bool {
    [Policy::Classic, Policy::PostQuantum, Policy::Hybrid]
        .into_iter()
        .any(|policy| len == super::kem::kem_ct_len(policy))
}

fn any_sign_pk(len: usize) -> bool {
    [Policy::Classic, Policy::PostQuantum, Policy::Hybrid]
        .into_iter()
        .any(|policy| len == super::sign::sign_pk_len(policy))
}

fn any_sign_sig(len: usize) -> bool {
    [Policy::Classic, Policy::PostQuantum, Policy::Hybrid]
        .into_iter()
        .any(|policy| len == super::sign::sign_sig_len(policy))
}

fn group_secret_ct_ok(len: usize) -> bool {
    [Policy::Classic, Policy::PostQuantum, Policy::Hybrid]
        .into_iter()
        .any(|policy| {
            len == super::kem::kem_ct_len(policy) + super::payload::PACKET_NONCE_LEN + 32 + 16
        })
}

fn sync_dek_ct_ok(len: usize) -> bool {
    group_secret_ct_ok(len)
}

fn parse_intro(
    b64u: &dyn Base64Url,
    m: &[(String, Json)],
    sync: bool,
) -> Result<TxInviterIntro, ()> {
    let mut keys = vec![
        "type",
        "name",
        "profile_pic",
        "send_tag_key",
        "eph_send_tag_key",
        "encryption_pk",
        "signing_pk",
        "seed_ct",
        "prefs",
    ];
    if sync {
        keys.push("device_id");
    }
    extra_ok(m, &keys)?;
    let intro = TxInviterIntro {
        name: parse_name(get_str(m, "name")?)?,
        profile_pic: parse_pic(b64u, get(m, "profile_pic")?)?,
        send_tag_key: id32(get_bstr(b64u, m, "send_tag_key")?, TagKey::from_bytes)?,
        eph_send_tag_key: id32(get_bstr(b64u, m, "eph_send_tag_key")?, TagKey::from_bytes)?,
        encryption_pk: take_enc(b64u, m, "encryption_pk")?,
        signing_pk: take_sign(b64u, m, "signing_pk")?,
        seed_ct: get_bstr(b64u, m, "seed_ct")?,
        prefs: parse_prefs(b64u, get(m, "prefs")?)?,
    };
    if !any_kem_pk(intro.encryption_pk.as_bytes().len())
        || !any_sign_pk(intro.signing_pk.as_bytes().len())
        || !any_kem_ct(intro.seed_ct.len())
    {
        return Err(());
    }
    Ok(intro)
}

fn parse_invitee(
    b64u: &dyn Base64Url,
    m: &[(String, Json)],
    sync: bool,
) -> Result<TxInviteeIntro, ()> {
    let mut keys = vec![
        "type",
        "name",
        "profile_pic",
        "send_tag_key",
        "eph_send_tag_key",
        "encryption_pk",
        "signing_pk",
        "intake_pk",
        "seed_ct",
        "prefs",
    ];
    if sync {
        keys.push("device_id");
    }
    extra_ok(m, &keys)?;
    let intro = TxInviteeIntro {
        name: parse_name(get_str(m, "name")?)?,
        profile_pic: parse_pic(b64u, get(m, "profile_pic")?)?,
        send_tag_key: id32(get_bstr(b64u, m, "send_tag_key")?, TagKey::from_bytes)?,
        eph_send_tag_key: id32(get_bstr(b64u, m, "eph_send_tag_key")?, TagKey::from_bytes)?,
        encryption_pk: take_enc(b64u, m, "encryption_pk")?,
        signing_pk: take_sign(b64u, m, "signing_pk")?,
        intake_pk: take_enc(b64u, m, "intake_pk")?,
        seed_ct: get_bstr(b64u, m, "seed_ct")?,
        prefs: parse_prefs(b64u, get(m, "prefs")?)?,
    };
    if !any_kem_pk(intro.encryption_pk.as_bytes().len())
        || !any_sign_pk(intro.signing_pk.as_bytes().len())
        || !any_kem_pk(intro.intake_pk.as_bytes().len())
        || !any_kem_ct(intro.seed_ct.len())
    {
        return Err(());
    }
    Ok(intro)
}

fn parse_media(b64u: &dyn Base64Url, m: &[(String, Json)]) -> Result<TxMedia, ()> {
    extra_ok(
        m,
        &[
            "type",
            "mime",
            "filename",
            "hash",
            "kind",
            "address",
            "tag",
            "caption",
            "reply_to",
            "expire_at",
        ],
    )?;
    let mime = get_str(m, "mime")?;
    let filename = get_str(m, "filename")?;
    media_name_ok(mime, MIME_MAX_LEN)?;
    media_name_ok(filename, FILENAME_MAX_LEN)?;
    let caption = parse_opt_str(get(m, "caption")?)?;
    if let Some(caption) = caption.as_deref() {
        chat_body_ok(caption)?;
    }
    Ok(TxMedia {
        mime: mime.into(),
        filename: filename.into(),
        hash: id32(get_bstr(b64u, m, "hash")?, Tag::from_bytes)?,
        kind: Kind::try_from(get_str(m, "kind")?).map_err(|_| ())?,
        address: Address::try_from(get_str(m, "address")?).map_err(|_| ())?,
        tag: get_tag(b64u, m, "tag")?,
        caption,
        reply_to: parse_opt_tag(b64u, get(m, "reply_to")?)?,
        expire_at: parse_opt_u64(get(m, "expire_at")?)?.map(UnixSeconds::from_u64),
    })
}

fn parse_group_invite(b64u: &dyn Base64Url, m: &[(String, Json)]) -> Result<TxGroupInvite, ()> {
    extra_ok(
        m,
        &[
            "type",
            "group_id",
            "owner_signing_pk",
            "owner_send_tag_key",
            "owner_eph_send_tag_key",
            "persistents",
            "ephemerals",
            "name",
            "photo",
            "invitee_signing_pk",
            "group_secret_ct",
        ],
    )?;
    let invite = TxGroupInvite {
        group_id: id32(get_bstr(b64u, m, "group_id")?, ConversationId::from_bytes)?,
        owner_signing_pk: take_sign(b64u, m, "owner_signing_pk")?,
        owner_send_tag_key: id32(get_bstr(b64u, m, "owner_send_tag_key")?, TagKey::from_bytes)?,
        owner_eph_send_tag_key: id32(
            get_bstr(b64u, m, "owner_eph_send_tag_key")?,
            TagKey::from_bytes,
        )
        .map_err(|_| ())?,
        persistents: parse_durable_list(get(m, "persistents")?)?,
        ephemerals: parse_ephemeral_list(get(m, "ephemerals")?)?,
        name: parse_name(get_str(m, "name")?)?,
        photo: parse_pic(b64u, get(m, "photo")?)?,
        invitee_signing_pk: take_sign(b64u, m, "invitee_signing_pk")?,
        group_secret_ct: get_bstr(b64u, m, "group_secret_ct")?,
    };
    if !any_sign_pk(invite.owner_signing_pk.as_bytes().len())
        || !any_sign_pk(invite.invitee_signing_pk.as_bytes().len())
        || !group_secret_ct_ok(invite.group_secret_ct.len())
    {
        return Err(());
    }
    Ok(invite)
}

fn parse_roster(b64u: &dyn Base64Url, m: &[(String, Json)]) -> Result<TxGroupRoster, ()> {
    extra_ok(m, &["type", "group_id", "epoch", "members", "sig"])?;
    let Json::Array(items) = get(m, "members")? else {
        return Err(());
    };
    let mut members = Vec::new();
    for item in items {
        let im = parse_obj(item)?;
        extra_ok(
            im,
            &[
                "signing_pk",
                "encryption_pk",
                "send_tag_key",
                "eph_send_tag_key",
            ],
        )?;
        let member = GroupMember {
            signing_pk: take_sign(b64u, im, "signing_pk")?,
            encryption_pk: take_enc(b64u, im, "encryption_pk")?,
            send_tag_key: id32(get_bstr(b64u, im, "send_tag_key")?, TagKey::from_bytes)?,
            eph_send_tag_key: id32(get_bstr(b64u, im, "eph_send_tag_key")?, TagKey::from_bytes)?,
        };
        if !any_sign_pk(member.signing_pk.as_bytes().len())
            || !any_kem_pk(member.encryption_pk.as_bytes().len())
        {
            return Err(());
        }
        members.push(member);
    }
    if members.is_empty() || members.len() > super::limits::GROUP_MEMBER_CAP {
        return Err(());
    }
    let sig = get_bstr(b64u, m, "sig")?;
    if !any_sign_sig(sig.len()) {
        return Err(());
    }
    Ok(TxGroupRoster {
        group_id: id32(get_bstr(b64u, m, "group_id")?, ConversationId::from_bytes)?,
        epoch: get_u64(m, "epoch")?,
        members,
        sig,
    })
}

pub(crate) fn payload_from_json(b64u: &dyn Base64Url, value: &Json) -> Result<TxPayload, ()> {
    let m = parse_obj(value)?;
    let ty = get_str(m, "type")?;
    match ty {
        "v1-handshake-notice" => {
            extra_ok(
                m,
                &[
                    "type",
                    "policy",
                    "intake_pk",
                    "persistents",
                    "ephemerals",
                    "expires",
                ],
            )?;
            let policy = parse_policy(get_str(m, "policy")?).ok_or(())?;
            let intake_pk = take_enc(b64u, m, "intake_pk")?;
            if intake_pk.as_bytes().len() != super::kem::kem_pk_len(policy) {
                return Err(());
            }
            Ok(TxPayload::Notice(TxNotice {
                policy,
                intake_pk,
                persistents: parse_durable_list(get(m, "persistents")?)?,
                ephemerals: parse_ephemeral_list(get(m, "ephemerals")?)?,
                expires: UnixSeconds::from_u64(get_u64(m, "expires")?),
            }))
        }
        "v1-handshake-inviter-intro" => Ok(TxPayload::InviterIntro(parse_intro(b64u, m, false)?)),
        "v1-sync-inviter-intro" => Ok(TxPayload::SyncInviterIntro(
            super::payload::SyncInviterIntro {
                intro: parse_intro(b64u, m, true)?,
                device_id: id32(get_bstr(b64u, m, "device_id")?, DeviceId::from_bytes)?,
            },
        )),
        "v1-sync-invitee-intro" => Ok(TxPayload::SyncInviteeIntro(
            super::payload::SyncInviteeIntro {
                intro: parse_invitee(b64u, m, true)?,
                device_id: id32(get_bstr(b64u, m, "device_id")?, DeviceId::from_bytes)?,
            },
        )),
        "v1-handshake-invitee-intro" => Ok(TxPayload::InviteeIntro(parse_invitee(b64u, m, false)?)),
        "v1-handshake-confirm" => {
            extra_ok(m, &["type"])?;
            Ok(TxPayload::Confirm)
        }
        "v1-handshake-reject" => {
            extra_ok(m, &["type"])?;
            Ok(TxPayload::Reject)
        }
        "v1-text" => {
            extra_ok(m, &["type", "body", "reply_to", "expire_at"])?;
            let body = get_str(m, "body")?;
            chat_body_ok(body)?;
            Ok(TxPayload::Text(TxText {
                body: body.into(),
                reply_to: parse_opt_tag(b64u, get(m, "reply_to")?)?,
                expire_at: parse_opt_u64(get(m, "expire_at")?)?.map(UnixSeconds::from_u64),
            }))
        }
        "v1-edit" => {
            extra_ok(m, &["type", "target", "body"])?;
            let body = get_str(m, "body")?;
            chat_body_ok(body)?;
            Ok(TxPayload::Edit(TxEdit {
                target: get_tag(b64u, m, "target")?,
                body: body.into(),
            }))
        }
        "v1-remove" => {
            extra_ok(m, &["type", "target"])?;
            Ok(TxPayload::Remove {
                target: get_tag(b64u, m, "target")?,
            })
        }
        "v1-reaction" => {
            extra_ok(m, &["type", "target", "emoji", "add"])?;
            let emoji = get_str(m, "emoji")?;
            emoji_ok(emoji)?;
            Ok(TxPayload::Reaction(TxReaction {
                target: get_tag(b64u, m, "target")?,
                emoji: emoji.into(),
                add: get_bool(m, "add")?,
            }))
        }
        "v1-read" => {
            extra_ok(m, &["type", "up_to"])?;
            Ok(TxPayload::Read {
                up_to: get_tag(b64u, m, "up_to")?,
            })
        }
        "v1-delivered" => {
            extra_ok(m, &["type", "up_to"])?;
            Ok(TxPayload::Delivered {
                up_to: get_tag(b64u, m, "up_to")?,
            })
        }
        "v1-media" => Ok(TxPayload::Media(parse_media(b64u, m)?)),
        "v1-advertise" => {
            extra_ok(m, &["type", "encaps_pk"])?;
            let encaps_pk = take_enc(b64u, m, "encaps_pk")?;
            if ![Policy::Classic, Policy::PostQuantum, Policy::Hybrid]
                .into_iter()
                .any(|policy| encaps_pk.len() == super::kem::kem_pk_len(policy))
            {
                return Err(());
            }
            Ok(TxPayload::Advertise { encaps_pk })
        }
        "v1-wrap" => {
            extra_ok(m, &["type", "advertise_tx", "kem_ct"])?;
            let kem_ct = get_bstr(b64u, m, "kem_ct")?;
            if !any_kem_ct(kem_ct.len()) {
                return Err(());
            }
            Ok(TxPayload::Wrap {
                advertise_tx: get_tag(b64u, m, "advertise_tx")?,
                kem_ct,
            })
        }
        "v1-ack" => {
            extra_ok(m, &["type", "ratchet_ack"])?;
            Ok(TxPayload::Ack {
                ratchet_ack: get_tag(b64u, m, "ratchet_ack")?,
            })
        }
        "v1-name" => {
            extra_ok(m, &["type", "name"])?;
            Ok(TxPayload::Name {
                name: parse_name(get_str(m, "name")?)?,
            })
        }
        "v1-photo" => {
            extra_ok(m, &["type", "profile_pic"])?;
            Ok(TxPayload::Photo {
                profile_pic: parse_pic(b64u, get(m, "profile_pic")?)?,
            })
        }
        "v1-prefs" => Ok(TxPayload::Prefs(parse_prefs(
            b64u,
            &Json::Object(m.iter().filter(|(k, _)| k != "type").cloned().collect()),
        )?)),
        "v1-group-invite" => Ok(TxPayload::GroupInvite(parse_group_invite(b64u, m)?)),
        "v1-group-accept" => {
            extra_ok(m, &["type", "group_id", "send_tag_key", "eph_send_tag_key"])?;
            Ok(TxPayload::GroupAccept {
                group_id: id32(get_bstr(b64u, m, "group_id")?, ConversationId::from_bytes)?,
                send_tag_key: id32(get_bstr(b64u, m, "send_tag_key")?, TagKey::from_bytes)?,
                eph_send_tag_key: id32(get_bstr(b64u, m, "eph_send_tag_key")?, TagKey::from_bytes)?,
            })
        }
        "v1-group-reject" => {
            extra_ok(m, &["type", "group_id"])?;
            Ok(TxPayload::GroupReject {
                group_id: id32(get_bstr(b64u, m, "group_id")?, ConversationId::from_bytes)?,
            })
        }
        "v1-group-roster" => Ok(TxPayload::GroupRoster(parse_roster(b64u, m)?)),
        "v1-group-wrap" => {
            extra_ok(m, &["type", "to", "from", "kem_ct", "advertise_tx"])?;
            let wrap = TxGroupWrap {
                to: crate::protocol::v1::SigningPublicKey::from_bytes(get_bstr(b64u, m, "to")?),
                from: crate::protocol::v1::SigningPublicKey::from_bytes(get_bstr(b64u, m, "from")?),
                kem_ct: get_bstr(b64u, m, "kem_ct")?,
                advertise_tx: get_tag(b64u, m, "advertise_tx")?,
            };
            if !any_sign_pk(wrap.to.as_bytes().len())
                || !any_sign_pk(wrap.from.as_bytes().len())
                || !any_kem_ct(wrap.kem_ct.len())
            {
                return Err(());
            }
            Ok(TxPayload::GroupWrap(wrap))
        }
        "v1-group-leave" => {
            extra_ok(m, &["type"])?;
            Ok(TxPayload::GroupLeave)
        }
        "v1-group-kick" => {
            extra_ok(m, &["type", "signing_pk"])?;
            let signing_pk = take_sign(b64u, m, "signing_pk")?;
            if !any_sign_pk(signing_pk.as_bytes().len()) {
                return Err(());
            }
            Ok(TxPayload::GroupKick { signing_pk })
        }
        "v1-engine-init" => {
            extra_ok(m, &["type"])?;
            Ok(TxPayload::EngineInit)
        }
        "v1-engine-set-defaults" => {
            extra_ok(m, &["type", "defaults"])?;
            Ok(TxPayload::EngineSetDefaults {
                defaults: parse_defaults(get(m, "defaults")?)?,
            })
        }
        "v1-engine-create-user" => {
            extra_ok(m, &["type", "user_id"])?;
            Ok(TxPayload::EngineCreateUser {
                user_id: id32(get_bstr(b64u, m, "user_id")?, UserId::from_bytes)?,
            })
        }
        "v1-engine-create-identity" => {
            extra_ok(
                m,
                &[
                    "type",
                    "user_id",
                    "identity_id",
                    "policy",
                    "encryption",
                    "signing",
                ],
            )?;
            let policy = parse_policy(get_str(m, "policy")?).ok_or(())?;
            let encryption = parse_keypair(b64u, get(m, "encryption")?)?;
            let signing = parse_sign_pair(b64u, get(m, "signing")?)?;
            if encryption.public_bytes().len() != super::kem::kem_pk_len(policy)
                || encryption.secret_bytes().len() != super::kem::kem_sk_len(policy)
                || signing.public_bytes().len() != super::sign::sign_pk_len(policy)
                || signing.secret_bytes().len() != super::sign::sign_sk_len(policy)
            {
                return Err(());
            }
            Ok(TxPayload::EngineCreateIdentity {
                user_id: id32(get_bstr(b64u, m, "user_id")?, UserId::from_bytes)?,
                identity_id: id32(get_bstr(b64u, m, "identity_id")?, IdentityId::from_bytes)?,
                policy,
                encryption,
                signing,
            })
        }
        "v1-engine-delete-user" => {
            extra_ok(m, &["type", "user_id"])?;
            Ok(TxPayload::EngineDeleteUser {
                user_id: id32(get_bstr(b64u, m, "user_id")?, UserId::from_bytes)?,
            })
        }
        "v1-engine-delete-identity" => {
            extra_ok(m, &["type", "user_id", "identity_id"])?;
            Ok(TxPayload::EngineDeleteIdentity {
                user_id: id32(get_bstr(b64u, m, "user_id")?, UserId::from_bytes)?,
                identity_id: id32(get_bstr(b64u, m, "identity_id")?, IdentityId::from_bytes)?,
            })
        }
        "v1-engine-set-display-name" => {
            extra_ok(m, &["type", "user_id", "identity_id", "name"])?;
            Ok(TxPayload::EngineSetDisplayName {
                user_id: id32(get_bstr(b64u, m, "user_id")?, UserId::from_bytes)?,
                identity_id: id32(get_bstr(b64u, m, "identity_id")?, IdentityId::from_bytes)?,
                name: parse_name(get_str(m, "name")?)?,
            })
        }
        "v1-engine-unset-display-name" => {
            extra_ok(m, &["type", "user_id", "identity_id"])?;
            Ok(TxPayload::EngineUnsetDisplayName {
                user_id: id32(get_bstr(b64u, m, "user_id")?, UserId::from_bytes)?,
                identity_id: id32(get_bstr(b64u, m, "identity_id")?, IdentityId::from_bytes)?,
            })
        }
        "v1-engine-set-profile-pic" => {
            extra_ok(m, &["type", "user_id", "identity_id", "profile_pic"])?;
            Ok(TxPayload::EngineSetProfilePic {
                user_id: id32(get_bstr(b64u, m, "user_id")?, UserId::from_bytes)?,
                identity_id: id32(get_bstr(b64u, m, "identity_id")?, IdentityId::from_bytes)?,
                profile_pic: parse_pic(b64u, get(m, "profile_pic")?)?,
            })
        }
        "v1-engine-set-device-name" => {
            extra_ok(m, &["type", "name"])?;
            Ok(TxPayload::EngineSetDeviceName {
                name: parse_name(get_str(m, "name")?)?,
            })
        }
        "v1-engine-kick-device" => {
            extra_ok(m, &["type", "device_id"])?;
            Ok(TxPayload::EngineKickDevice {
                device_id: id32(get_bstr(b64u, m, "device_id")?, DeviceId::from_bytes)?,
            })
        }
        "v1-sync-dek" => {
            extra_ok(m, &["type", "ct"])?;
            let ct = get_bstr(b64u, m, "ct")?;
            if !sync_dek_ct_ok(ct.len()) {
                return Err(());
            }
            Ok(TxPayload::SyncDek { ct })
        }
        _ => Err(()),
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn packet_type(packet: &PacketPlain) -> &'static str {
    match packet {
        PacketPlain::TxFragMore(_) => "v1-packet-tx-frag-more",
        PacketPlain::TxFragLast(_) => "v1-packet-tx-frag-last",
        PacketPlain::XorAck(_) => "v1-packet-xor-ack",
        PacketPlain::HealHalfXor(_) => "v1-packet-heal-half-xor",
        PacketPlain::HealWant(_) => "v1-packet-heal-want",
        PacketPlain::HealHave(_) => "v1-packet-heal-have",
        PacketPlain::Typing(_) => "v1-packet-typing",
        PacketPlain::TypingActive(_) => "v1-packet-typing-active",
        PacketPlain::Presence(_) => "v1-packet-presence",
        PacketPlain::PresenceActive(_) => "v1-packet-presence-active",
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn tags_json(b64u: &dyn Base64Url, ids: &[Tag]) -> Json {
    Json::Array(ids.iter().map(|t| bstr(b64u, t.as_bytes())).collect())
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn packet_to_json(b64u: &dyn Base64Url, packet: &PacketPlain) -> Json {
    let mut members = vec![
        ("type".into(), Json::String(packet_type(packet).into())),
        ("version".into(), Json::Number(1)),
    ];
    match packet {
        PacketPlain::TxFragMore(p) => {
            members.push(("actor_id".into(), bstr(b64u, &p.actor_id)));
            members.push(("packet_seq".into(), Json::Number(p.packet_seq)));
            members.push(("tx_id".into(), bstr(b64u, p.tx_id.as_bytes())));
            members.push(("frag_i".into(), Json::Number(p.frag_i)));
            members.push(("frag".into(), bstr(b64u, &p.frag)));
        }
        PacketPlain::TxFragLast(p) => {
            members.push(("actor_id".into(), bstr(b64u, &p.actor_id)));
            members.push(("packet_seq".into(), Json::Number(p.packet_seq)));
            members.push(("tx_id".into(), bstr(b64u, p.tx_id.as_bytes())));
            members.push(("frag_i".into(), Json::Number(p.frag_i)));
            members.push(("frag".into(), bstr(b64u, &p.frag)));
            members.push(("set_xor".into(), bstr(b64u, p.set_xor.as_bytes())));
        }
        PacketPlain::XorAck(p) => {
            members.push(("actor_id".into(), bstr(b64u, &p.actor_id)));
            members.push(("packet_seq".into(), Json::Number(p.packet_seq)));
            members.push(("set_xor".into(), bstr(b64u, p.set_xor.as_bytes())));
        }
        PacketPlain::HealHalfXor(p) => {
            members.push(("actor_id".into(), bstr(b64u, &p.actor_id)));
            members.push(("packet_seq".into(), Json::Number(p.packet_seq)));
            members.push(("lo".into(), bstr(b64u, p.lo.as_bytes())));
            members.push(("hi".into(), bstr(b64u, p.hi.as_bytes())));
            members.push(("xor".into(), bstr(b64u, p.xor.as_bytes())));
        }
        PacketPlain::HealWant(p) => {
            members.push(("actor_id".into(), bstr(b64u, &p.actor_id)));
            members.push(("packet_seq".into(), Json::Number(p.packet_seq)));
            members.push(("lo".into(), bstr(b64u, p.lo.as_bytes())));
            members.push(("hi".into(), bstr(b64u, p.hi.as_bytes())));
            members.push(("ids".into(), tags_json(b64u, &p.ids)));
        }
        PacketPlain::HealHave(p) => {
            members.push(("actor_id".into(), bstr(b64u, &p.actor_id)));
            members.push(("packet_seq".into(), Json::Number(p.packet_seq)));
            members.push(("lo".into(), bstr(b64u, p.lo.as_bytes())));
            members.push(("hi".into(), bstr(b64u, p.hi.as_bytes())));
            members.push(("ids".into(), tags_json(b64u, &p.ids)));
        }
        PacketPlain::Typing(p) => {
            members.push(("actor_id".into(), bstr(b64u, &p.actor_id)));
            members.push(("packet_seq".into(), Json::Number(p.packet_seq)));
            members.push((
                "conversation_id".into(),
                bstr(b64u, p.conversation_id.as_bytes()),
            ));
            members.push(("composing".into(), Json::Bool(p.composing)));
        }
        PacketPlain::TypingActive(p) => {
            members.push(("actor_id".into(), bstr(b64u, &p.actor_id)));
            members.push(("packet_seq".into(), Json::Number(p.packet_seq)));
            members.push((
                "conversation_id".into(),
                bstr(b64u, p.conversation_id.as_bytes()),
            ));
            members.push(("last_active".into(), Json::Number(p.last_active)));
            members.push(("composing".into(), Json::Bool(p.composing)));
        }
        PacketPlain::Presence(p) => {
            members.push(("actor_id".into(), bstr(b64u, &p.actor_id)));
            members.push(("packet_seq".into(), Json::Number(p.packet_seq)));
            members.push((
                "conversation_id".into(),
                bstr(b64u, p.conversation_id.as_bytes()),
            ));
        }
        PacketPlain::PresenceActive(p) => {
            members.push(("actor_id".into(), bstr(b64u, &p.actor_id)));
            members.push(("packet_seq".into(), Json::Number(p.packet_seq)));
            members.push((
                "conversation_id".into(),
                bstr(b64u, p.conversation_id.as_bytes()),
            ));
            members.push(("last_active".into(), Json::Number(p.last_active)));
        }
    }
    Json::Object(members)
}

#[cfg_attr(not(test), allow(dead_code))]
fn get_cid(b64u: &dyn Base64Url, m: &[(String, Json)]) -> Result<ConversationId, ()> {
    id32(
        get_bstr(b64u, m, "conversation_id")?,
        ConversationId::from_bytes,
    )
}

#[cfg_attr(not(test), allow(dead_code))]
fn require_v1(m: &[(String, Json)]) -> Result<(), ()> {
    (get_u64(m, "version")? == 1).then_some(()).ok_or(())
}

#[cfg_attr(not(test), allow(dead_code))]
fn get_frag_i(m: &[(String, Json)], max: u64) -> Result<u64, ()> {
    let n = get_u64(m, "frag_i")?;
    (n <= max).then_some(n).ok_or(())
}

#[cfg_attr(not(test), allow(dead_code))]
fn get_ids(b64u: &dyn Base64Url, m: &[(String, Json)]) -> Result<Vec<Tag>, ()> {
    let Json::Array(items) = get(m, "ids")? else {
        return Err(());
    };
    (items.len() <= 32).then_some(()).ok_or(())?;
    items
        .iter()
        .map(|item| match item {
            Json::String(s) => id32(b64u.decode(s).map_err(|_| ())?, Tag::from_bytes),
            _ => Err(()),
        })
        .collect()
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn packet_from_json(b64u: &dyn Base64Url, value: &Json) -> Result<PacketPlain, ()> {
    let m = parse_obj(value)?;
    require_v1(m)?;
    match get_str(m, "type")? {
        "v1-packet-tx-frag-more" => {
            extra_ok(
                m,
                &[
                    "type",
                    "version",
                    "actor_id",
                    "packet_seq",
                    "tx_id",
                    "frag_i",
                    "frag",
                ],
            )?;
            Ok(PacketPlain::TxFragMore(PacketTxFragMore {
                actor_id: get_bstr(b64u, m, "actor_id")?,
                packet_seq: get_u64(m, "packet_seq")?,
                tx_id: get_tag(b64u, m, "tx_id")?,
                frag_i: get_frag_i(m, 62)?,
                frag: get_bstr(b64u, m, "frag")?,
            }))
        }
        "v1-packet-tx-frag-last" => {
            extra_ok(
                m,
                &[
                    "type",
                    "version",
                    "actor_id",
                    "packet_seq",
                    "tx_id",
                    "frag_i",
                    "frag",
                    "set_xor",
                ],
            )?;
            Ok(PacketPlain::TxFragLast(PacketTxFragLast {
                actor_id: get_bstr(b64u, m, "actor_id")?,
                packet_seq: get_u64(m, "packet_seq")?,
                tx_id: get_tag(b64u, m, "tx_id")?,
                frag_i: get_frag_i(m, 63)?,
                frag: get_bstr(b64u, m, "frag")?,
                set_xor: get_tag(b64u, m, "set_xor")?,
            }))
        }
        "v1-packet-xor-ack" => {
            extra_ok(m, &["type", "version", "actor_id", "packet_seq", "set_xor"])?;
            Ok(PacketPlain::XorAck(PacketXorAck {
                actor_id: get_bstr(b64u, m, "actor_id")?,
                packet_seq: get_u64(m, "packet_seq")?,
                set_xor: get_tag(b64u, m, "set_xor")?,
            }))
        }
        "v1-packet-heal-half-xor" => {
            extra_ok(
                m,
                &[
                    "type",
                    "version",
                    "actor_id",
                    "packet_seq",
                    "lo",
                    "hi",
                    "xor",
                ],
            )?;
            Ok(PacketPlain::HealHalfXor(PacketHealHalfXor {
                actor_id: get_bstr(b64u, m, "actor_id")?,
                packet_seq: get_u64(m, "packet_seq")?,
                lo: get_tag(b64u, m, "lo")?,
                hi: get_tag(b64u, m, "hi")?,
                xor: get_tag(b64u, m, "xor")?,
            }))
        }
        "v1-packet-heal-want" => {
            extra_ok(
                m,
                &[
                    "type",
                    "version",
                    "actor_id",
                    "packet_seq",
                    "lo",
                    "hi",
                    "ids",
                ],
            )?;
            Ok(PacketPlain::HealWant(PacketHealWant {
                actor_id: get_bstr(b64u, m, "actor_id")?,
                packet_seq: get_u64(m, "packet_seq")?,
                lo: get_tag(b64u, m, "lo")?,
                hi: get_tag(b64u, m, "hi")?,
                ids: get_ids(b64u, m)?,
            }))
        }
        "v1-packet-heal-have" => {
            extra_ok(
                m,
                &[
                    "type",
                    "version",
                    "actor_id",
                    "packet_seq",
                    "lo",
                    "hi",
                    "ids",
                ],
            )?;
            Ok(PacketPlain::HealHave(PacketHealHave {
                actor_id: get_bstr(b64u, m, "actor_id")?,
                packet_seq: get_u64(m, "packet_seq")?,
                lo: get_tag(b64u, m, "lo")?,
                hi: get_tag(b64u, m, "hi")?,
                ids: get_ids(b64u, m)?,
            }))
        }
        "v1-packet-typing" => {
            extra_ok(
                m,
                &[
                    "type",
                    "version",
                    "actor_id",
                    "packet_seq",
                    "conversation_id",
                    "composing",
                ],
            )?;
            Ok(PacketPlain::Typing(PacketTyping {
                actor_id: get_bstr(b64u, m, "actor_id")?,
                packet_seq: get_u64(m, "packet_seq")?,
                conversation_id: get_cid(b64u, m)?,
                composing: get_bool(m, "composing")?,
            }))
        }
        "v1-packet-typing-active" => {
            extra_ok(
                m,
                &[
                    "type",
                    "version",
                    "actor_id",
                    "packet_seq",
                    "conversation_id",
                    "last_active",
                    "composing",
                ],
            )?;
            Ok(PacketPlain::TypingActive(PacketTypingActive {
                actor_id: get_bstr(b64u, m, "actor_id")?,
                packet_seq: get_u64(m, "packet_seq")?,
                conversation_id: get_cid(b64u, m)?,
                last_active: get_u64(m, "last_active")?,
                composing: get_bool(m, "composing")?,
            }))
        }
        "v1-packet-presence" => {
            extra_ok(
                m,
                &[
                    "type",
                    "version",
                    "actor_id",
                    "packet_seq",
                    "conversation_id",
                ],
            )?;
            Ok(PacketPlain::Presence(PacketPresence {
                actor_id: get_bstr(b64u, m, "actor_id")?,
                packet_seq: get_u64(m, "packet_seq")?,
                conversation_id: get_cid(b64u, m)?,
            }))
        }
        "v1-packet-presence-active" => {
            extra_ok(
                m,
                &[
                    "type",
                    "version",
                    "actor_id",
                    "packet_seq",
                    "conversation_id",
                    "last_active",
                ],
            )?;
            Ok(PacketPlain::PresenceActive(PacketPresenceActive {
                actor_id: get_bstr(b64u, m, "actor_id")?,
                packet_seq: get_u64(m, "packet_seq")?,
                conversation_id: get_cid(b64u, m)?,
                last_active: get_u64(m, "last_active")?,
            }))
        }
        _ => Err(()),
    }
}

pub(crate) fn packed_packet(
    json: &dyn CanonicalJson,
    b64u: &dyn Base64Url,
    compress: &dyn Compress,
    packet: &PacketPlain,
) -> Result<Vec<u8>, EngineError> {
    let packed = compress.compress(&json.encode(&packet_to_json(b64u, packet)));
    (packed.len() < PACKET_PAD_LEN)
        .then_some(packed)
        .ok_or(EngineError::BodyTooLarge)
}

pub(crate) fn packed_durable_body(
    json: &dyn CanonicalJson,
    b64u: &dyn Base64Url,
    compress: &dyn Compress,
    body: &DurableBody,
) -> Vec<u8> {
    compress.compress(&json.encode(&durable_body_to_json(b64u, body)))
}

pub(crate) fn durable_body_from_json(
    b64u: &dyn Base64Url,
    value: &Json,
) -> Result<DurableBody, ()> {
    let m = parse_obj(value)?;
    extra_ok(m, &["type", "conversation_id", "hlc", "payload"])?;
    if get_str(m, "type")? != "v1-durable-body" {
        return Err(());
    }
    Ok(DurableBody {
        conversation_id: id32(
            get_bstr(b64u, m, "conversation_id")?,
            ConversationId::from_bytes,
        )?,
        hlc: parse_hlc(get(m, "hlc")?)?,
        payload: payload_from_json(b64u, get(m, "payload")?)?,
    })
}

#[cfg(test)]
#[path = "codec_audit_flaws.rs"]
mod codec_audit_flaws;
#[cfg(test)]
#[path = "codec_packet_tests.rs"]
mod packet_tests;
#[cfg(test)]
#[path = "codec_payload_tests.rs"]
mod payload_tests;
#[cfg(test)]
#[path = "codec_ticket_tests.rs"]
mod ticket_tests;
