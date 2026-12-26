//! Remaining protocol claims that still lack a failing proof.

use super::support::{ack_all, established_pair, established_pair_with, ingest_durable};
use crate::protocol::v1::chain::{
    eph_mk, join, mk, next_fragment, open_plain, open_skip_ahead, packed_tx, seal_packet,
    set_xor_for, step,
};
use crate::protocol::v1::codec::{parse_durable_list, parse_ephemeral_list};
use crate::protocol::v1::fixtures::{CounterRng, sample_durable, test_engine};
use crate::protocol::v1::payload::{
    ConversationSort, DurableBody, Hlc, PacketHealHalfXor, PacketPlain, PacketTxFragMore,
    TxPayload, VAULT_MAX_UNCOMPRESSED, time_bin,
};
use crate::protocol::v1::{
    Address, Conversation, ConversationPrefs, ConversationRef, Defaults, Engine, EngineError,
    EngineState, EphemeralChannel, GroupQuery, Json, Kind, MediaDraft, NotificationPrivacy, Policy,
    Secret, Tag, UnlockSecret, Wake,
};

fn established_pair_with_ephemeral() -> super::support::Pair {
    let eph = EphemeralChannel::new(
        Kind::try_from("webrtc").expect("k"),
        Address::try_from("https://eph.example").expect("a"),
    );
    let defaults = Defaults::try_new(
        vec![sample_durable()],
        vec![eph],
        true,
        true,
        true,
        None,
        false,
        NotificationPrivacy::Name,
    )
    .expect("def");
    established_pair_with(Engine::new(test_engine().suite.clone(), defaults))
}

fn unlock_tick() -> (Engine, CounterRng, EngineState) {
    let mut engine = test_engine();
    let rng = CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let ticked = engine.tick(wrapped.state, 1_700_000_000).expect("tick");
    (engine, rng, ticked.state)
}

type DurableWrites = Vec<(crate::protocol::v1::DurableChannel, Tag, Vec<u8>)>;

fn invitee_ready() -> (Engine, CounterRng, EngineState, DurableWrites, Secret) {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, cid) = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: cid,
    };
    let ticket_s = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let packed = engine.suite.b64u().decode(&ticket_s).expect("dec");
    let canonical = engine
        .suite
        .compress()
        .decompress(&packed, 4096)
        .expect("z");
    let json = engine.suite.canonical_json().decode(&canonical).expect("j");
    let ticket =
        crate::protocol::v1::codec::ticket_from_json(engine.suite.b64u(), &json).expect("ticket");
    let writes: Vec<_> = engine
        .poll(&invited.state)
        .expect("p")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let ie_tick = engine.tick(EngineState::new(), 1_700_000_000).expect("it");
    let (ie_user, ie_uid) = engine.create_user(ie_tick.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let (received, _) = engine
        .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket_s)
        .expect("recv");
    (engine, rng, received.state, writes, ticket.secret)
}

fn reseal_handshake(
    engine: &Engine,
    rng: &CounterRng,
    secret: &Secret,
    body: &[u8],
    edit: impl FnOnce(&mut PacketPlain),
) -> Vec<u8> {
    let chain = join(
        engine.suite.hmac(),
        secret,
        ConversationSort::HandshakeDm,
        &[],
    )
    .expect("join");
    let opened = open_skip_ahead(&engine.suite, &chain, &[], 1_700_000_000, body).expect("open");
    let mut plain = opened.packet;
    edit(&mut plain);
    seal_packet(
        &engine.suite,
        rng,
        &mk(engine.suite.hmac(), &opened.chain),
        &plain,
    )
    .expect("seal")
}

fn confirming_inviter() -> (
    Engine,
    CounterRng,
    EngineState,
    ConversationRef,
    DurableWrites,
) {
    let mut engine = test_engine();
    let rng = CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let now = 1_700_000_000;
    let ticked = engine.tick(wrapped.state, now).expect("tick");
    let (created, uid) = engine.create_user(ticked.state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, cid) = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: cid,
    };
    let ticket_s = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let notice_writes: Vec<_> = engine
        .poll(&invited.state)
        .expect("p")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let inviter = ack_all(&engine, invited.state);
    let ie_tick = engine.tick(EngineState::new(), now).expect("it");
    let (ie_user, ie_uid) = engine.create_user(ie_tick.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let (received, _) = engine
        .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket_s)
        .expect("recv");
    let bodies: Vec<Vec<u8>> = notice_writes.iter().map(|w| w.2.clone()).collect();
    let minted = engine
        .ingest_list(
            received.state,
            &rng,
            notice_writes[0].0.clone(),
            notice_writes[0].1,
            &bodies,
        )
        .expect("ing");
    let intro_writes: Vec<_> = engine
        .poll(&minted.state)
        .expect("ip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let intro_bodies: Vec<Vec<u8>> = intro_writes.iter().map(|w| w.2.clone()).collect();
    let inv_minted = engine
        .ingest_list(
            inviter,
            &rng,
            intro_writes[0].0.clone(),
            intro_writes[0].1,
            &intro_bodies,
        )
        .expect("iing");
    let inv_intro_writes: Vec<_> = engine
        .poll(&inv_minted.state)
        .expect("iip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let inv_conf = ack_all(&engine, inv_minted.state);
    (engine, rng, inv_conf, ids, inv_intro_writes)
}

fn group_live_pair() -> (super::support::Pair, crate::protocol::v1::ConversationId) {
    let mut pair = established_pair();
    let (grouped, gid) = pair
        .engine
        .create_group(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id],
            "Team",
            None,
        )
        .expect("group");
    pair.ada = grouped.state;
    let invite_writes = pair.engine.poll(&pair.ada).expect("i").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &invite_writes);
    let offer = pair
        .engine
        .list_conversations(&pair.bob, pair.ie_uid, pair.ie_iid)
        .expect("list")
        .into_iter()
        .find(|row| {
            matches!(
                row.conversation,
                Conversation::Group(GroupQuery::GroupOffer(_))
            )
        })
        .expect("offer");
    let accepted = pair
        .engine
        .accept_group(
            pair.bob,
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: offer.conversation_id,
            },
        )
        .expect("acc");
    let writes = pair.engine.poll(&accepted.state).expect("a").write_durable;
    pair.bob = ack_all(&pair.engine, accepted.state);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    if let Some(roster) = pair
        .ada
        .bodies()
        .into_iter()
        .find_map(|tx| match tx.payload {
            TxPayload::GroupRoster(roster) if tx.conversation_id == gid => Some(roster),
            _ => None,
        })
    {
        pair.engine
            .on_group_payload(
                &mut pair.bob,
                &pair.rng,
                offer.conversation_id,
                &TxPayload::GroupRoster(roster),
                None,
            )
            .expect("roster");
    }
    (pair, gid)
}

#[test]
fn handshake_ingest_refuses_a_packet_tx_id_that_does_not_match_the_payload() {
    let (mut engine, rng, invitee, writes, secret) = invitee_ready();
    let forged = reseal_handshake(&engine, &rng, &secret, &writes[0].2, |plain| {
        if let PacketPlain::TxFragLast(p) = plain {
            p.tx_id = Tag::from_bytes([0x5a; 32]);
        } else if let PacketPlain::TxFragMore(p) = plain {
            p.tx_id = Tag::from_bytes([0x5a; 32]);
        }
    });
    let bodies: Vec<Vec<u8>> = writes
        .iter()
        .enumerate()
        .map(|(i, w)| if i == 0 { forged.clone() } else { w.2.clone() })
        .collect();
    assert!(
        engine
            .ingest_list(invitee, &rng, writes[0].0.clone(), writes[0].1, &bodies)
            .is_err(),
        "handshake ingest recomputes tx_id and refuses a mismatch"
    );
}

#[test]
fn handshake_ingest_refuses_a_nonempty_actor_id() {
    let (mut engine, rng, invitee, writes, secret) = invitee_ready();
    let chain = join(
        engine.suite.hmac(),
        &secret,
        ConversationSort::HandshakeDm,
        &[],
    )
    .expect("join");
    let sealed = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &chain),
        &PacketPlain::TxFragMore(PacketTxFragMore {
            actor_id: vec![9],
            packet_seq: 0,
            tx_id: Tag::from_bytes([3; 32]),
            frag_i: 0,
            frag: b"frag".to_vec(),
        }),
    )
    .expect("seal");
    assert!(
        engine
            .ingest_packet(invitee, &rng, writes[0].0.clone(), writes[0].1, &sealed)
            .is_err(),
        "HandshakeDm packets carry empty actor_id"
    );
}

#[test]
fn notice_parse_refuses_empty_or_duplicate_persistents() {
    let ch = Json::Object(vec![
        ("kind".into(), Json::String("nostr".into())),
        ("address".into(), Json::String("wss://relay.example".into())),
    ]);
    assert!(parse_durable_list(&Json::Array(Vec::new())).is_err());
    assert!(parse_durable_list(&Json::Array(vec![ch.clone(), ch])).is_err());
    assert!(
        parse_ephemeral_list(&Json::Array(vec![
            Json::Object(vec![
                ("kind".into(), Json::String("webrtc".into())),
                ("address".into(), Json::String("https://eph.example".into())),
            ]),
            Json::Object(vec![
                ("kind".into(), Json::String("webrtc".into())),
                ("address".into(), Json::String("https://eph.example".into())),
            ]),
        ]))
        .is_err()
    );
}

#[test]
fn unlock_refuses_a_vault_header_with_an_extra_member() {
    let mut engine = test_engine();
    let rng = CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let raw = engine
        .suite
        .compress()
        .decompress(&wrapped.header, VAULT_MAX_UNCOMPRESSED)
        .expect("z");
    let json = engine.suite.canonical_json().decode(&raw).expect("j");
    let Json::Object(mut members) = json else {
        panic!("header");
    };
    members.push(("extra".into(), Json::Bool(true)));
    let packed = engine
        .suite
        .compress()
        .compress(&engine.suite.canonical_json().encode(&Json::Object(members)));
    engine.lock();
    assert_eq!(
        engine
            .unlock(&packed, &UnlockSecret::Passphrase("passpass".into()))
            .unwrap_err(),
        EngineError::UnlockFailed
    );
}

#[test]
fn apply_folded_refuses_a_forged_tx_id() {
    let (engine, rng, state) = unlock_tick();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let folded = engine.fold(created.state).expect("fold");
    let sealer =
        crate::protocol::v1::DeviceId::from_bytes(folded.snapshot[..32].try_into().unwrap());
    let nonce =
        crate::protocol::v1::AeadNonce::from_bytes(folded.snapshot[32..44].try_into().unwrap());
    let key = engine
        .vault_key(b"chuchotez/1/fold", sealer)
        .expect("fold key");
    let packed = engine
        .suite
        .aead()
        .open(&key, &nonce, b"", &folded.snapshot[44..])
        .expect("open");
    let canonical = engine
        .suite
        .compress()
        .decompress(
            &packed,
            crate::protocol::v1::payload::PERSIST_MAX_UNCOMPRESSED,
        )
        .expect("z");
    let mut json = engine.suite.canonical_json().decode(&canonical).expect("j");
    let Json::Object(members) = &mut json else {
        panic!("snap");
    };
    let txs = members
        .iter_mut()
        .find(|(k, _)| k == "txs")
        .map(|(_, v)| v)
        .expect("txs");
    let Json::Array(rows) = txs else {
        panic!("txs");
    };
    let Json::Object(row) = &mut rows[0] else {
        panic!("row");
    };
    let tx = row.iter_mut().find(|(k, _)| k == "tx_id").expect("id");
    tx.1 = Json::String(engine.suite.b64u().encode(&[0x11; 32]));
    let packed = engine
        .suite
        .compress()
        .compress(&engine.suite.canonical_json().encode(&json));
    let ct = engine.suite.aead().seal(&key, &nonce, b"", &packed);
    let mut snapshot = folded.snapshot[..44].to_vec();
    snapshot.extend_from_slice(&ct);
    assert_eq!(
        engine.apply_folded(&snapshot).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn apply_folded_refuses_an_extra_snapshot_member() {
    let (engine, rng, state) = unlock_tick();
    let (created, _) = engine.create_user(state, &rng).expect("user");
    let folded = engine.fold(created.state).expect("fold");
    let sealer =
        crate::protocol::v1::DeviceId::from_bytes(folded.snapshot[..32].try_into().unwrap());
    let nonce =
        crate::protocol::v1::AeadNonce::from_bytes(folded.snapshot[32..44].try_into().unwrap());
    let key = engine
        .vault_key(b"chuchotez/1/fold", sealer)
        .expect("fold key");
    let packed = engine
        .suite
        .aead()
        .open(&key, &nonce, b"", &folded.snapshot[44..])
        .expect("open");
    let canonical = engine
        .suite
        .compress()
        .decompress(
            &packed,
            crate::protocol::v1::payload::PERSIST_MAX_UNCOMPRESSED,
        )
        .expect("z");
    let json = engine.suite.canonical_json().decode(&canonical).expect("j");
    let Json::Object(mut members) = json else {
        panic!("snap");
    };
    members.push(("extra".into(), Json::Bool(true)));
    let packed = engine
        .suite
        .compress()
        .compress(&engine.suite.canonical_json().encode(&Json::Object(members)));
    let ct = engine.suite.aead().seal(&key, &nonce, b"", &packed);
    let mut snapshot = folded.snapshot[..44].to_vec();
    snapshot.extend_from_slice(&ct);
    assert_eq!(
        engine.apply_folded(&snapshot).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn reject_established_posts_tx_reject() {
    let (engine, rng, confirming, ids, _) = confirming_inviter();
    let rejected = engine
        .reject_established(confirming, &rng, ids)
        .expect("rej");
    assert!(
        !engine
            .poll(&rejected.state)
            .expect("poll")
            .write_durable
            .is_empty(),
        "rejectEstablished posts TxReject on the handshake durable path"
    );
}

#[test]
fn handshake_intro_writes_use_persist_tag() {
    let (engine, _, confirming, ids, writes) = confirming_inviter();
    assert!(!writes.is_empty(), "inviter intro posts handshake packets");
    let intro = confirming
        .bodies()
        .into_iter()
        .find_map(|tx| match tx.payload {
            TxPayload::InviterIntro(intro) if tx.conversation_id == ids.conversation_id => {
                Some(intro)
            }
            _ => None,
        })
        .expect("intro");
    let now = confirming.ticked.expect("tick");
    let persist = super::super::live::bin_tag(
        engine.suite.hmac(),
        intro.send_tag_key,
        ConversationSort::HandshakeDm
            .persist_label()
            .expect("label"),
        time_bin(now),
    );
    assert!(
        writes.iter().all(|w| w.1 == persist),
        "after intros, handshake packets post at PersistTag"
    );
}

#[test]
fn established_fragment_overwrite_is_equivocation() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "one", None)
        .expect("text")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    let first = writes[0].clone();
    pair.bob = pair
        .engine
        .ingest_packet(
            pair.bob,
            &pair.rng,
            first.channel.clone(),
            first.tag,
            &first.body,
        )
        .expect("first")
        .state;
    let secret = pair
        .ada
        .established_secret(pair.ada_ids.conversation_id)
        .expect("sec");
    let (_, signing, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    let chain = join(
        pair.engine.suite.hmac(),
        &secret,
        ConversationSort::DirectMessage,
        &signing,
    )
    .expect("join");
    let opened =
        open_skip_ahead(&pair.engine.suite, &chain, &[], 1_700_000_000, &first.body).expect("open");
    let mut plain = opened.packet;
    match &mut plain {
        PacketPlain::TxFragLast(p) => p.frag[0] ^= 1,
        PacketPlain::TxFragMore(p) => p.frag[0] ^= 1,
        other => panic!("{other:?}"),
    }
    let resealed = seal_packet(
        &pair.engine.suite,
        &pair.rng,
        &mk(pair.engine.suite.hmac(), &opened.chain),
        &plain,
    )
    .expect("seal");
    assert_eq!(
        pair.engine
            .ingest_packet(pair.bob, &pair.rng, first.channel, first.tag, &resealed)
            .unwrap_err(),
        EngineError::Equivocation
    );
}

#[test]
fn blob_get_omits_this_device_own_media() {
    let pair = established_pair();
    let draft = MediaDraft {
        media_bytes: b"blob".to_vec(),
        mime: "a".into(),
        filename: "b".into(),
        kind: Kind::try_from("blossom").expect("k"),
        address: Address::try_from("https://blob.example").expect("a"),
    };
    let sent = pair
        .engine
        .send_media(pair.ada, &pair.rng, pair.ada_ids, &[draft], None, None)
        .expect("media");
    let put = sent.state.blob_puts[0].clone();
    let acked = pair
        .engine
        .write_blob_ack(sent.state, put.kind, put.address, put.tag, &put.body)
        .expect("ack");
    let poll = pair.engine.poll(&acked.state).expect("poll");
    assert!(
        poll.blob_get.iter().all(|get| get.tag != put.tag),
        "poll.blob_get lists other TxMedia locators"
    );
}

#[test]
fn dm_set_conversation_prefs_pings_the_peer_wake() {
    let mut pair = established_pair();
    let wake = Wake::try_new("https://push.example/x", &[4; 65], &[5; 16], None).expect("wake");
    let prefs = ConversationPrefs {
        read_receipts: true,
        online_visible: true,
        send_typing: true,
        disappear_after: None,
        notification_privacy: NotificationPrivacy::Name,
        wake: Some(wake),
    };
    pair.ada.edit_bodies(|txs| {
        for tx in txs.values_mut() {
            if let TxPayload::InviteeIntro(intro) = &mut tx.payload {
                intro.prefs.wake = prefs.wake.clone();
            }
        }
    });
    let text = pair
        .engine
        .send_text(pair.ada.clone(), &pair.rng, pair.ada_ids, "ping", None)
        .expect("text");
    assert!(
        !text.pings().is_empty(),
        "peer Wake is visible on the handshake intro"
    );
    let ok = pair
        .engine
        .set_conversation_prefs(pair.ada, &pair.rng, pair.ada_ids, prefs)
        .expect("ada prefs");
    assert!(
        !ok.pings().is_empty(),
        "a durable DM tx pings the peer Wake when set"
    );
}

#[test]
fn write_ack_matches_the_ephemeral_channel() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_typing(pair.ada, &pair.rng, pair.ada_ids, true)
        .expect("type")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_ephemeral;
    assert!(!writes.is_empty());
    let other = crate::protocol::v1::DurableChannel::new(
        Kind::try_from("webrtc").expect("k"),
        Address::try_from("https://other-eph.example").expect("a"),
    );
    assert_eq!(
        pair.engine
            .write_ack(pair.ada, other, writes[0].tag, &writes[0].body)
            .unwrap_err(),
        EngineError::UnknownWrite
    );
}

#[test]
fn accept_group_keeps_invite_channels() {
    let owner_ch = sample_durable();
    let invitee_ch = crate::protocol::v1::DurableChannel::new(
        Kind::try_from("nostr").expect("k"),
        Address::try_from("wss://other.example").expect("a"),
    );
    let owner_defaults = Defaults::try_new(
        vec![owner_ch.clone()],
        Vec::new(),
        true,
        true,
        true,
        None,
        false,
        NotificationPrivacy::Name,
    )
    .expect("od");
    let invitee_defaults = Defaults::try_new(
        vec![invitee_ch.clone()],
        Vec::new(),
        true,
        true,
        true,
        None,
        false,
        NotificationPrivacy::Name,
    )
    .expect("id");
    let suite = test_engine().suite.clone();
    let mut owner_engine = Engine::new(suite.clone(), owner_defaults);
    let mut invitee_engine = Engine::new(suite, invitee_defaults);
    let rng = CounterRng::new();
    let owner_wrap = owner_engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("ow");
    let invitee_wrap = invitee_engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("iw");
    let now = 1_700_000_000;
    let mut ada = owner_engine.tick(owner_wrap.state, now).expect("ot").state;
    let mut bob = invitee_engine
        .tick(invitee_wrap.state, now)
        .expect("it")
        .state;
    let (created, uid) = owner_engine.create_user(ada, &rng).expect("user");
    let (created, iid) = owner_engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    ada = owner_engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name")
        .state;
    let (invited, cid) = owner_engine
        .create_invite(ada, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: cid,
    };
    let ticket_s = owner_engine
        .ticket_host_string(&invited.state, &ids)
        .expect("t");
    let notice: Vec<_> = owner_engine.poll(&invited.state).expect("p").write_durable;
    ada = ack_all(&owner_engine, invited.state);
    let (ie_user, ie_uid) = invitee_engine.create_user(bob, &rng).expect("iu");
    let (ie_id, ie_iid) = invitee_engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    bob = invitee_engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in")
        .state;
    let (received, _) = invitee_engine
        .receive_ticket(bob, &rng, ie_uid, ie_iid, &ticket_s)
        .expect("recv");
    let notice_bodies: Vec<Vec<u8>> = notice.iter().map(|w| w.body.clone()).collect();
    bob = invitee_engine
        .ingest_list(
            received.state,
            &rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice_bodies,
        )
        .expect("ing")
        .state;
    let intro: Vec<_> = invitee_engine.poll(&bob).expect("ip").write_durable;
    bob = ack_all(&invitee_engine, bob);
    let intro_bodies: Vec<Vec<u8>> = intro.iter().map(|w| w.body.clone()).collect();
    ada = owner_engine
        .ingest_list(
            ada,
            &rng,
            intro[0].channel.clone(),
            intro[0].tag,
            &intro_bodies,
        )
        .expect("iing")
        .state;
    let owner_intro: Vec<_> = owner_engine.poll(&ada).expect("oip").write_durable;
    ada = ack_all(&owner_engine, ada);
    let owner_intro_bodies: Vec<Vec<u8>> = owner_intro.iter().map(|w| w.body.clone()).collect();
    bob = invitee_engine
        .ingest_list(
            bob,
            &rng,
            owner_intro[0].channel.clone(),
            owner_intro[0].tag,
            &owner_intro_bodies,
        )
        .expect("ieing")
        .state;
    let ie_ids = ConversationRef {
        user_id: ie_uid,
        identity_id: ie_iid,
        conversation_id: cid,
    };
    bob = invitee_engine
        .confirm_established(bob, &rng, ie_ids)
        .expect("ieconf")
        .state;
    ada = owner_engine
        .confirm_established(ada, &rng, ids)
        .expect("conf")
        .state;
    let child = owner_engine
        .list_conversations(&ada, uid, iid)
        .expect("list")
        .into_iter()
        .find_map(|row| match row.conversation {
            Conversation::DirectMessage(_) => Some(row.conversation_id),
            _ => None,
        })
        .expect("child");
    let (grouped, gid) = owner_engine
        .create_group(ada, &rng, uid, iid, &[child], "Team", None)
        .expect("group");
    ada = grouped.state;
    let invite_writes = owner_engine.poll(&ada).expect("gw").write_durable;
    bob = ingest_durable(&mut invitee_engine, &rng, bob, &invite_writes);
    let offer = invitee_engine
        .list_conversations(&bob, ie_uid, ie_iid)
        .expect("olist")
        .into_iter()
        .find(|row| {
            matches!(
                row.conversation,
                Conversation::Group(GroupQuery::GroupOffer(_))
            )
        })
        .expect("offer");
    let accepted = invitee_engine
        .accept_group(
            bob,
            &rng,
            ConversationRef {
                user_id: ie_uid,
                identity_id: ie_iid,
                conversation_id: offer.conversation_id,
            },
        )
        .expect("acc");
    match invitee_engine
        .get_conversation(&accepted.state, ie_uid, ie_iid, gid)
        .expect("g")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            assert_eq!(view.persistents, vec![owner_ch]);
            assert_ne!(view.persistents, vec![invitee_ch]);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn group_wrap_advertise_tx_names_a_tx_advertise() {
    let (pair, gid) = group_live_pair();
    let wraps: Vec<_> = pair
        .ada
        .bodies()
        .into_iter()
        .filter_map(|tx| match tx.payload {
            TxPayload::GroupWrap(wrap) if tx.conversation_id == gid => Some(wrap),
            _ => None,
        })
        .collect();
    assert!(!wraps.is_empty());
    for wrap in wraps {
        assert!(
            pair.ada.bodies().iter().any(|tx| {
                matches!(tx.payload, TxPayload::Advertise { .. })
                    && pair
                        .engine
                        .tx_id(&pair.ada.established_secret(gid).expect("sec"), &tx.payload)
                        == wrap.advertise_tx
            }),
            "TxGroupWrap.advertise_tx is the tx_id of a TxAdvertise"
        );
    }
}

#[test]
fn kick_mints_new_group_sending_chains() {
    let (mut pair, gid) = group_live_pair();
    let ids = ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: gid,
    };
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, ids, "before", None)
        .expect("text")
        .state;
    let (_, signing, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    let actor = crate::protocol::v1::Actor::signing(signing.clone());
    let before = pair
        .ada
        .chains(gid)
        .and_then(|c| c.send.get(&actor).cloned())
        .expect("chain");
    let bob_pk = match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id)
        .expect("dm")
    {
        Conversation::DirectMessage(dm) => dm.signing_pk,
        other => panic!("{other:?}"),
    };
    pair.ada = pair
        .engine
        .kick_group_member(pair.ada, &pair.rng, ids, bob_pk.as_bytes())
        .expect("kick")
        .state;
    let after = pair
        .ada
        .chains(gid)
        .and_then(|c| c.send.get(&actor).cloned())
        .expect("chain after");
    assert_ne!(
        before.root, after.root,
        "kick mints new group sending chains"
    );
}

#[test]
fn leave_ingest_drops_the_leaver_from_peer_membership() {
    let (mut pair, gid) = group_live_pair();
    let bob_ids = pair
        .engine
        .list_conversations(&pair.bob, pair.ie_uid, pair.ie_iid)
        .expect("list")
        .into_iter()
        .find(|row| row.conversation_id == gid)
        .map(|row| ConversationRef {
            user_id: pair.ie_uid,
            identity_id: pair.ie_iid,
            conversation_id: row.conversation_id,
        })
        .expect("bob group");
    let left = pair
        .engine
        .leave_group(pair.bob, &pair.rng, bob_ids)
        .expect("leave");
    let writes = pair.engine.poll(&left.state).expect("lw").write_durable;
    assert!(!writes.is_empty(), "leave posts TxGroupLeave packets");
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    assert!(
        pair.ada
            .bodies()
            .iter()
            .any(|tx| matches!(tx.payload, TxPayload::GroupLeave) && tx.conversation_id == gid),
        "owner ingest stores TxGroupLeave"
    );
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid)
        .expect("g")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            let bob_pk = match pair
                .engine
                .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id)
                .expect("dm")
            {
                Conversation::DirectMessage(dm) => dm.signing_pk,
                other => panic!("{other:?}"),
            };
            assert!(
                view.members
                    .iter()
                    .all(|m| m.signing_pk.as_bytes() != bob_pk.as_bytes()),
                "TxGroupLeave ingest drops the leaver from membership"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn live_heal_ephemeral_write_uses_the_ephemeral_tag() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "live", None)
        .expect("text")
        .state;
    let writes = pair.ada.eph_writes.clone();
    for write in writes {
        pair.bob = pair
            .engine
            .ingest_ephemeral_packet(pair.bob, &pair.rng, write.channel, write.tag, &write.body)
            .expect("in")
            .state;
    }
    let bob_secret = pair
        .bob
        .established_secret(pair.bob_ids.conversation_id)
        .expect("sec");
    let (_, bob_pk, _) = super::support::signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let bob_chain = join(
        pair.engine.suite.hmac(),
        &bob_secret,
        ConversationSort::DirectMessage,
        &bob_pk,
    )
    .expect("join");
    let remote = set_xor_for(pair.bob.body_pairs(), pair.bob_ids.conversation_id);
    let ack = seal_packet(
        &pair.engine.suite,
        &pair.rng,
        &eph_mk(pair.engine.suite.hmac(), &bob_chain),
        &PacketPlain::XorAck(crate::protocol::v1::PacketXorAck {
            actor_id: bob_pk.clone(),
            packet_seq: bob_chain.packet_seq.as_u64(),
            set_xor: remote,
        }),
    )
    .expect("ack");
    let parent = pair
        .ada
        .established_parent(pair.ada_ids.conversation_id)
        .expect("parent");
    let (_, eph_key) =
        super::super::live::intro_tag_keys(&pair.ada, parent, &bob_pk).expect("tags");
    let now = pair.ada.ticked.expect("tick");
    let eph_tag = super::super::live::bin_tag(
        pair.engine.suite.hmac(),
        eph_key,
        ConversationSort::DirectMessage.eph_label().expect("eph"),
        time_bin(now),
    );
    let channel = pair.ada.eph_writes[0].channel.clone();
    if let Ok(ok) =
        pair.engine
            .ingest_ephemeral_packet(pair.ada.clone(), &pair.rng, channel, eph_tag, &ack)
    {
        pair.ada = ok.state;
    }
    if let Some(chains) = pair.ada.established_mut(pair.ada_ids.conversation_id) {
        chains.live_until = Some(crate::protocol::v1::UnixSeconds::from_u64(1_700_000_030));
    }
    pair.ada.eph_writes.clear();
    pair.engine
        .note_set_xor(
            &mut pair.ada,
            &pair.rng,
            pair.ada_ids.conversation_id,
            Tag::from_bytes([9; 32]),
        )
        .expect("heal");
    assert!(
        !pair.ada.eph_writes.is_empty(),
        "live heal posts ephemeral probes"
    );
    assert!(
        pair.ada.eph_writes.iter().all(|write| write.tag == eph_tag),
        "live heal posts on the ephemeral bin tag"
    );
}

#[test]
fn heal_retransmit_uses_the_local_signing_actor() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "keep", None)
        .expect("send")
        .state;
    pair.ada = ack_all(&pair.engine, pair.ada);
    if let Some(chains) = pair.ada.chains_mut(pair.ada_ids.conversation_id) {
        chains.send.clear();
    }
    let tx_id = pair
        .ada
        .bodies()
        .into_iter()
        .find(|tx| matches!(tx.payload, TxPayload::Text(_)))
        .map(|tx| {
            pair.engine.tx_id(
                &pair
                    .ada
                    .established_secret(pair.ada_ids.conversation_id)
                    .expect("sec"),
                &tx.payload,
            )
        })
        .expect("tx");
    pair.engine
        .retransmit(
            &mut pair.ada,
            &pair.rng,
            pair.ada_ids.conversation_id,
            &[tx_id],
        )
        .expect("retransmit");
    let write = pair.ada.writes.first().expect("write");
    let secret = pair
        .ada
        .established_secret(pair.ada_ids.conversation_id)
        .expect("sec");
    let (_, signing, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    let chain = join(
        pair.engine.suite.hmac(),
        &secret,
        ConversationSort::DirectMessage,
        &signing,
    )
    .expect("join");
    let empty = join(
        pair.engine.suite.hmac(),
        &secret,
        ConversationSort::DirectMessage,
        &[],
    )
    .expect("empty");
    let opened = open_skip_ahead(&pair.engine.suite, &chain, &[], 1_700_000_000, &write.body)
        .or_else(|_| open_skip_ahead(&pair.engine.suite, &empty, &[], 1_700_000_000, &write.body))
        .expect("open");
    let actor = match opened.packet {
        PacketPlain::TxFragLast(p) => p.actor_id,
        PacketPlain::TxFragMore(p) => p.actor_id,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        actor, signing,
        "heal retransmit mixes the local signing actor"
    );
    assert!(
        open_skip_ahead(&pair.engine.suite, &chain, &[], 1_700_000_000, &write.body).is_ok(),
        "heal retransmit seals with the signing-actor chain"
    );
}

#[test]
fn presence_probe_returns_after_idle() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "first", None)
        .expect("first")
        .state;
    pair.ada.eph_writes.clear();
    pair.ada = pair
        .engine
        .tick(pair.ada, 1_700_000_040)
        .expect("idle")
        .state;
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "after", None)
        .expect("after")
        .state;
    let secret = pair
        .ada
        .established_secret(pair.ada_ids.conversation_id)
        .expect("sec");
    let (_, signing, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    assert!(
        !pair.ada.eph_writes.is_empty(),
        "the send after idle still posts ephemeral packets"
    );
    let opened = pair.ada.eph_writes.iter().any(|write| {
        let mut chain = join(
            pair.engine.suite.hmac(),
            &secret,
            ConversationSort::DirectMessage,
            &signing,
        )
        .expect("join");
        for _ in 0..8 {
            if let Ok(plain) = open_plain(
                &pair.engine.suite,
                &eph_mk(pair.engine.suite.hmac(), &chain),
                &write.body,
            ) {
                return matches!(
                    plain,
                    PacketPlain::Presence(_) | PacketPlain::PresenceActive(_)
                );
            }
            chain = step(pair.engine.suite.hmac(), &chain);
        }
        false
    });
    assert!(
        opened,
        "the first durable send after idle posts a presence probe"
    );
}

#[test]
fn heal_ephemeral_probes_use_packet_seq_eph_mk() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "live", None)
        .expect("text")
        .state;
    if let Some(chains) = pair.ada.established_mut(pair.ada_ids.conversation_id) {
        chains.live_until = Some(crate::protocol::v1::UnixSeconds::from_u64(1_700_000_030));
        chains
            .heal
            .probes
            .push(super::super::chains::HealProbe::Half {
                lo: Tag::from_bytes([0; 32]),
                hi: Tag::from_bytes([0x7f; 32]),
            });
        chains
            .heal
            .probes
            .push(super::super::chains::HealProbe::Half {
                lo: Tag::from_bytes([0x80; 32]),
                hi: Tag::from_bytes([0xff; 32]),
            });
    }
    pair.ada.eph_writes.clear();
    pair.engine
        .reseal_due(&mut pair.ada, &pair.rng)
        .expect("reseal");
    assert!(pair.ada.eph_writes.len() >= 2);
    let secret = pair
        .ada
        .established_secret(pair.ada_ids.conversation_id)
        .expect("sec");
    let (_, signing, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    let origin = join(
        pair.engine.suite.hmac(),
        &secret,
        ConversationSort::DirectMessage,
        &signing,
    )
    .expect("join");
    let first = open_plain(
        &pair.engine.suite,
        &eph_mk(pair.engine.suite.hmac(), &origin),
        &pair.ada.eph_writes[0].body,
    );
    let second_same_key = open_plain(
        &pair.engine.suite,
        &eph_mk(pair.engine.suite.hmac(), &origin),
        &pair.ada.eph_writes[1].body,
    );
    assert!(first.is_ok());
    assert!(
        second_same_key.is_err(),
        "each ephemeral heal probe uses eph_mk at its packet_seq"
    );
}

#[test]
fn heal_fallback_is_not_reset_by_a_silent_half() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "live", None)
        .expect("text")
        .state;
    if let Some(chains) = pair.ada.established_mut(pair.ada_ids.conversation_id) {
        chains.live_until = Some(crate::protocol::v1::UnixSeconds::from_u64(1_700_000_030));
    }
    pair.engine
        .note_set_xor(
            &mut pair.ada,
            &pair.rng,
            pair.ada_ids.conversation_id,
            Tag::from_bytes([9; 32]),
        )
        .expect("heal");
    let half = PacketPlain::HealHalfXor(PacketHealHalfXor {
        actor_id: super::support::signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid).1,
        packet_seq: 0,
        lo: Tag::from_bytes([0; 32]),
        hi: Tag::from_bytes([0xff; 32]),
        xor: Tag::from_bytes([0; 32]),
    });
    pair.ada = pair
        .engine
        .tick(pair.ada, 1_700_000_002)
        .expect("mid")
        .state;
    pair.engine
        .on_heal_packet(
            &mut pair.ada,
            &pair.rng,
            pair.ada_ids.conversation_id,
            &half,
        )
        .expect("half");
    pair.ada = pair
        .engine
        .tick(pair.ada, 1_700_000_003)
        .expect("fallback")
        .state;
    assert!(
        pair.ada
            .chains(pair.ada_ids.conversation_id)
            .is_some_and(|c| c.heal.fell_back),
        "3 ticked seconds without a heal answer continues on Persistent"
    );
}

#[test]
fn ephemeral_open_stops_at_skip_ahead_fifty() {
    let mut pair = established_pair_with_ephemeral();
    let secret = pair
        .ada
        .established_secret(pair.ada_ids.conversation_id)
        .expect("sec");
    let (_, signing, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    let mut chain = join(
        pair.engine.suite.hmac(),
        &secret,
        ConversationSort::DirectMessage,
        &signing,
    )
    .expect("join");
    for _ in 0..51 {
        chain = step(pair.engine.suite.hmac(), &chain);
    }
    let body = DurableBody {
        conversation_id: pair.ada_ids.conversation_id,
        hlc: Hlc {
            wall_ms: 1,
            counter: 0,
        },
        payload: TxPayload::Text(crate::protocol::v1::TxText {
            body: "late".into(),
            reply_to: None,
            expire_at: None,
        }),
    };
    let packed = packed_tx(&pair.engine.suite, &body);
    let tx_id = pair.engine.tx_id(&secret, &body.payload);
    let (plain, _) = next_fragment(
        &pair.engine.suite,
        &packed,
        tx_id,
        set_xor_for(pair.ada.body_pairs(), pair.ada_ids.conversation_id),
        chain.packet_seq.as_u64(),
        0,
        &signing,
    )
    .expect("frag");
    let sealed = seal_packet(
        &pair.engine.suite,
        &pair.rng,
        &eph_mk(pair.engine.suite.hmac(), &chain),
        &plain,
    )
    .expect("seal");
    let parent = pair
        .bob
        .established_parent(pair.bob_ids.conversation_id)
        .expect("parent");
    let (_, eph_key) =
        super::super::live::intro_tag_keys(&pair.bob, parent, &signing).expect("tags");
    let now = pair.bob.ticked.expect("tick");
    let tag = super::super::live::bin_tag(
        pair.engine.suite.hmac(),
        eph_key,
        ConversationSort::DirectMessage.eph_label().expect("eph"),
        time_bin(now),
    );
    let channel = pair
        .engine
        .defaults()
        .ephemerals()
        .first()
        .cloned()
        .expect("eph");
    assert!(
        pair.engine
            .ingest_ephemeral_packet(pair.bob, &pair.rng, channel, tag, &sealed)
            .is_err(),
        "ephemeral receive tries packet_seq+1 through +50"
    );
}
