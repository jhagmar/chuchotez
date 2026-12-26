use super::super::EngineState;
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::{DurableBody, Hlc, TxPayload};
use crate::protocol::v1::{EngineError, IdentityId, Json, Policy, UnlockSecret, UserId};

use super::support::ack_all;

#[test]
fn handshake_sync_invite_and_failed_parse() {
    use super::super::super::codec::ticket_from_json;
    use super::super::super::payload::TxInviteeIntro;
    use super::super::party::InviteePhase;
    use super::super::{ConversationRef, FailedReason};
    use crate::protocol::v1::{DisplayName, OnWirePrefs, Tag, TagKey};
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
    let mut pending_inviter = invited.state.clone();
    let inviter = ack_all(&engine, invited.state);
    let pinned = inviter.clone();
    let ie_tick = engine.tick(EngineState::new(), 1_700_000_000).expect("it");
    let (ie_user, ie_uid) = engine.create_user(ie_tick.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let (received, ie_cid) = engine
        .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket_s)
        .expect("recv");
    let mut ticket_recv = received.state.clone();
    let (ch, tag, _) = notice_writes[0].clone();
    let bodies: Vec<Vec<u8>> = notice_writes.iter().map(|w| w.2.clone()).collect();
    let minted = engine
        .ingest_list(received.state, &rng, ch.clone(), tag, &bodies)
        .expect("ing");
    let intro_writes: Vec<_> = engine
        .poll(&minted.state)
        .expect("ip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let sent = ack_all(&engine, minted.state);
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
    let ie_conf = engine
        .ingest_list(
            sent,
            &rng,
            inv_intro_writes[0].0.clone(),
            inv_intro_writes[0].1,
            &inv_intro_writes
                .iter()
                .map(|w| w.2.clone())
                .collect::<Vec<_>>(),
        )
        .expect("ieing");
    let confirmed = engine
        .confirm_established(inv_conf.clone(), &rng, ids)
        .expect("conf");
    let mismatch_tick = engine.tick(EngineState::new(), 1_700_000_000).expect("mt");
    let (mu, muid) = engine.create_user(mismatch_tick.state, &rng).expect("mu");
    let (mi, miid) = engine
        .create_identity(mu.state, &rng, muid, Policy::Hybrid)
        .expect("mi");
    let mn = engine
        .set_display_name(mi.state, &rng, muid, miid, "Eve")
        .expect("mn");
    let (mrecv, _mcid) = engine
        .receive_ticket(mn.state, &rng, muid, miid, &ticket_s)
        .expect("mrecv");
    let mfail = engine
        .ingest_list(mrecv.state, &rng, ch.clone(), tag, &bodies)
        .expect("ming");
    let packed = engine.suite.b64u().decode(&ticket_s).expect("dec");
    let canonical = engine
        .suite
        .compress()
        .decompress(
            &packed,
            super::super::super::payload::TICKET_MAX_UNCOMPRESSED,
        )
        .expect("z");
    let json = engine.suite.canonical_json().decode(&canonical).expect("j");
    let ticket = ticket_from_json(engine.suite.b64u(), &json).expect("tk");
    let ok_inviter = TxPayload::InviterIntro(super::super::super::payload::TxInviterIntro {
        name: DisplayName::try_from("Y").expect("dny"),
        profile_pic: None,
        send_tag_key: TagKey::from_bytes([3; 32]),
        eph_send_tag_key: TagKey::from_bytes([4; 32]),
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
        seed_ct: vec![1; 32],
        prefs: OnWirePrefs {
            read_receipts: true,
            online_visible: true,
            send_typing: true,
            disappear_after: None,
            wake: None,
        },
    });
    let _ = (ie_conf, uid, iid);
    let (sync_ok, sid) = engine
        .create_sync_invite(
            confirmed.state,
            &rng,
            Policy::Classic,
            1_900_000_000,
            "phone",
            None,
        )
        .expect("sync");
    let mut sync_fold_state = sync_ok.state.clone();
    sync_fold_state.cover_last_acks();
    let snap = engine.fold(sync_fold_state).expect("sfold");
    let restored = engine.apply_folded(&snap.snapshot).expect("saf");
    assert!(restored.device.keys.is_some());
    assert!(restored.is_inviter(sid));
    let st = engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("st")
        .state;
    let (srecv, _) = engine
        .receive_sync_ticket(st, &rng, &ticket_s)
        .expect("srecv");
    let spoll = engine.poll(&srecv.state).expect("sp");
    assert!(
        spoll
            .blocked
            .iter()
            .any(|b| b.user_id.as_bytes() == &[0; 32])
    );
    let ie_no_notice = TxPayload::InviteeIntro(TxInviteeIntro {
        name: DisplayName::try_from("N").expect("dnn"),
        profile_pic: None,
        send_tag_key: TagKey::from_bytes([8; 32]),
        eph_send_tag_key: TagKey::from_bytes([9; 32]),
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
        intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
        seed_ct: vec![1; 32],
        prefs: OnWirePrefs {
            read_receipts: true,
            online_visible: true,
            send_typing: true,
            disappear_after: None,
            wake: None,
        },
    });
    let mut empty_ie = engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("et2")
        .state;
    empty_ie.put_dm_invitee(
        UserId::from_bytes([0; 32]),
        IdentityId::from_bytes([0; 32]),
        cid,
        InviteePhase::TicketReceived {
            ticket: ticket.clone(),
            list_from: crate::protocol::v1::TimeBin::from_u64(0),
        },
    );
    let gated = engine
        .handshake_ingest_gate(&mut empty_ie, cid, &ie_no_notice)
        .expect("g6");
    assert!(gated.is_some());
    assert_eq!(empty_ie.failed(cid), Some(FailedReason::IntroVerifyFailed));
    let bad_inviter_keys = TxPayload::InviterIntro(super::super::super::payload::TxInviterIntro {
        name: DisplayName::try_from("K").expect("dnk"),
        profile_pic: None,
        send_tag_key: TagKey::from_bytes([10; 32]),
        eph_send_tag_key: TagKey::from_bytes([11; 32]),
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1]),
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1]),
        seed_ct: vec![1],
        prefs: OnWirePrefs {
            read_receipts: true,
            online_visible: true,
            send_typing: true,
            disappear_after: None,
            wake: None,
        },
    });
    let mut verify_inv = pinned.clone();
    let gated = engine
        .handshake_ingest_gate(&mut verify_inv, cid, &bad_inviter_keys)
        .expect("g7");
    assert!(gated.is_some());
    assert_eq!(
        verify_inv.failed(cid),
        Some(FailedReason::IntroVerifyFailed)
    );
    let mut wrap_fail = pinned.clone();
    wrap_fail
        .insert_body(
            Tag::from_bytes([0x11; 32]),
            DurableBody {
                conversation_id: cid,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::InviteeIntro(TxInviteeIntro {
                    name: DisplayName::try_from("W").expect("dnw"),
                    profile_pic: None,
                    send_tag_key: TagKey::from_bytes([12; 32]),
                    eph_send_tag_key: TagKey::from_bytes([13; 32]),
                    encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![
                        1;
                        32
                    ]),
                    signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
                    intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(Vec::new()),
                    seed_ct: vec![1; 32],
                    prefs: OnWirePrefs {
                        read_receipts: true,
                        online_visible: true,
                        send_typing: true,
                        disappear_after: None,
                        wake: None,
                    },
                }),
            },
        )
        .expect("tx");
    let extra = engine
        .try_mint_inviter_intro(&mut wrap_fail, &rng, cid)
        .expect("wrapf");
    assert!(extra.is_empty());
    assert_eq!(wrap_fail.failed(cid), Some(FailedReason::IntroVerifyFailed));
    let mut already = pinned.clone();
    already
        .insert_body(
            Tag::from_bytes([0x21; 32]),
            DurableBody {
                conversation_id: cid,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: ok_inviter.clone(),
            },
        )
        .expect("tx");
    assert!(
        engine
            .try_mint_inviter_intro(&mut already, &rng, cid)
            .expect("dupmint")
            .is_empty()
    );
    assert!(already.failed(cid).is_none());
    let intake_pk = pinned
        .party(cid)
        .expect("pinned")
        .intake()
        .expect("intake")
        .public_bytes()
        .to_vec();
    let mut unwrap_mint = pinned.clone();
    unwrap_mint
        .insert_body(
            Tag::from_bytes([0x22; 32]),
            DurableBody {
                conversation_id: cid,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::InviteeIntro(TxInviteeIntro {
                    name: DisplayName::try_from("U").expect("dnu"),
                    profile_pic: None,
                    send_tag_key: TagKey::from_bytes([16; 32]),
                    eph_send_tag_key: TagKey::from_bytes([17; 32]),
                    encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![
                        1;
                        32
                    ]),
                    signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
                    intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(intake_pk),
                    seed_ct: vec![0xee, 0xfd],
                    prefs: OnWirePrefs {
                        read_receipts: true,
                        online_visible: true,
                        send_typing: true,
                        disappear_after: None,
                        wake: None,
                    },
                }),
            },
        )
        .expect("tx");
    assert!(
        engine
            .try_mint_inviter_intro(&mut unwrap_mint, &rng, cid)
            .expect("unwrapmint")
            .is_empty()
    );
    assert_eq!(
        unwrap_mint.failed(cid),
        Some(FailedReason::IntroVerifyFailed)
    );
    assert_eq!(
        unwrap_mint.failed(cid),
        Some(FailedReason::IntroVerifyFailed)
    );
    let mut no_ticket = pinned.clone();
    let _ = no_ticket.drop_conversation(cid);
    assert_eq!(
        engine.conv_secret(&no_ticket, &cid).unwrap_err(),
        EngineError::UnknownIds
    );
    let _ = no_ticket.insert_body(
        Tag::from_bytes([0x33; 32]),
        DurableBody {
            conversation_id: cid,
            hlc: Hlc {
                wall_ms: 0,
                counter: 0,
            },
            payload: TxPayload::InviteeIntro(TxInviteeIntro {
                name: DisplayName::try_from("T").expect("dnt"),
                profile_pic: None,
                send_tag_key: TagKey::from_bytes([14; 32]),
                eph_send_tag_key: TagKey::from_bytes([15; 32]),
                encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
                signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
                intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
                seed_ct: vec![1; 32],
                prefs: OnWirePrefs {
                    read_receipts: true,
                    online_visible: true,
                    send_typing: true,
                    disappear_after: None,
                    wake: None,
                },
            }),
        },
    );
    assert!(
        engine
            .try_mint_inviter_intro(&mut no_ticket, &rng, cid)
            .expect("nt")
            .is_empty()
    );
    pending_inviter
        .insert_body(
            Tag::from_bytes([0x34; 32]),
            DurableBody {
                conversation_id: cid,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::InviteeIntro(TxInviteeIntro {
                    name: DisplayName::try_from("P").expect("dnp"),
                    profile_pic: None,
                    send_tag_key: TagKey::from_bytes([16; 32]),
                    eph_send_tag_key: TagKey::from_bytes([17; 32]),
                    encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![
                        1;
                        32
                    ]),
                    signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
                    intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
                    seed_ct: vec![1; 32],
                    prefs: OnWirePrefs {
                        read_receipts: true,
                        online_visible: true,
                        send_typing: true,
                        disappear_after: None,
                        wake: None,
                    },
                }),
            },
        )
        .expect("tx");
    engine
        .try_mint_inviter_intro(&mut pending_inviter, &rng, cid)
        .expect("pw");
    engine
        .try_mint_inviter_intro(&mut pinned.clone(), &rng, cid)
        .expect("noie");
    engine
        .try_mint_invitee_intro(&mut ticket_recv, &rng, ie_cid)
        .expect("nonotice");
    let mpoll = engine.poll(&mfail.state).expect("mp");
    let again = engine
        .ingest_packet(
            mfail.state,
            &rng,
            mpoll.list[0].channel.clone(),
            mpoll.list[0].tag,
            &bodies[0],
        )
        .expect("other-fail");
    assert!(again.persist().is_empty());
    let cid_j = super::super::super::codec::bstr(engine.suite.b64u(), cid.as_bytes());
    assert_eq!(
        super::super::helpers::parse_failed(
            engine.suite.b64u(),
            &Json::Object(vec![
                ("conversation_id".into(), cid_j.clone()),
                ("reason".into(), Json::String("PolicyNotAccepted".into())),
                ("policy".into(), Json::Number(1)),
            ]),
        )
        .unwrap_err(),
        EngineError::MalformedPersist
    );
    assert_eq!(
        super::super::helpers::parse_failed(
            engine.suite.b64u(),
            &Json::Object(vec![
                ("conversation_id".into(), cid_j),
                ("reason".into(), Json::String("InviteExpired".into())),
                ("expires".into(), Json::String("x".into())),
            ]),
        )
        .unwrap_err(),
        EngineError::MalformedPersist
    );
    engine.lock();
}
