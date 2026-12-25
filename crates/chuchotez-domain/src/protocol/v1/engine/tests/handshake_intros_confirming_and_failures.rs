use super::super::EngineState;
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::{DurableBody, Hlc, TxPayload};
use crate::protocol::v1::{
    Actor, ConversationId, EngineError, IdentityId, Json, Policy, Secret, UnixSeconds,
    UnlockSecret, UserId,
};

use super::support::ack_all;

#[test]
fn handshake_intros_confirming_and_failures() {
    use super::super::super::chain::{fragment_body, join, mk, packed_tx, seal_packet, step};
    use super::super::super::codec::ticket_from_json;
    use super::super::super::payload::{
        ConversationSort, PacketPlain, PacketTxFragLast, Ticket, TxInviteeIntro, TxNotice,
    };
    use super::super::party::InviteePhase;
    use super::super::{
        Conversation, ConversationRef, FailedReason, Handshake, HandshakeInvitee, HandshakeInviter,
    };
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
    assert!(matches!(
        engine.get_conversation(&inviter, uid, iid, cid).expect("q"),
        Conversation::HandshakeDm(Handshake::Inviter(HandshakeInviter::NoticePinned { .. }))
    ));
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
    assert!(matches!(
        engine
            .get_conversation(&minted.state, ie_uid, ie_iid, cid)
            .expect("ir"),
        Conversation::HandshakeDm(Handshake::Invitee(
            HandshakeInvitee::IntroductionMinted { .. }
        ))
    ));
    let intro_writes: Vec<_> = engine
        .poll(&minted.state)
        .expect("ip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let sent = ack_all(&engine, minted.state);
    let sent_gate = sent.clone();
    assert!(matches!(
        engine
            .get_conversation(&sent, ie_uid, ie_iid, cid)
            .expect("is"),
        Conversation::HandshakeDm(Handshake::Invitee(
            HandshakeInvitee::IntroductionSent { .. }
        ))
    ));
    let intro_bodies: Vec<Vec<u8>> = intro_writes.iter().map(|w| w.2.clone()).collect();
    let pinned = inviter.clone();
    let inv_minted = engine
        .ingest_list(
            inviter,
            &rng,
            intro_writes[0].0.clone(),
            intro_writes[0].1,
            &intro_bodies,
        )
        .expect("iing");
    assert!(matches!(
        engine
            .get_conversation(&inv_minted.state, uid, iid, cid)
            .expect("im"),
        Conversation::HandshakeDm(Handshake::Inviter(
            HandshakeInviter::IntroductionMinted { .. }
        ))
    ));
    let inv_intro_writes: Vec<_> = engine
        .poll(&inv_minted.state)
        .expect("iip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let intro_payload = inv_minted
        .state
        .bodies()
        .iter()
        .find(|body| matches!(body.payload, TxPayload::InviterIntro(_)))
        .expect("minted intro")
        .payload
        .clone();
    let inv_conf = ack_all(&engine, inv_minted.state);
    assert!(matches!(
        engine
            .get_conversation(&inv_conf, uid, iid, cid)
            .expect("ic"),
        Conversation::HandshakeDm(Handshake::Inviter(HandshakeInviter::Confirming {
            confirmation_digest: ref d,
            ..
        })) if !d.is_empty()
    ));
    let inv_digest = engine.confirmation_digest(&inv_conf, &ids).expect("invcd");
    let mut swapped = inv_conf.clone();
    swapped.edit_bodies(|txs| {
        for tx in txs.values_mut() {
            match &mut tx.payload {
                TxPayload::InviterIntro(i) => {
                    i.signing_pk = crate::protocol::v1::SigningPublicKey::from_bytes(vec![
                    0xff;
                    i.signing_pk
                        .len()
                ])
                }
                TxPayload::InviteeIntro(i) => {
                    i.signing_pk = crate::protocol::v1::SigningPublicKey::from_bytes(vec![
                    0x00;
                    i.signing_pk
                        .len()
                ])
                }
                _ => {}
            }
        }
    });
    let _ = engine.confirmation_digest(&swapped, &ids).expect("swap");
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
    assert!(matches!(
        engine
            .get_conversation(&ie_conf.state, ie_uid, ie_iid, cid)
            .expect("iec"),
        Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::Confirming {
            confirmation_digest: ref d,
            ..
        })) if d == &inv_digest
    ));
    let ie_ids = ConversationRef {
        user_id: ie_uid,
        identity_id: ie_iid,
        conversation_id: cid,
    };
    let confirmed_ie = engine
        .confirm_established(ie_conf.state.clone(), &rng, ie_ids)
        .expect("ieconf");
    let rows_ie = engine
        .list_conversations(&confirmed_ie.state, ie_uid, ie_iid)
        .expect("ielist");
    assert_eq!(rows_ie.len(), 2);
    let child_ie = rows_ie
        .iter()
        .find_map(|r| match r.conversation {
            Conversation::DirectMessage(_) => Some(r.conversation_id),
            _ => None,
        })
        .expect("iechild");
    assert!(matches!(
        engine
            .get_conversation(&confirmed_ie.state, ie_uid, ie_iid, cid)
            .expect("ieh"),
        Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::Confirming { .. }))
    ));
    assert_eq!(
        engine
            .confirm_established(confirmed_ie.state.clone(), &rng, ie_ids)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let mut child_ids = ie_ids;
    child_ids.conversation_id = child_ie;
    engine
        .delete_conversation(confirmed_ie.state.clone(), child_ids)
        .expect("delchild");
    let rejected = engine
        .reject_established(ie_conf.state.clone(), &rng, ie_ids)
        .expect("rej");
    assert!(matches!(
        engine
            .get_conversation(&rejected.state, ie_uid, ie_iid, cid)
            .expect("rejq"),
        Conversation::HandshakeDm(Handshake::Failed(FailedReason::ConfirmationRejected))
    ));
    let confirmed = engine
        .confirm_established(inv_conf.clone(), &rng, ids)
        .expect("conf");
    assert!(matches!(
        engine
            .get_conversation(&confirmed.state, uid, iid, cid)
            .expect("est"),
        Conversation::HandshakeDm(Handshake::Inviter(HandshakeInviter::Confirming { .. }))
    ));
    let rows = engine
        .list_conversations(&confirmed.state, uid, iid)
        .expect("list");
    assert_eq!(rows.len(), 2);
    let child = rows
        .iter()
        .find_map(|r| match r.conversation {
            Conversation::DirectMessage(_) => Some(r.conversation_id),
            _ => None,
        })
        .expect("child");
    assert_eq!(child, child_ie);
    assert!(matches!(
        engine
            .get_conversation(&confirmed.state, uid, iid, child)
            .expect("chq"),
        Conversation::DirectMessage(_)
    ));
    assert!(confirmed.state.party(child).is_none());
    let mut spawned = confirmed.state.clone();
    engine.spawn_child(&mut spawned, cid).expect("idemp");
    engine
        .delete_conversation(
            spawned,
            ConversationRef {
                user_id: uid,
                identity_id: iid,
                conversation_id: cid,
            },
        )
        .expect("delhs");
    assert_eq!(
        engine
            .confirm_established(confirmed.state.clone(), &rng, ids)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let mut fold_c = confirmed.state.clone();
    fold_c.cover_last_acks();
    let snap_c = engine.fold(fold_c).expect("cfold");
    let restored_c = engine.apply_folded(&snap_c.snapshot).expect("caf");
    assert!(matches!(
        engine
            .get_conversation(&restored_c, uid, iid, child)
            .expect("chf"),
        Conversation::DirectMessage(_)
    ));
    let mut no_map = confirmed.state.clone();
    no_map.cover_last_acks();
    let _ = engine.fold(no_map).expect("nfold");
    let persist = confirmed.persist()[0].clone();
    let applied = engine.apply(inv_conf.clone(), &persist).expect("applyc");
    assert!(applied.established_secret(child).is_some());
    let _ = engine.apply(applied, &persist).expect("applyc2");
    let mut missing = inv_conf.clone();
    missing.retain_bodies(|_, body| {
        !matches!(
            body.payload,
            TxPayload::InviterIntro(_) | TxPayload::InviteeIntro(_)
        )
    });
    assert_eq!(
        engine.confirm_established(missing, &rng, ids).unwrap_err(),
        EngineError::MalformedPayload
    );
    let expired = engine.tick(inv_conf.clone(), 1_900_000_000).expect("exp");
    assert!(matches!(
        engine
            .get_conversation(&expired.state, uid, iid, cid)
            .expect("exq"),
        Conversation::HandshakeDm(Handshake::Failed(FailedReason::InviteExpired { .. }))
    ));
    assert_eq!(
        engine
            .confirm_established(expired.state.clone(), &rng, ids)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let epoll = engine.poll(&expired.state).expect("ep");
    assert_eq!(
        engine
            .ingest_packet(
                expired.state,
                &rng,
                epoll.list[0].channel.clone(),
                epoll.list[0].tag,
                &bodies[0]
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );

    let delayed = engine.tick(EngineState::new(), 1_700_000_000).expect("dt");
    let (du, duid) = engine.create_user(delayed.state, &rng).expect("du");
    let (di, diid) = engine
        .create_identity(du.state, &rng, duid, Policy::Classic)
        .expect("di");
    let (drecv, _dcid) = engine
        .receive_ticket(di.state, &rng, duid, diid, &ticket_s)
        .expect("drecv");
    let blocked = engine.poll(&drecv.state).expect("blk");
    assert!(blocked.blocked.iter().any(|b| b.identity_id == diid));
    let got_notice = engine
        .ingest_list(drecv.state, &rng, ch.clone(), tag, &bodies)
        .expect("dn");
    assert!(matches!(
        engine
            .get_conversation(&got_notice.state, duid, diid, cid)
            .expect("dnr"),
        Conversation::HandshakeDm(Handshake::Invitee(HandshakeInvitee::InviteReceived { .. }))
    ));
    let invitee_notice = got_notice.state.clone();
    let named_ie = engine
        .set_display_name(got_notice.state, &rng, duid, diid, "Cyd")
        .expect("setn");
    assert!(matches!(
        engine
            .get_conversation(&named_ie.state, duid, diid, cid)
            .expect("dnm"),
        Conversation::HandshakeDm(Handshake::Invitee(
            HandshakeInvitee::IntroductionMinted { .. }
        ))
    ));

    let mismatch_tick = engine.tick(EngineState::new(), 1_700_000_000).expect("mt");
    let (mu, muid) = engine.create_user(mismatch_tick.state, &rng).expect("mu");
    let (mi, miid) = engine
        .create_identity(mu.state, &rng, muid, Policy::Hybrid)
        .expect("mi");
    let mn = engine
        .set_display_name(mi.state, &rng, muid, miid, "Eve")
        .expect("mn");
    let (mrecv, mcid) = engine
        .receive_ticket(mn.state, &rng, muid, miid, &ticket_s)
        .expect("mrecv");
    let mut policy_mint = mrecv.state.clone();
    let mfail = engine
        .ingest_list(mrecv.state, &rng, ch.clone(), tag, &bodies)
        .expect("ming");
    assert!(matches!(
        engine
            .get_conversation(&mfail.state, muid, miid, cid)
            .expect("mfq"),
        Conversation::HandshakeDm(Handshake::Failed(FailedReason::PolicyNotAccepted { .. }))
    ));

    for reason in [
        super::super::party::HandshakeFailure::PolicyNotAccepted {
            policy: Policy::Hybrid,
        },
        super::super::party::HandshakeFailure::InviteExpired {
            expires: UnixSeconds::from_u64(3),
        },
        super::super::party::HandshakeFailure::NoticeUnlockFailed,
        super::super::party::HandshakeFailure::NoticeConflict,
        super::super::party::HandshakeFailure::IntroUnlockFailed,
        super::super::party::HandshakeFailure::IntroVerifyFailed,
        super::super::party::HandshakeFailure::DuplicateIntro,
        super::super::party::HandshakeFailure::ConfirmationRejected,
        super::super::party::HandshakeFailure::Equivocation,
    ] {
        let mut folded_fail = pinned.clone();
        folded_fail.fail(cid, reason);
        folded_fail.cover_last_acks();
        let snap = engine.fold(folded_fail.clone()).expect("ff");
        let restored = engine.apply_folded(&snap.snapshot).expect("afr");
        assert_eq!(restored.failed(cid), Some(reason.into()));
    }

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
    let other_notice = TxPayload::Notice(TxNotice {
        policy: Policy::Classic,
        intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![0; 32]),
        persistents: ticket.persistents.clone(),
        ephemerals: Vec::new(),
        expires: UnixSeconds::from_u64(1_800_000_001),
    });
    let stored_notice = TxPayload::Notice(TxNotice {
        policy: Policy::Classic,
        intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![0; 32]),
        persistents: ticket.persistents.clone(),
        ephemerals: Vec::new(),
        expires: UnixSeconds::from_u64(1_800_000_000),
    });
    policy_mint
        .insert_body(
            Tag::from_bytes([0x22; 32]),
            DurableBody {
                conversation_id: mcid,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: stored_notice.clone(),
            },
        )
        .expect("tx");
    engine
        .handshake_ingest_gate(&mut policy_mint, mcid, &stored_notice)
        .expect("pm");
    assert_eq!(
        policy_mint.failed(mcid),
        Some(FailedReason::PolicyNotAccepted {
            policy: Policy::Classic
        })
    );
    let mut clash_state = named_ie.state.clone();
    let gated = engine
        .handshake_ingest_gate(&mut clash_state, cid, &other_notice)
        .expect("gate");
    assert!(gated.is_some());
    assert_eq!(clash_state.failed(cid), Some(FailedReason::NoticeConflict));
    let bad_intro = TxPayload::InviteeIntro(TxInviteeIntro {
        name: DisplayName::try_from("X").expect("dn"),
        profile_pic: None,
        send_tag_key: TagKey::from_bytes([1; 32]),
        eph_send_tag_key: TagKey::from_bytes([2; 32]),
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1]),
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![2]),
        intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![3]),
        seed_ct: vec![4],
        prefs: OnWirePrefs {
            read_receipts: true,
            online_visible: true,
            send_typing: true,
            disappear_after: None,
            wake: None,
        },
    });
    let mut verify_state = pinned.clone();
    let gated = engine
        .handshake_ingest_gate(&mut verify_state, cid, &bad_intro)
        .expect("g2");
    assert!(gated.is_some());
    assert_eq!(
        verify_state.failed(cid),
        Some(FailedReason::IntroVerifyFailed)
    );
    let mut unwrap_ct = vec![0u8; 32];
    unwrap_ct[0] = 0xee;
    unwrap_ct[1] = 0xfd;
    let unwrap_fail = TxPayload::InviteeIntro(TxInviteeIntro {
        name: DisplayName::try_from("X").expect("dnu"),
        profile_pic: None,
        send_tag_key: TagKey::from_bytes([1; 32]),
        eph_send_tag_key: TagKey::from_bytes([2; 32]),
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
        intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
        seed_ct: unwrap_ct.clone(),
        prefs: OnWirePrefs {
            read_receipts: true,
            online_visible: true,
            send_typing: true,
            disappear_after: None,
            wake: None,
        },
    });
    let mut unwrap_state = pinned.clone();
    let gated = engine
        .handshake_ingest_gate(&mut unwrap_state, cid, &unwrap_fail)
        .expect("gu");
    assert!(gated.is_some());
    assert_eq!(
        unwrap_state.failed(cid),
        Some(FailedReason::IntroVerifyFailed)
    );
    unwrap_ct[1] = 0xfe;
    let short_shared = TxPayload::InviteeIntro(TxInviteeIntro {
        name: DisplayName::try_from("X").expect("dns"),
        profile_pic: None,
        send_tag_key: TagKey::from_bytes([1; 32]),
        eph_send_tag_key: TagKey::from_bytes([2; 32]),
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
        intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
        seed_ct: unwrap_ct.clone(),
        prefs: OnWirePrefs {
            read_receipts: true,
            online_visible: true,
            send_typing: true,
            disappear_after: None,
            wake: None,
        },
    });
    let mut short_state = pinned.clone();
    let gated = engine
        .handshake_ingest_gate(&mut short_state, cid, &short_shared)
        .expect("gs");
    assert!(gated.is_some());
    assert_eq!(
        short_state.failed(cid),
        Some(FailedReason::IntroVerifyFailed)
    );
    unwrap_ct[1] = 0xfd;
    let inviter_unwrap = TxPayload::InviterIntro(super::super::super::payload::TxInviterIntro {
        name: DisplayName::try_from("Y").expect("dnv"),
        profile_pic: None,
        send_tag_key: TagKey::from_bytes([3; 32]),
        eph_send_tag_key: TagKey::from_bytes([4; 32]),
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
        seed_ct: unwrap_ct,
        prefs: OnWirePrefs {
            read_receipts: true,
            online_visible: true,
            send_typing: true,
            disappear_after: None,
            wake: None,
        },
    });
    let mut ie_unwrap = sent_gate.clone();
    let gated = engine
        .handshake_ingest_gate(&mut ie_unwrap, cid, &inviter_unwrap)
        .expect("giv");
    assert!(gated.is_some());
    assert_eq!(ie_unwrap.failed(cid), Some(FailedReason::IntroVerifyFailed));
    let ok_invitee = TxPayload::InviteeIntro(TxInviteeIntro {
        name: DisplayName::try_from("X").expect("dnx"),
        profile_pic: None,
        send_tag_key: TagKey::from_bytes([1; 32]),
        eph_send_tag_key: TagKey::from_bytes([2; 32]),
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
    let mut no_sk_inv = pinned.clone();
    let gated = engine
        .handshake_ingest_gate(&mut no_sk_inv, cid, &ok_invitee)
        .expect("nski");
    assert!(gated.is_none());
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
    let mut failed_inv = pinned.clone();
    failed_inv.fail(cid, super::super::party::HandshakeFailure::NoticeConflict);
    let gated = engine
        .handshake_ingest_gate(&mut failed_inv, cid, &ok_invitee)
        .expect("nosk");
    assert!(gated.is_none());
    let mut bare_ie = invitee_notice.clone();
    let gated = engine
        .handshake_ingest_gate(&mut bare_ie, cid, &ok_inviter)
        .expect("bare");
    assert!(gated.is_some());
    assert_eq!(bare_ie.failed(cid), Some(FailedReason::IntroVerifyFailed));
    let mut confirming = sent_gate.clone();
    {
        let mut party = confirming.party_mut(cid).expect("sent");
        assert!(
            party
                .invitee_mut()
                .expect("phase")
                .confirm_peer(Secret::from_bytes([7; 32]))
        );
    }
    let gated = engine
        .handshake_ingest_gate(&mut confirming, cid, &intro_payload)
        .expect("late");
    assert!(gated.is_some());
    assert_eq!(
        confirming.failed(cid),
        Some(FailedReason::IntroVerifyFailed)
    );
    let mut no_sk_ie = sent_gate;
    let gated = engine
        .handshake_ingest_gate(&mut no_sk_ie, cid, &ok_inviter)
        .expect("nskie");
    assert!(gated.is_none());
    let mut role_ie = invitee_notice;
    let gated = engine
        .handshake_ingest_gate(&mut role_ie, cid, &ok_invitee)
        .expect("roleie");
    assert!(gated.is_none());
    let mut role_inv = pinned.clone();
    let gated = engine
        .handshake_ingest_gate(&mut role_inv, cid, &ok_inviter)
        .expect("roleinv");
    assert!(gated.is_none());
    let mut dup_state = named_ie.state.clone();
    let gated = engine
        .handshake_ingest_gate(&mut dup_state, cid, &bad_intro)
        .expect("g3");
    assert!(gated.is_some());
    assert_eq!(dup_state.failed(cid), Some(FailedReason::DuplicateIntro));
    let no_notice = TxPayload::InviterIntro(super::super::super::payload::TxInviterIntro {
        name: DisplayName::try_from("Y").expect("dn2"),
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
    let mut empty_ticket = engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("et")
        .state;
    empty_ticket.put_dm_invitee(
        UserId::from_bytes([0; 32]),
        IdentityId::from_bytes([0; 32]),
        cid,
        InviteePhase::TicketReceived {
            ticket: ticket.clone(),
            list_from: crate::protocol::v1::TimeBin::from_u64(0),
        },
    );
    let gated = engine
        .handshake_ingest_gate(&mut empty_ticket, cid, &no_notice)
        .expect("g4");
    assert!(gated.is_some());
    assert_eq!(
        empty_ticket.failed(cid),
        Some(FailedReason::IntroVerifyFailed)
    );
    let mut unlock_inviter = pinned.clone();
    super::super::helpers::store_unlock_failed(&mut unlock_inviter, cid);
    assert_eq!(
        unlock_inviter.failed(cid),
        Some(FailedReason::IntroUnlockFailed)
    );
    super::super::helpers::store_unlock_failed(&mut unlock_inviter, cid);
    let mut unlock_invitee = EngineState::new();
    unlock_invitee.put_dm_invitee(
        UserId::from_bytes([0; 32]),
        IdentityId::from_bytes([0; 32]),
        cid,
        InviteePhase::TicketReceived {
            ticket: ticket.clone(),
            list_from: crate::protocol::v1::TimeBin::from_u64(0),
        },
    );
    super::super::helpers::store_unlock_failed(&mut unlock_invitee, cid);
    assert_eq!(
        unlock_invitee.failed(cid),
        Some(FailedReason::NoticeUnlockFailed)
    );
    let mut both_intros = ie_conf.state.clone();
    let gated = engine
        .handshake_ingest_gate(&mut both_intros, cid, &no_notice)
        .expect("g5");
    assert!(gated.is_some());
    assert_eq!(both_intros.failed(cid), Some(FailedReason::DuplicateIntro));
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
    let mut rk = EngineState::new();
    rk.put_dm_inviter(
        UserId::from_bytes([0; 32]),
        IdentityId::from_bytes([0; 32]),
        ConversationId::from_bytes([1; 32]),
        super::super::party::InviterPhase::Failed {
            ticket: Ticket {
                secret: Secret::from_bytes([0; 32]),
                persistents: Vec::new(),
                expires: UnixSeconds::from_u64(0),
            },
            list_from: crate::protocol::v1::TimeBin::from_u64(0),
            reason: super::super::party::HandshakeFailure::NoticeUnlockFailed,
        },
    );
    rk.put_skipped(
        ConversationId::from_bytes([1; 32]),
        Actor::handshake(),
        super::super::super::chain::CachedMk {
            mk: super::super::super::chain::MessageKey::from_bytes([2; 32]),
            expires_at: UnixSeconds::from_u64(9),
            tx_id: None,
        },
    );
    rk.frags.insert(
        Tag::from_bytes([4; 32]),
        super::super::state::FragSet {
            conversation_id: ConversationId::from_bytes([9; 32]),
            parts: Default::default(),
            last_i: None,
        },
    );
    let dummy = super::super::super::chain::SendChain {
        root: super::super::super::chain::ChainRoot::from_bytes([0; 32]),
        c: super::super::super::chain::ChainKey::from_bytes([0; 32]),
        epoch: crate::protocol::v1::PacketEpoch::from_u64(0),
        packet_seq: crate::protocol::v1::PacketSeq::from_u64(0),
    };
    rk.put_send_chain(
        ConversationId::from_bytes([1; 32]),
        Actor::handshake(),
        dummy.clone(),
    );
    rk.put_recv_chain(
        ConversationId::from_bytes([1; 32]),
        Actor::handshake(),
        dummy,
    );
    rk.put_last_ack(
        ConversationId::from_bytes([1; 32]),
        Actor::signing(vec![1]),
        std::collections::BTreeSet::new(),
    );
    super::super::helpers::rekey_conversation(
        &mut rk,
        ConversationId::from_bytes([1; 32]),
        ConversationId::from_bytes([2; 32]),
    );
    assert_eq!(
        rk.failed(ConversationId::from_bytes([2; 32])),
        Some(FailedReason::NoticeUnlockFailed)
    );
    assert!(rk.is_inviter(ConversationId::from_bytes([2; 32])));
    let parent = ConversationId::from_bytes([8; 32]);
    let child_rk = ConversationId::from_bytes([9; 32]);
    rk.put_dm_inviter(
        UserId::from_bytes([0; 32]),
        IdentityId::from_bytes([0; 32]),
        parent,
        super::super::party::InviterPhase::InviteCreated {
            ticket: ticket.clone(),
            intake: crate::protocol::v1::KeyPair::from_parts(vec![1; 32], vec![2; 32]),
            list_from: crate::protocol::v1::TimeBin::from_u64(0),
        },
    );
    rk.put_dm(
        UserId::from_bytes([0; 32]),
        IdentityId::from_bytes([0; 32]),
        child_rk,
        super::super::state::IdentityNode::direct(Secret::from_bytes([7; 32]), parent),
    );
    super::super::helpers::rekey_conversation(
        &mut rk,
        child_rk,
        ConversationId::from_bytes([10; 32]),
    );
    super::super::helpers::rekey_conversation(
        &mut rk,
        parent,
        ConversationId::from_bytes([11; 32]),
    );
    engine
        .handshake_ingest_gate(&mut pinned.clone(), cid, &TxPayload::Confirm)
        .expect("g8");
    engine
        .try_mint_inviter_intro(&mut inv_conf.clone(), &rng, cid)
        .expect("hasintro");
    let secret = ticket.secret;
    let mut chain = named_ie
        .state
        .chains(cid)
        .and_then(|c| c.recv.get(&Actor::handshake()).cloned())
        .expect("rc");
    let clash_body = DurableBody {
        conversation_id: cid,
        hlc: Hlc {
            wall_ms: 0,
            counter: 0,
        },
        payload: other_notice,
    };
    let packed_clash = packed_tx(&engine.suite, &clash_body);
    let pkts = fragment_body(
        &engine.suite,
        &packed_clash,
        Tag::from_bytes([0x44; 32]),
        Tag::from_bytes([0; 32]),
        chain.packet_seq.as_u64(),
        &[],
    )
    .expect("fr");
    let mut clash_ing = named_ie.state.clone();
    for pkt in pkts {
        let sealed =
            seal_packet(&engine.suite, &rng, &mk(engine.suite.hmac(), &chain), &pkt).expect("sl");
        clash_ing = engine
            .ingest_packet(clash_ing, &rng, ch.clone(), tag, &sealed)
            .expect("cling")
            .state;
        chain = step(engine.suite.hmac(), &chain);
    }
    assert_eq!(clash_ing.failed(cid), Some(FailedReason::NoticeConflict));
    let codec_chain = join(
        engine.suite.hmac(),
        &secret,
        ConversationSort::HandshakeDm,
        &[],
    )
    .expect("jnc");
    let b_codec = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &codec_chain),
        &PacketPlain::TxFragLast(PacketTxFragLast {
            actor_id: Vec::new(),
            packet_seq: 0,
            tx_id: Tag::from_bytes([0x55; 32]),
            frag_i: 0,
            frag: vec![0xfe, 0xfd, 1],
            set_xor: Tag::from_bytes([0; 32]),
        }),
    )
    .expect("scodec");
    let (recv_codec, _) = engine
        .receive_ticket(
            engine
                .tick(EngineState::new(), 1_700_000_000)
                .expect("tco")
                .state,
            &rng,
            uid,
            iid,
            &ticket_s,
        )
        .expect("rco");
    engine
        .ingest_packet(recv_codec.state, &rng, ch, tag, &b_codec)
        .expect("ico");
    engine.lock();
}
