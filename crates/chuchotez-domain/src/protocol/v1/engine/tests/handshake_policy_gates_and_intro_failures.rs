use super::super::EngineState;
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::{DurableBody, Hlc, TxPayload};
use crate::protocol::v1::{IdentityId, Policy, Secret, UnixSeconds, UnlockSecret, UserId};

use super::support::ack_all;

#[test]
fn handshake_policy_gates_and_intro_failures() {
    use super::super::super::codec::ticket_from_json;
    use super::super::super::payload::{TxInviteeIntro, TxNotice};
    use super::super::party::InviteePhase;
    use super::super::{Conversation, ConversationRef, FailedReason, Handshake};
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
    let _pending_inviter = invited.state.clone();
    let inviter = ack_all(&engine, invited.state);
    let ie_tick = engine.tick(EngineState::new(), 1_700_000_000).expect("it");
    let (ie_user, ie_uid) = engine.create_user(ie_tick.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let (received, _ie_cid) = engine
        .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket_s)
        .expect("recv");
    let _ticket_recv = received.state.clone();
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
    let sent_gate = sent.clone();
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
    let _inv_digest = engine.confirmation_digest(&inv_conf, &ids).expect("invcd");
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
    let child_ie = rows_ie
        .iter()
        .find_map(|r| match r.conversation {
            Conversation::DirectMessage(_) => Some(r.conversation_id),
            _ => None,
        })
        .expect("iechild");
    let mut child_ids = ie_ids;
    child_ids.conversation_id = child_ie;
    engine
        .delete_conversation(confirmed_ie.state.clone(), &rng, child_ids)
        .expect("delchild");
    let _rejected = engine
        .reject_established(ie_conf.state.clone(), &rng, ie_ids)
        .expect("rej");
    let confirmed = engine
        .confirm_established(inv_conf.clone(), &rng, ids)
        .expect("conf");
    let rows = engine
        .list_conversations(&confirmed.state, uid, iid)
        .expect("list");
    let _child = rows
        .iter()
        .find_map(|r| match r.conversation {
            Conversation::DirectMessage(_) => Some(r.conversation_id),
            _ => None,
        })
        .expect("child");
    let mut spawned = confirmed.state.clone();
    engine.spawn_child(&mut spawned, cid).expect("idemp");
    engine
        .delete_conversation(
            spawned,
            &rng,
            ConversationRef {
                user_id: uid,
                identity_id: iid,
                conversation_id: cid,
            },
        )
        .expect("delhs");
    let mut fold_c = confirmed.state.clone();
    fold_c.cover_last_acks();
    let snap_c = engine.fold(fold_c).expect("cfold");
    let _restored_c = engine.apply_folded(&snap_c.snapshot).expect("caf");
    let mut no_map = confirmed.state.clone();
    no_map.cover_last_acks();
    let _ = engine.fold(no_map).expect("nfold");
    let persist = confirmed.persist()[0].clone();
    let applied = engine.apply(inv_conf.clone(), &persist).expect("applyc");
    let _ = engine.apply(applied, &persist).expect("applyc2");
    let mut missing = inv_conf.clone();
    missing.retain_bodies(|_, body| {
        !matches!(
            body.payload,
            TxPayload::InviterIntro(_) | TxPayload::InviteeIntro(_)
        )
    });
    let expired = engine.tick(inv_conf.clone(), 1_900_000_000).expect("exp");
    let _epoll = engine.poll(&expired.state).expect("ep");

    let delayed = engine.tick(EngineState::new(), 1_700_000_000).expect("dt");
    let (du, duid) = engine.create_user(delayed.state, &rng).expect("du");
    let (di, diid) = engine
        .create_identity(du.state, &rng, duid, Policy::Classic)
        .expect("di");
    let (drecv, _dcid) = engine
        .receive_ticket(di.state, &rng, duid, diid, &ticket_s)
        .expect("drecv");
    let _blocked = engine.poll(&drecv.state).expect("blk");
    let got_notice = engine
        .ingest_list(drecv.state, &rng, ch.clone(), tag, &bodies)
        .expect("dn");
    let invitee_notice = got_notice.state.clone();
    let named_ie = engine
        .set_display_name(got_notice.state, &rng, duid, diid, "Cyd")
        .expect("setn");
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
    engine.lock();
}
