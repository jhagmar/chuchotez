use super::super::EngineState;

#[test]
fn fold_tree_handshake_json_parse_errors() {
    use super::super::party::{HandshakeFailure, InviteePhase, InviterPhase};
    use super::super::{Engine, FOLD_VERSION};
    use crate::protocol::v1::fixtures::{CounterRng, test_engine};
    use crate::protocol::v1::{
        AeadNonce, ConversationId, EngineError, IdentityId, Json, KeyPair, Policy, Secret, Tag,
        TimeBin, UnixSeconds, UnlockSecret, UserId,
    };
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
    let ticked = engine
        .tick(wrapped.state, 1_700_000_000)
        .expect("tick")
        .state;
    let (user_state, uid) = engine.create_user(ticked, &rng).expect("user");
    let (id_state, iid) = engine
        .create_identity(user_state.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(id_state.state, &rng, uid, iid, "Ada")
        .expect("name");
    let mut webp = vec![0u8; 12];
    webp[0..4].copy_from_slice(b"RIFF");
    webp[8..12].copy_from_slice(b"WEBP");
    let pictured = engine
        .set_profile_pic(named.state, &rng, uid, iid, Some(&webp))
        .expect("pic");
    let snap = engine.fold(pictured.state.clone()).expect("foldpic");
    engine.apply_folded(&snap.snapshot).expect("picback");
    let uid0 = UserId::from_bytes([9; 32]);
    let iid0 = IdentityId::from_bytes([8; 32]);
    let cid = ConversationId::from_bytes([7; 32]);
    let ticket = crate::protocol::v1::payload::Ticket {
        secret: Secret::from_bytes([4; 32]),
        persistents: vec![crate::protocol::v1::DurableChannel::new(
            crate::protocol::v1::Kind::try_from("nostr").expect("k"),
            crate::protocol::v1::Address::try_from("wss://relay.example").expect("a"),
        )],
        expires: UnixSeconds::from_u64(9),
    };
    let intake = KeyPair::from_parts(vec![1; 32], vec![2; 32]);
    let list_from = TimeBin::from_u64(3);
    let shared_a = Secret::from_bytes([5; 32]);
    let shared_b = Secret::from_bytes([6; 32]);
    let inviter_phases = [
        InviterPhase::InviteCreated {
            ticket: ticket.clone(),
            intake: intake.clone(),
            list_from,
        },
        InviterPhase::NoticePinned {
            ticket: ticket.clone(),
            intake: intake.clone(),
            list_from,
        },
        InviterPhase::IntroductionMinted {
            ticket: ticket.clone(),
            intake: intake.clone(),
            shared_inviter: shared_a,
            shared_invitee: shared_b,
            list_from,
        },
        InviterPhase::Confirming {
            ticket: ticket.clone(),
            intake: intake.clone(),
            shared_inviter: shared_a,
            shared_invitee: shared_b,
            list_from,
        },
        InviterPhase::Failed {
            ticket: ticket.clone(),
            list_from,
            reason: HandshakeFailure::NoticeConflict,
        },
    ];
    for phase in inviter_phases {
        let mut state = EngineState::new();
        state.device.keys = pictured.state.device.keys.clone();
        state.put_dm_inviter(uid0, iid0, cid, phase);
        let _ = state.intake_secret(cid);
        let folded = engine.fold(state).expect("finv");
        let back = engine.apply_folded(&folded.snapshot).expect("ainv");
        if let Some(p) = back.party(cid) {
            let _ = p.shared_inviter();
            let _ = p.shared_invitee();
            let _ = p.intake();
        }
        let _ = engine.get_conversation(&back, uid0, iid0, cid);
    }
    let invitee_phases = [
        InviteePhase::TicketReceived {
            ticket: ticket.clone(),
            list_from,
        },
        InviteePhase::InviteReceived {
            ticket: ticket.clone(),
            list_from,
            policy: Policy::Classic,
        },
        InviteePhase::IntroductionMinted {
            ticket: ticket.clone(),
            list_from,
            policy: Policy::Hybrid,
            intake: intake.clone(),
            shared_inviter: shared_a,
        },
        InviteePhase::IntroductionSent {
            ticket: ticket.clone(),
            list_from,
            policy: Policy::PostQuantum,
            intake: intake.clone(),
            shared_inviter: shared_a,
        },
        InviteePhase::Confirming {
            ticket: ticket.clone(),
            list_from,
            policy: Policy::Classic,
            intake: intake.clone(),
            shared_inviter: shared_a,
            shared_invitee: shared_b,
        },
        InviteePhase::Failed {
            ticket: ticket.clone(),
            list_from,
            reason: HandshakeFailure::InviteExpired {
                expires: UnixSeconds::from_u64(4),
            },
        },
    ];
    for phase in invitee_phases {
        let mut state = EngineState::new();
        state.device.keys = pictured.state.device.keys.clone();
        state.put_dm_invitee(uid0, iid0, cid, phase);
        let _ = state.intake_secret(cid);
        let folded = engine.fold(state).expect("fie");
        let back = engine.apply_folded(&folded.snapshot).expect("aie");
        if let Some(p) = back.party(cid) {
            let _ = p.shared_inviter();
            let _ = p.shared_invitee();
            let _ = p.intake();
        }
        let _ = engine.get_conversation(&back, uid0, iid0, cid);
    }
    let mut mismatch = pictured.state.clone();
    mismatch.put_dm_invitee(
        uid,
        iid,
        cid,
        InviteePhase::InviteReceived {
            ticket: ticket.clone(),
            list_from,
            policy: Policy::Hybrid,
        },
    );
    mismatch
        .insert_body(
            Tag::from_bytes([0x71; 32]),
            crate::protocol::v1::payload::DurableBody {
                conversation_id: cid,
                hlc: crate::protocol::v1::payload::Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: crate::protocol::v1::payload::TxPayload::Notice(
                    crate::protocol::v1::payload::TxNotice {
                        policy: Policy::Hybrid,
                        intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![
                            0;
                            32
                        ]),
                        persistents: ticket.persistents.clone(),
                        ephemerals: Vec::new(),
                        expires: UnixSeconds::from_u64(9),
                    },
                ),
            },
        )
        .expect("tx");
    let mut duplicate = mismatch.clone();
    duplicate
        .insert_body(
            Tag::from_bytes([0x72; 32]),
            crate::protocol::v1::payload::DurableBody {
                conversation_id: cid,
                hlc: crate::protocol::v1::payload::Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: crate::protocol::v1::payload::TxPayload::InviteeIntro(
                    crate::protocol::v1::payload::TxInviteeIntro {
                        name: crate::protocol::v1::DisplayName::try_from("A").expect("a"),
                        profile_pic: None,
                        send_tag_key: crate::protocol::v1::TagKey::from_bytes([1; 32]),
                        eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([2; 32]),
                        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![
                            1;
                            32
                        ]),
                        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 32]),
                        intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![
                            1;
                            32
                        ]),
                        seed_ct: vec![1; 32],
                        prefs: crate::protocol::v1::OnWirePrefs {
                            read_receipts: true,
                            online_visible: true,
                            send_typing: true,
                            disappear_after: None,
                            wake: None,
                        },
                    },
                ),
            },
        )
        .expect("tx");
    engine
        .try_mint_invitee_intro(&mut mismatch, &rng, cid)
        .expect("mm");
    let mut wrap_fail = pictured.state.clone();
    wrap_fail.put_dm_inviter(
        uid,
        iid,
        cid,
        InviterPhase::NoticePinned {
            ticket: ticket.clone(),
            intake: intake.clone(),
            list_from,
        },
    );
    wrap_fail
        .insert_body(
            Tag::from_bytes([0x73; 32]),
            crate::protocol::v1::payload::DurableBody {
                conversation_id: cid,
                hlc: crate::protocol::v1::payload::Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: crate::protocol::v1::payload::TxPayload::Notice(
                    crate::protocol::v1::payload::TxNotice {
                        policy: Policy::Classic,
                        intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![
                            0;
                            32
                        ]),
                        persistents: ticket.persistents.clone(),
                        ephemerals: Vec::new(),
                        expires: UnixSeconds::from_u64(9),
                    },
                ),
            },
        )
        .expect("tx");
    wrap_fail
        .insert_body(
            Tag::from_bytes([0x74; 32]),
            crate::protocol::v1::payload::DurableBody {
                conversation_id: cid,
                hlc: crate::protocol::v1::payload::Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: crate::protocol::v1::payload::TxPayload::InviteeIntro(
                    crate::protocol::v1::payload::TxInviteeIntro {
                        name: crate::protocol::v1::DisplayName::try_from("B").expect("b"),
                        profile_pic: None,
                        send_tag_key: crate::protocol::v1::TagKey::from_bytes([3; 32]),
                        eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([4; 32]),
                        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![
                            1;
                            8
                        ]),
                        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1; 8]),
                        intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 8]),
                        seed_ct: vec![1; 8],
                        prefs: crate::protocol::v1::OnWirePrefs {
                            read_receipts: true,
                            online_visible: true,
                            send_typing: true,
                            disappear_after: None,
                            wake: None,
                        },
                    },
                ),
            },
        )
        .expect("tx");
    let mut sync_state = EngineState::new();
    sync_state.put_sync_inviter(
        cid,
        InviterPhase::NoticePinned {
            ticket: ticket.clone(),
            intake: intake.clone(),
            list_from,
        },
    );
    sync_state.put_sync(
        ConversationId::from_bytes([3; 32]),
        super::super::state::DeviceNode::sync(
            Secret::from_bytes([1; 32]),
            cid,
            crate::protocol::v1::DeviceId::from_bytes([0; 32]),
        ),
    );
    sync_state.device.name = Some(crate::protocol::v1::DisplayName::try_from("phone").expect("dn"));
    sync_state.device.keys = Some(super::super::state::DeviceKeys {
        id: crate::protocol::v1::DeviceId::from_bytes([8; 32]),
        enc: intake.clone(),
        sign: crate::protocol::v1::SigningKeyPair::from_parts(vec![3; 32], vec![4; 32]),
    });
    let folded = engine.fold(sync_state).expect("fsync");
    let _back = engine.apply_folded(&folded.snapshot).expect("async");
    let (sync_ok, _) = engine
        .create_sync_invite(
            pictured.state,
            &rng,
            Policy::Classic,
            1_900_000_000,
            "phone",
            None,
        )
        .expect("s1");
    engine
        .create_sync_invite(
            sync_ok.state,
            &rng,
            Policy::Classic,
            1_900_000_000,
            "phone",
            None,
        )
        .expect("s2");
    fn seal(engine: &Engine, json: Json, ver: u32) -> Vec<u8> {
        use crate::protocol::v1::AEAD_NONCE_LEN;
        let sealer = crate::protocol::v1::DeviceId::from_bytes([0; 32]);
        let key = engine
            .vault_key(b"chuchotez/1/fold", sealer)
            .expect("fold key");
        let canonical = engine.suite.canonical_json().encode(&json);
        let packed = engine.suite.compress().compress(&canonical);
        let mut nonce_bytes = [0u8; AEAD_NONCE_LEN];
        nonce_bytes[..4].copy_from_slice(&ver.to_be_bytes());
        let ct = engine
            .suite
            .aead()
            .seal(&key, &AeadNonce::from_bytes(nonce_bytes), b"", &packed);
        let mut snapshot = Vec::with_capacity(32 + AEAD_NONCE_LEN + ct.len());
        snapshot.extend_from_slice(sealer.as_bytes());
        snapshot.extend_from_slice(&nonce_bytes);
        snapshot.extend_from_slice(&ct);
        snapshot
    }
    let bad = [
        Json::Object(vec![
            ("next_seq".into(), Json::Number(1)),
            ("type".into(), Json::String("v1-engine-snapshot".into())),
            ("users".into(), Json::Number(1)),
        ]),
        Json::Object(vec![
            ("next_seq".into(), Json::Number(1)),
            ("type".into(), Json::String("v1-engine-snapshot".into())),
            ("users".into(), Json::Array(vec![Json::Number(1)])),
        ]),
        Json::Object(vec![
            ("next_seq".into(), Json::Number(1)),
            ("type".into(), Json::String("v1-engine-snapshot".into())),
            ("device".into(), Json::Array(Vec::new())),
        ]),
        Json::Object(vec![
            ("next_seq".into(), Json::Number(1)),
            ("type".into(), Json::String("v1-engine-snapshot".into())),
            (
                "device".into(),
                Json::Object(vec![
                    ("name".into(), Json::Number(1)),
                    ("keys".into(), Json::Null),
                    ("conversations".into(), Json::Array(Vec::new())),
                ]),
            ),
        ]),
    ];
    for json in bad {
        assert_eq!(
            engine
                .apply_folded(&seal(&engine, json, FOLD_VERSION))
                .unwrap_err(),
            EngineError::MalformedPersist
        );
    }
    let z = super::super::super::codec::bstr(engine.suite.b64u(), &[0u8; 32]);
    for reason in [
        "NoticeUnlockFailed",
        "NoticeConflict",
        "IntroUnlockFailed",
        "IntroVerifyFailed",
        "DuplicateIntro",
        "ConfirmationRejected",
        "Equivocation",
        "OfferRejected",
        "Kicked",
        "Left",
        "nope",
    ] {
        let value = Json::Object(vec![
            ("conversation_id".into(), z.clone()),
            ("reason".into(), Json::String(reason.into())),
        ]);
        let _ = super::super::helpers::parse_failed(engine.suite.b64u(), &value);
    }
    let _ = super::super::helpers::parse_failed(
        engine.suite.b64u(),
        &Json::Object(vec![
            ("conversation_id".into(), z.clone()),
            ("reason".into(), Json::String("PolicyNotAccepted".into())),
            ("policy".into(), Json::String("Classic".into())),
        ]),
    );
    let _ = super::super::helpers::parse_failed(
        engine.suite.b64u(),
        &Json::Object(vec![
            ("conversation_id".into(), z),
            ("reason".into(), Json::String("InviteExpired".into())),
            ("expires".into(), Json::Number(3)),
        ]),
    );
    let _ = Tag::from_bytes([0; 32]);
    let mut edges = EngineState::new();
    edges.put_dm_inviter(
        uid0,
        iid0,
        cid,
        InviterPhase::InviteCreated {
            ticket: ticket.clone(),
            intake: intake.clone(),
            list_from,
        },
    );
    {
        let mut party = edges.party_mut(cid).expect("inviter row");
        let inviter = party.inviter_mut().expect("inviter");
        inviter.fail(HandshakeFailure::NoticeConflict);
        inviter.fail(HandshakeFailure::DuplicateIntro);
    }
    edges.put_dm_invitee(
        uid0,
        iid0,
        ConversationId::from_bytes([15; 32]),
        InviteePhase::IntroductionMinted {
            ticket: ticket.clone(),
            list_from,
            policy: Policy::Classic,
            intake: intake.clone(),
            shared_inviter: shared_a,
        },
    );
    {
        let mut party = edges
            .party_mut(ConversationId::from_bytes([15; 32]))
            .expect("minted");
        let _invitee = party.invitee_mut().expect("invitee");
    }
    edges.put_dm_invitee(
        uid0,
        iid0,
        ConversationId::from_bytes([2; 32]),
        InviteePhase::TicketReceived {
            ticket: ticket.clone(),
            list_from,
        },
    );
    {
        let mut party = edges
            .party_mut(ConversationId::from_bytes([2; 32]))
            .expect("ticket");
        let invitee = party.invitee_mut().expect("invitee");
        invitee.fail(HandshakeFailure::NoticeUnlockFailed);
        invitee.fail(HandshakeFailure::NoticeUnlockFailed);
    }
    {
        let _party = edges
            .party_mut(ConversationId::from_bytes([2; 32]))
            .expect("failed invitee");
    }
    let parent = ConversationId::from_bytes([11; 32]);
    let child = ConversationId::from_bytes([12; 32]);
    edges.put_sync(
        parent,
        super::super::state::DeviceNode::handshake(super::super::party::SyncParty::inviter(
            InviterPhase::NoticePinned {
                ticket: ticket.clone(),
                intake: intake.clone(),
                list_from,
            },
        )),
    );
    edges.put_sync(
        child,
        super::super::state::DeviceNode::sync(
            Secret::from_bytes([1; 32]),
            parent,
            crate::protocol::v1::DeviceId::from_bytes([0; 32]),
        ),
    );
    super::super::helpers::rekey_conversation(
        &mut edges,
        parent,
        ConversationId::from_bytes([13; 32]),
    );
    edges.put_last_ack(
        child,
        crate::protocol::v1::Actor::handshake(),
        Default::default(),
    );
    let _ = edges.last_acks_snapshot();
    let _ = edges.scope_of(child);
    let b64 = engine.suite.b64u();
    let mut parsed = EngineState::new();
    let z2 = super::super::super::codec::bstr(engine.suite.b64u(), &[0u8; 32]);
    assert!(super::super::fold_tree::install_users(b64, &mut parsed, &Json::Number(1)).is_err());
    assert!(
        super::super::fold_tree::install_users(
            b64,
            &mut parsed,
            &Json::Array(vec![Json::Object(vec![
                ("user_id".into(), z2.clone()),
                ("identities".into(), Json::Array(vec![Json::Number(1)])),
            ])])
        )
        .is_err()
    );
    assert!(super::super::helpers::parse_fold_keypair(b64, &Json::Number(1)).is_err());
    assert!(super::super::helpers::parse_fold_keypair(b64, &Json::Object(vec![])).is_err());
    assert!(super::super::fold_tree::install_device(b64, &mut parsed, &Json::Number(1)).is_err());
    {
        let mut party = edges.party_mut(cid).expect("failed inviter");
        assert!(party.invitee_mut().is_none());
    }
    let party = edges.party(cid).expect("p");
    let _ = party.shared_inviter();
    let _ = party.shared_invitee();
    let _ = party.intake();
    assert!(
        edges
            .scope_of(ConversationId::from_bytes([1; 32]))
            .is_none()
    );
    assert!(!edges.is_sync_established(cid));
    assert!(
        edges
            .child_of(ConversationId::from_bytes([13; 32]))
            .is_some()
    );
    edges.put_dm(
        uid0,
        iid0,
        ConversationId::from_bytes([14; 32]),
        super::super::state::IdentityNode::direct(Secret::from_bytes([1; 32]), cid),
    );
    assert!(
        edges
            .party_mut(ConversationId::from_bytes([14; 32]))
            .is_none()
    );
    assert!(edges.party_mut(child).is_none());
    let tj = super::super::super::codec::ticket_to_json(b64, &ticket);
    let bad_hs = [
        Json::Number(1),
        Json::Object(vec![("role".into(), Json::String("nope".into()))]),
        Json::Object(vec![
            ("role".into(), Json::String("inviter".into())),
            ("phase".into(), Json::String("nope".into())),
            ("ticket".into(), tj.clone()),
            ("list_from".into(), Json::Number(1)),
        ]),
        Json::Object(vec![
            ("role".into(), Json::String("invitee".into())),
            ("phase".into(), Json::String("invite-received".into())),
            ("ticket".into(), tj.clone()),
            ("list_from".into(), Json::Number(1)),
        ]),
        Json::Object(vec![
            ("role".into(), Json::String("inviter".into())),
            ("phase".into(), Json::String("invite-created".into())),
            ("ticket".into(), tj.clone()),
            ("list_from".into(), Json::Number(1)),
            ("chains".into(), Json::Number(1)),
        ]),
    ];
    for hs in bad_hs {
        let users = Json::Array(vec![Json::Object(vec![
            ("user_id".into(), z2.clone()),
            (
                "identities".into(),
                Json::Array(vec![Json::Object(vec![
                    ("identity_id".into(), z2.clone()),
                    ("name".into(), Json::Null),
                    ("pic".into(), Json::Null),
                    (
                        "conversations".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), z2.clone()),
                            ("handshake".into(), hs),
                        ])]),
                    ),
                ])]),
            ),
        ])]);
        assert!(super::super::fold_tree::install_users(b64, &mut parsed, &users).is_err());
    }
    let _ = super::super::helpers::parse_failed(engine.suite.b64u(), &Json::Number(1));
    let _ = super::super::helpers::parse_failed(
        engine.suite.b64u(),
        &Json::Object(vec![
            ("conversation_id".into(), z2.clone()),
            ("reason".into(), Json::Number(1)),
        ]),
    );
    assert!(
        super::super::fold_tree::install_users(
            b64,
            &mut parsed,
            &Json::Array(vec![Json::Object(vec![
                ("user_id".into(), z2.clone()),
                (
                    "identities".into(),
                    Json::Array(vec![Json::Object(vec![
                        ("identity_id".into(), z2.clone()),
                        ("name".into(), Json::Null),
                        ("pic".into(), Json::Null),
                        ("conversations".into(), Json::Array(vec![Json::Number(1)])),
                    ])])
                ),
            ])])
        )
        .is_err()
    );
    assert!(super::super::fold_tree::install_device(b64, &mut parsed, &Json::Number(1)).is_err());
    assert!(
        super::super::fold_tree::install_users(
            b64,
            &mut parsed,
            &Json::Array(vec![Json::Object(vec![
                ("user_id".into(), z2.clone()),
                ("identities".into(), Json::Number(1)),
            ])])
        )
        .is_err()
    );
    assert!(
        super::super::fold_tree::install_device(
            b64,
            &mut parsed,
            &Json::Object(vec![
                ("name".into(), Json::Null),
                ("keys".into(), Json::Number(1)),
                ("conversations".into(), Json::Number(1)),
            ])
        )
        .is_err()
    );
}
