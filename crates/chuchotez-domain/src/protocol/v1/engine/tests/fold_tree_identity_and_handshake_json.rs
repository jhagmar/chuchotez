use super::super::EngineState;

#[test]
fn fold_tree_identity_and_handshake_json() {
    use crate::protocol::v1::fixtures::{CounterRng, test_engine};
    use crate::protocol::v1::{Json, Policy, Secret, UnixSeconds, UnlockSecret};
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
    let _ = engine.tick(wrapped.state, 1_700_000_000).expect("tick");
    let ticket = crate::protocol::v1::payload::Ticket {
        secret: Secret::from_bytes([4; 32]),
        persistents: vec![crate::protocol::v1::DurableChannel::new(
            crate::protocol::v1::Kind::try_from("nostr").expect("k"),
            crate::protocol::v1::Address::try_from("wss://relay.example").expect("a"),
        )],
        expires: UnixSeconds::from_u64(9),
    };
    let b64 = engine.suite.b64u();
    let mut parsed = EngineState::new();
    let z2 = super::super::super::codec::bstr(engine.suite.b64u(), &[0u8; 32]);
    let tj = super::super::super::codec::ticket_to_json(b64, &ticket);
    let id_shell = |conversations: Json| {
        Json::Array(vec![Json::Object(vec![
            ("user_id".into(), z2.clone()),
            (
                "identities".into(),
                Json::Array(vec![Json::Object(vec![
                    ("identity_id".into(), z2.clone()),
                    ("name".into(), Json::Null),
                    ("pic".into(), Json::Null),
                    ("conversations".into(), conversations),
                ])]),
            ),
        ])])
    };
    assert!(
        super::super::fold_tree::install_users(
            b64,
            &mut parsed,
            &Json::Array(vec![Json::Number(1)])
        )
        .is_err()
    );
    assert!(
        super::super::fold_tree::install_users(b64, &mut parsed, &id_shell(Json::Number(1)))
            .is_err()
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
                        ("name".into(), Json::Bool(true)),
                        ("pic".into(), Json::Null),
                        ("conversations".into(), Json::Array(Vec::new())),
                    ])]),
                ),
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
                ("keys".into(), Json::Null),
                ("conversations".into(), Json::Number(1)),
            ])
        )
        .is_err()
    );
    let hs = Json::Object(vec![
        ("role".into(), Json::String("invitee".into())),
        ("phase".into(), Json::String("ticket-received".into())),
        ("ticket".into(), tj.clone()),
        ("list_from".into(), Json::Number(1)),
    ]);
    let conv = |extra: Vec<(&str, Json)>| {
        let mut members = vec![
            ("conversation_id".into(), z2.clone()),
            ("handshake".into(), hs.clone()),
        ];
        for (k, v) in extra {
            members.push((k.into(), v));
        }
        Json::Object(members)
    };
    for extra in [
        vec![("chains", Json::Number(1))],
        vec![("recv_chains", Json::Number(1))],
        vec![("eph_recv_chains", Json::Number(1))],
        vec![("skipped_mks", Json::Number(1))],
        vec![("last_acks", Json::Number(1))],
        vec![("chat_senders", Json::Number(1))],
        vec![(
            "skipped_mks",
            Json::Array(vec![Json::Object(vec![
                ("actor_id".into(), z2.clone()),
                ("mks".into(), Json::Number(1)),
            ])]),
        )],
        vec![(
            "last_acks",
            Json::Array(vec![Json::Object(vec![
                ("actor_id".into(), z2.clone()),
                ("tx_ids".into(), Json::Number(1)),
            ])]),
        )],
    ] {
        assert!(
            super::super::fold_tree::install_users(
                b64,
                &mut parsed,
                &id_shell(Json::Array(vec![conv(extra)]))
            )
            .is_err()
        );
    }
    assert!(
        super::super::fold_tree::install_users(
            b64,
            &mut parsed,
            &id_shell(Json::Array(vec![Json::Object(vec![
                ("conversation_id".into(), z2.clone()),
                ("direct_message".into(), Json::Number(1)),
            ])]))
        )
        .is_err()
    );
    assert!(
        super::super::fold_tree::install_users(
            b64,
            &mut parsed,
            &id_shell(Json::Array(vec![Json::Object(vec![(
                "conversation_id".into(),
                z2.clone()
            )])]))
        )
        .is_err()
    );
    assert!(
        super::super::fold_tree::install_device(
            b64,
            &mut parsed,
            &Json::Object(vec![
                ("name".into(), Json::Null),
                ("keys".into(), Json::Null),
                (
                    "conversations".into(),
                    Json::Array(vec![Json::Object(vec![(
                        "conversation_id".into(),
                        z2.clone()
                    )])]),
                ),
            ])
        )
        .is_err()
    );
    assert!(
        super::super::fold_tree::install_users(
            b64,
            &mut parsed,
            &id_shell(Json::Array(vec![Json::Object(vec![
                ("conversation_id".into(), z2.clone()),
                (
                    "handshake".into(),
                    Json::Object(vec![
                        ("role".into(), Json::Number(1)),
                        ("phase".into(), Json::String("ticket-received".into())),
                        ("ticket".into(), tj.clone()),
                        ("list_from".into(), Json::Number(1)),
                    ]),
                ),
            ])]))
        )
        .is_err()
    );
    assert!(
        super::super::fold_tree::install_users(
            b64,
            &mut parsed,
            &id_shell(Json::Array(vec![Json::Object(vec![
                ("conversation_id".into(), z2.clone()),
                (
                    "handshake".into(),
                    Json::Object(vec![
                        ("role".into(), Json::String("invitee".into())),
                        ("phase".into(), Json::String("ticket-received".into())),
                        ("ticket".into(), tj.clone()),
                        ("list_from".into(), Json::Bool(true)),
                        ("policy".into(), Json::Number(1)),
                        (
                            "failure".into(),
                            Json::Object(vec![("reason".into(), Json::Number(1))]),
                        ),
                    ]),
                ),
            ])]))
        )
        .is_err()
    );
    let mut install_hs = |handshake: Json| {
        super::super::fold_tree::install_users(
            b64,
            &mut parsed,
            &id_shell(Json::Array(vec![Json::Object(vec![
                ("conversation_id".into(), z2.clone()),
                ("handshake".into(), handshake),
            ])])),
        )
    };
    let base = |phase: &str, role: &str| {
        Json::Object(vec![
            ("role".into(), Json::String(role.into())),
            ("phase".into(), Json::String(phase.into())),
            ("ticket".into(), tj.clone()),
            ("list_from".into(), Json::Number(1)),
        ])
    };
    assert!(
        install_hs(Json::Object(vec![
            ("role".into(), Json::String("invitee".into())),
            ("phase".into(), Json::Number(1)),
            ("ticket".into(), tj.clone()),
            ("list_from".into(), Json::Number(1)),
        ]))
        .is_err()
    );
    let mut policy_bad = base("ticket-received", "invitee");
    if let Json::Object(m) = &mut policy_bad {
        m.push(("policy".into(), Json::Number(1)));
    }
    assert!(install_hs(policy_bad).is_err());
    assert!(install_hs(base("nope", "invitee")).is_err());
    assert!(install_hs(base("ticket-received", "neither")).is_err());
    for failure in [
        Json::Number(1),
        Json::Object(vec![("reason".into(), Json::Number(1))]),
        Json::Object(vec![
            ("reason".into(), Json::String("PolicyNotAccepted".into())),
            ("policy".into(), Json::Number(1)),
        ]),
        Json::Object(vec![
            ("reason".into(), Json::String("InviteExpired".into())),
            ("expires".into(), Json::Bool(true)),
        ]),
        Json::Object(vec![("reason".into(), Json::String("Nope".into()))]),
    ] {
        let mut hs = base("failed", "invitee");
        if let Json::Object(m) = &mut hs {
            m.push(("failure".into(), failure));
        }
        assert!(install_hs(hs).is_err());
    }
    for extra in [
        vec![("skipped_mks", Json::Array(vec![Json::Number(1)]))],
        vec![(
            "skipped_mks",
            Json::Array(vec![Json::Object(vec![
                ("actor_id".into(), z2.clone()),
                ("mks".into(), Json::Array(vec![Json::Number(1)])),
            ])]),
        )],
        vec![(
            "skipped_mks",
            Json::Array(vec![Json::Object(vec![
                ("actor_id".into(), z2.clone()),
                (
                    "mks".into(),
                    Json::Array(vec![Json::Object(vec![
                        ("mk".into(), z2.clone()),
                        ("expires_at".into(), Json::Bool(true)),
                    ])]),
                ),
            ])]),
        )],
        vec![("last_acks", Json::Array(vec![Json::Number(1)]))],
        vec![("chat_senders", Json::Array(vec![Json::Number(1)]))],
        vec![(
            "chat_senders",
            Json::Array(vec![Json::Object(vec![
                ("tx_id".into(), z2.clone()),
                ("actor_id".into(), z2.clone()),
                ("actor_role".into(), Json::Number(1)),
            ])]),
        )],
        vec![(
            "chat_senders",
            Json::Array(vec![Json::Object(vec![
                ("tx_id".into(), z2.clone()),
                ("actor_id".into(), z2.clone()),
                ("actor_role".into(), Json::String("nope".into())),
            ])]),
        )],
        vec![(
            "chat_senders",
            Json::Array(vec![Json::Object(vec![("actor_id".into(), z2.clone())])]),
        )],
        vec![(
            "chat_senders",
            Json::Array(vec![Json::Object(vec![("tx_id".into(), z2.clone())])]),
        )],
    ] {
        assert!(
            super::super::fold_tree::install_users(
                b64,
                &mut parsed,
                &id_shell(Json::Array(vec![conv(extra)]))
            )
            .is_err()
        );
    }
    assert!(
        super::super::fold_tree::install_device(
            b64,
            &mut parsed,
            &Json::Object(vec![
                ("name".into(), Json::Null),
                (
                    "keys".into(),
                    Json::Object(vec![(
                        "id".into(),
                        super::super::super::codec::bstr(b64, &[1, 2, 3]),
                    )]),
                ),
                ("conversations".into(), Json::Array(Vec::new())),
            ])
        )
        .is_err()
    );
    assert!(
        super::super::fold_tree::install_device(
            b64,
            &mut parsed,
            &Json::Object(vec![
                ("name".into(), Json::Null),
                ("keys".into(), Json::Null),
                ("conversations".into(), Json::Array(vec![Json::Number(1)])),
            ])
        )
        .is_err()
    );
    assert!(
        super::super::fold_tree::install_device(
            b64,
            &mut parsed,
            &Json::Object(vec![
                ("name".into(), Json::Null),
                ("keys".into(), Json::Null),
                ("conversations".into(), Json::Array(Vec::new())),
                ("kicked".into(), Json::Number(1)),
            ])
        )
        .is_err()
    );
    assert!(
        super::super::fold_tree::install_device(
            b64,
            &mut parsed,
            &Json::Object(vec![
                ("name".into(), Json::Null),
                ("keys".into(), Json::Null),
                ("conversations".into(), Json::Array(Vec::new())),
                ("kicked".into(), Json::Array(vec![Json::Number(1)])),
            ])
        )
        .is_err()
    );
    assert!(
        super::super::fold_tree::install_device(
            b64,
            &mut parsed,
            &Json::Object(vec![
                ("name".into(), Json::Null),
                ("keys".into(), Json::Null),
                (
                    "conversations".into(),
                    Json::Array(vec![Json::Object(vec![
                        ("conversation_id".into(), z2.clone()),
                        ("synchronization".into(), Json::Number(1)),
                    ])]),
                ),
            ])
        )
        .is_err()
    );
}
