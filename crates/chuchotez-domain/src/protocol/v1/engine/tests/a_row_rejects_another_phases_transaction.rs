use super::super::{ConversationRef, EngineState};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::{DurableBody, Hlc, TxPayload};
use crate::protocol::v1::{EngineError, Policy, UnlockSecret};

#[test]
fn a_row_rejects_another_phases_transaction() {
    use super::super::party::{GroupLive, GroupPhase, IdentityConversation};
    use super::super::row_log::{
        ChatTx, DmHandshakeTx, DmTx, EngineTx, GroupTx, LiveGroupTx, RatchetTx, SyncHandshakeTx,
        SyncTx,
    };
    use super::super::state::{DeviceNode, IdentityNode};
    use crate::protocol::v1::payload::TxText;
    use crate::protocol::v1::{
        ConversationId, DeviceId, DisplayName, EncryptionPublicKey, IdentityId, Secret,
        SigningPublicKey, Tag, UserId,
    };
    let text = TxPayload::Text(TxText {
        body: "x".into(),
        reply_to: None,
        expire_at: None,
    });
    assert!(DmHandshakeTx::from_payload(text.clone()).is_none());
    assert!(SyncHandshakeTx::from_payload(text.clone()).is_none());
    assert!(ChatTx::from_payload(TxPayload::Confirm).is_none());
    assert!(RatchetTx::from_payload(TxPayload::Confirm).is_none());
    assert!(GroupTx::from_payload(TxPayload::Confirm).is_none());
    assert!(DmTx::from_payload(TxPayload::Confirm).is_none());
    assert!(LiveGroupTx::from_payload(TxPayload::Confirm).is_none());
    assert!(EngineTx::from_payload(TxPayload::Confirm).is_none());
    assert!(SyncTx::from_payload(TxPayload::Confirm).is_none());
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
    let (sync_ok, sync_hs) = engine
        .create_sync_invite(
            ticked.state,
            &rng,
            Policy::Classic,
            1_800_000_000,
            "phone",
            None,
        )
        .expect("sync");
    let mut state = sync_ok.state;
    let ticket = engine
        .ticket_host_string(
            &state,
            &ConversationRef {
                user_id: UserId::from_bytes([0; 32]),
                identity_id: IdentityId::from_bytes([0; 32]),
                conversation_id: sync_hs,
            },
        )
        .expect("ticket");
    let writes = state.writes.clone();
    let ie = engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("ie")
        .state;
    let (ie, _) = engine.receive_sync_ticket(ie, &rng, &ticket).expect("recv");
    let mut ie_state = ie.state;
    for write in &writes {
        ie_state = engine
            .ingest_packet(
                ie_state,
                &rng,
                write.channel.clone(),
                write.tag,
                &write.body,
            )
            .expect("once")
            .state;
    }
    for write in &writes {
        ie_state = engine
            .ingest_packet(
                ie_state,
                &rng,
                write.channel.clone(),
                write.tag,
                &write.body,
            )
            .expect("twice")
            .state;
    }
    let _ = ie_state;
    let user = UserId::from_bytes([1; 32]);
    let ident = IdentityId::from_bytes([2; 32]);
    let dm = ConversationId::from_bytes([4; 32]);
    let group = ConversationId::from_bytes([5; 32]);
    let failed = ConversationId::from_bytes([6; 32]);
    let sync = ConversationId::from_bytes([8; 32]);
    state.put_dm(
        user,
        ident,
        dm,
        IdentityNode::direct(Secret::from_bytes([3; 32]), sync_hs),
    );
    state.put_dm(
        user,
        ident,
        group,
        IdentityNode {
            kind: IdentityConversation::Group(GroupPhase::Live(Box::new(GroupLive {
                secret: Secret::from_bytes([4; 32]),
                prior_secrets: Vec::new(),
                prior_members: Vec::new(),
                name: DisplayName::try_from("G").expect("n"),
                photo: None,
                owner_signing_pk: SigningPublicKey::from_bytes(vec![1; 32]),
                persistents: Vec::new(),
                ephemerals: Vec::new(),
                members: Vec::new(),
                pending: Vec::new(),
                epoch: 0,
                log: std::collections::BTreeMap::new(),
                chains: super::super::chains::EstablishedChains::default(),
                list_from: crate::protocol::v1::TimeBin::from_u64(0),
            }))),
        },
    );
    state.put_dm(
        user,
        ident,
        failed,
        IdentityNode {
            kind: IdentityConversation::Group(GroupPhase::Failed(
                super::super::query::GroupEnd::Left,
            )),
        },
    );
    state.put_sync(
        sync,
        DeviceNode::sync(
            Secret::from_bytes([5; 32]),
            sync_hs,
            DeviceId::from_bytes([6; 32]),
        ),
    );
    let hlc = Hlc {
        wall_ms: 1,
        counter: 0,
    };
    let body = |cid, payload| DurableBody {
        conversation_id: cid,
        hlc,
        payload,
    };
    assert_eq!(
        state
            .insert_body(Tag::from_bytes([9; 32]), body(failed, text.clone()))
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        state
            .insert_body(
                Tag::from_bytes([10; 32]),
                body(ConversationId::from_bytes([11; 32]), text.clone())
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let dm_id = Tag::from_bytes([12; 32]);
    state
        .insert_body(dm_id, body(dm, TxPayload::GroupReject { group_id: group }))
        .expect("dm");
    assert!(state.body(&dm_id).is_some());
    state.remove_body(&dm_id);
    let group_id = Tag::from_bytes([13; 32]);
    state
        .insert_body(
            group_id,
            body(
                group,
                TxPayload::Advertise {
                    encaps_pk: EncryptionPublicKey::from_bytes(vec![2; 32]),
                },
            ),
        )
        .expect("group");
    assert!(state.body(&group_id).is_some());
    let wrap_tx = Tag::from_bytes([0x70; 32]);
    let acked = Tag::from_bytes([0x71; 32]);
    let unacked = Tag::from_bytes([0x73; 32]);
    state
        .insert_body(
            wrap_tx,
            body(
                dm,
                TxPayload::Wrap {
                    advertise_tx: Tag::from_bytes([0; 32]),
                    kem_ct: vec![1; 32],
                },
            ),
        )
        .expect("wrap");
    state
        .insert_body(
            Tag::from_bytes([0x72; 32]),
            body(dm, TxPayload::Ack { ratchet_ack: acked }),
        )
        .expect("ack");
    state
        .insert_body(
            Tag::from_bytes([0x74; 32]),
            body(
                dm,
                TxPayload::Ack {
                    ratchet_ack: unacked,
                },
            ),
        )
        .expect("ack2");
    {
        let chains = state.established_mut(dm).expect("dm-chains");
        chains.ratchet.known.push(super::super::state::KnownShared {
            wrap_tx,
            shared: Secret::from_bytes([1; 32]),
            ct_hash: acked,
            from_us: false,
            encaps_pk: EncryptionPublicKey::from_bytes(vec![1; 32]),
        });
        chains.ratchet.known.push(super::super::state::KnownShared {
            wrap_tx,
            shared: Secret::from_bytes([1; 32]),
            ct_hash: unacked,
            from_us: false,
            encaps_pk: EncryptionPublicKey::from_bytes(vec![3; 32]),
        });
        chains.ratchet.known.push(super::super::state::KnownShared {
            wrap_tx: Tag::from_bytes([0x75; 32]),
            shared: Secret::from_bytes([2; 32]),
            ct_hash: Tag::from_bytes([0x76; 32]),
            from_us: true,
            encaps_pk: EncryptionPublicKey::from_bytes(vec![9; 32]),
        });
        chains.last_acks.insert(
            super::super::super::Actor::handshake(),
            std::collections::BTreeSet::from([
                wrap_tx,
                Tag::from_bytes([0x72; 32]),
                Tag::from_bytes([0x77; 32]),
            ]),
        );
        chains.ratchet.since = 50;
    }
    state
        .insert_body(
            Tag::from_bytes([0x77; 32]),
            body(
                dm,
                TxPayload::Advertise {
                    encaps_pk: EncryptionPublicKey::from_bytes(vec![9; 32]),
                },
            ),
        )
        .expect("same-pk");
    engine
        .mint_if_owed(&mut state, &rng, dm, &Secret::from_bytes([3; 32]))
        .expect("continues");
    {
        let chains = state.established_mut(dm).expect("dm-chains");
        for i in 0..8u8 {
            chains.ratchet.unused.push(super::super::state::UnusedSk {
                tx_id: Tag::from_bytes([0x40 + i; 32]),
                pk: EncryptionPublicKey::from_bytes(vec![i; 32]),
                sk: vec![i; 32],
            });
        }
        chains.ratchet.since = 50;
    }
    engine
        .mint_if_owed(&mut state, &rng, dm, &Secret::from_bytes([3; 32]))
        .expect("cap");
    let gone = Tag::from_bytes([23; 32]);
    state
        .insert_body(gone, body(dm, text.clone()))
        .expect("gone");
    state
        .identity_mut(user, ident)
        .expect("ident")
        .conversations
        .remove(&dm);
    state.remove_body(&gone);
    state.edit_bodies(|_txs| {});
    state.remove_body(&group_id);
    state
        .insert_body(
            group_id,
            body(
                group,
                TxPayload::Advertise {
                    encaps_pk: EncryptionPublicKey::from_bytes(vec![2; 32]),
                },
            ),
        )
        .expect("group-again");
    state.put_dm(
        user,
        ident,
        group,
        IdentityNode {
            kind: IdentityConversation::Group(GroupPhase::Failed(
                super::super::query::GroupEnd::Left,
            )),
        },
    );
    assert!(state.body(&group_id).is_none());
    state.remove_body(&group_id);
    state
        .identity_mut(user, ident)
        .expect("ident")
        .conversations
        .remove(&dm);
    state.remove_body(&dm_id);
    let sync_id = Tag::from_bytes([14; 32]);
    state
        .insert_body(
            sync_id,
            body(sync, TxPayload::EngineDeleteUser { user_id: user }),
        )
        .expect("sync-engine");
    assert!(matches!(
        state.body(&sync_id).expect("held").payload,
        TxPayload::EngineDeleteUser { .. }
    ));
    state.remove_body(&sync_id);
    let sync_gone = Tag::from_bytes([24; 32]);
    state
        .insert_body(
            sync_gone,
            body(
                sync,
                TxPayload::Name {
                    name: DisplayName::try_from("A").expect("a"),
                },
            ),
        )
        .expect("sync-name");
    state.device.conversations.remove(&sync);
    state.remove_body(&sync_gone);
    state.remove_body(&group_id);
    let dek_id = Tag::from_bytes([15; 32]);
    state
        .insert_body(
            dek_id,
            body(sync_hs, TxPayload::SyncDek { ct: vec![1, 2, 3] }),
        )
        .expect("dek");
    assert!(state.body(&dek_id).is_some());
    state.remove_body(&dek_id);
    let engine_id = Tag::from_bytes([16; 32]);
    state
        .insert_body(
            engine_id,
            body(
                ConversationId::from_bytes([17; 32]),
                TxPayload::EngineDeleteIdentity {
                    user_id: user,
                    identity_id: ident,
                },
            ),
        )
        .expect("engine");
    assert!(state.body(&engine_id).is_some());
    state.remove_body(&engine_id);
    state
        .insert_body(Tag::from_bytes([18; 32]), body(sync_hs, TxPayload::Reject))
        .expect("reject");
    assert!(matches!(
        state.body(&Tag::from_bytes([18; 32])).expect("rej").payload,
        TxPayload::Reject
    ));
    let bare = ConversationId::from_bytes([20; 32]);
    state.put_dm(
        user,
        ident,
        bare,
        IdentityNode::direct(
            Secret::from_bytes([7; 32]),
            ConversationId::from_bytes([21; 32]),
        ),
    );
    state.established_mut(bare).expect("bare").ratchet.since = 50;
    assert!(
        engine
            .mint_if_owed(&mut state, &rng, bare, &Secret::from_bytes([7; 32]))
            .expect("no-policy")
            .is_none()
    );
    state.edit_bodies(|_txs| {});
    state.remove_body(&Tag::from_bytes([22; 32]));
    super::super::helpers::store_durable_last_ack(
        &mut EngineState::new(),
        ConversationId::from_bytes([19; 32]),
        &[],
        Tag::from_bytes([0; 32]),
    );
}
