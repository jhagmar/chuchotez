use super::super::{Engine, EngineState};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::{DurableBody, Hlc, TxPayload};
use crate::protocol::v1::{
    ConversationId, EngineError, Json, Policy, Secret, UnixSeconds, UnlockSecret,
};

#[test]
fn advertise_wrap_ack_and_mix() {
    use super::super::super::chain::{mix, mk, seal_packet};
    use super::super::super::payload::{ConversationSort, PacketPlain, PacketXorAck};
    use super::super::state::{IdentityNode, KnownShared, UnusedSk};
    use crate::protocol::v1::fixtures::suite_with_kem;
    use crate::protocol::v1::kem::Kem;
    use crate::protocol::v1::{Actor, KemError, PacketEpoch, PacketSeq, Tag};
    use std::collections::BTreeSet;
    use std::sync::Arc;

    struct BoomKem;
    impl Kem for BoomKem {
        fn generate(
            &self,
            _policy: Policy,
            _seed: &crate::protocol::v1::KemSeed,
        ) -> Result<crate::protocol::v1::KeyPair, KemError> {
            Err(KemError::KeyGen)
        }
        fn wrap(
            &self,
            _policy: Policy,
            _pk: &[u8],
            _seed: &crate::protocol::v1::KemSeed,
        ) -> Result<(Vec<u8>, Vec<u8>), KemError> {
            Err(KemError::Wrap)
        }
        fn unwrap(&self, _policy: Policy, _sk: &[u8], _ct: &[u8]) -> Result<Vec<u8>, KemError> {
            Err(KemError::Wrap)
        }
    }
    struct ShortWrap;
    impl Kem for ShortWrap {
        fn generate(
            &self,
            policy: Policy,
            seed: &crate::protocol::v1::KemSeed,
        ) -> Result<crate::protocol::v1::KeyPair, KemError> {
            crate::protocol::v1::fixtures::EchoKem.generate(policy, seed)
        }
        fn wrap(
            &self,
            _policy: Policy,
            _pk: &[u8],
            _seed: &crate::protocol::v1::KemSeed,
        ) -> Result<(Vec<u8>, Vec<u8>), KemError> {
            Ok((vec![1], vec![1; 32]))
        }
        fn unwrap(&self, policy: Policy, sk: &[u8], ct: &[u8]) -> Result<Vec<u8>, KemError> {
            crate::protocol::v1::fixtures::EchoKem.unwrap(policy, sk, ct)
        }
    }

    let _ = BoomKem.unwrap(Policy::Classic, &[], &[]);
    let _ = ShortWrap.wrap(
        Policy::Classic,
        &[],
        &crate::protocol::v1::KemSeed::from_bytes([1; 64]),
    );
    let _ = ShortWrap.unwrap(Policy::Classic, &[], &[1; 32]);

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
    let (invited, cid) = engine
        .create_invite(created.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let notice_tx = invited
        .state
        .body_pairs()
        .into_iter()
        .find(|(_, body)| matches!(body.payload, TxPayload::Notice(_)))
        .expect("notice")
        .0;
    let secret = invited.state.ticket(cid).expect("ticket").secret;
    let poll = engine.poll(&invited.state).expect("poll");
    let channel = poll.write_durable[0].channel.clone();
    let tag = poll.write_durable[0].tag;

    let mut owed = invited.state.clone();
    engine
        .post_handshake_packets(&mut owed, &rng, cid, &secret, notice_tx)
        .expect("adv");
    assert!(
        owed.bodies()
            .iter()
            .all(|body| !matches!(body.payload, TxPayload::Advertise { .. }))
    );
    assert!(owed.established(cid).is_none());

    let dm = ConversationId::from_bytes([0xd1; 32]);
    let dm_secret = Secret::from_bytes([0xd2; 32]);
    let mut acks = invited.state.clone();
    acks.put_dm(
        uid,
        iid,
        dm,
        super::super::state::IdentityNode::direct(dm_secret, cid),
    );
    let peer_pk = vec![7u8; 32];
    let ad_tx = Tag::from_bytes([0x51; 32]);
    acks.insert_body(
        ad_tx,
        DurableBody {
            conversation_id: dm,
            hlc: Hlc {
                wall_ms: 0,
                counter: 0,
            },
            payload: TxPayload::Advertise {
                encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(peer_pk.clone()),
            },
        },
    )
    .expect("tx");
    acks.established_mut(dm).expect("c").ratchet.since = 50;
    engine
        .mint_if_owed(&mut acks, &rng, dm, &dm_secret)
        .expect("ackad");
    let pk_hash = Tag::from_bytes(engine.suite.hash().hash(&peer_pk));
    assert!(acks.bodies().iter().any(|body| matches!(
        &body.payload,
        TxPayload::Ack { ratchet_ack } if *ratchet_ack == pk_hash
    )));
    acks.established_mut(dm).expect("c").ratchet.since = 50;
    engine
        .mint_if_owed(&mut acks, &rng, dm, &dm_secret)
        .expect("wrap");
    assert!(
        acks.established(dm)
            .expect("c")
            .ratchet
            .known
            .iter()
            .any(|row| row.from_us && row.encaps_pk.as_bytes() == peer_pk.as_slice())
    );

    let mut peer_wrap = invited.state.clone();
    peer_wrap.put_dm(
        uid,
        iid,
        dm,
        super::super::state::IdentityNode::direct(dm_secret, cid),
    );
    let sk_tx = Tag::from_bytes([0x41; 32]);
    {
        let chains = peer_wrap.established_mut(dm).expect("c");
        chains.ratchet.minted.insert(sk_tx);
        chains.ratchet.unused.push(UnusedSk {
            tx_id: sk_tx,
            pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![9; 32]),
            sk: vec![9; 32],
        });
        chains.ratchet.known.push(KnownShared {
            wrap_tx: Tag::from_bytes([0x39; 32]),
            shared: Secret::from_bytes([1; 32]),
            ct_hash: Tag::from_bytes([0x38; 32]),
            from_us: true,
            encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
        });
        chains.ratchet.since = 50;
    }
    let ct = vec![3u8; 32];
    peer_wrap
        .insert_body(
            Tag::from_bytes([0x50; 32]),
            DurableBody {
                conversation_id: dm,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Wrap {
                    advertise_tx: sk_tx,
                    kem_ct: ct,
                },
            },
        )
        .expect("tx");
    peer_wrap
        .insert_body(
            Tag::from_bytes([0x43; 32]),
            DurableBody {
                conversation_id: dm,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Wrap {
                    advertise_tx: Tag::from_bytes([0; 32]),
                    kem_ct: vec![1],
                },
            },
        )
        .expect("tx");
    let mut reject = vec![0u8; 32];
    reject[0] = 0xee;
    reject[1] = 0xfd;
    peer_wrap
        .insert_body(
            Tag::from_bytes([0x30; 32]),
            DurableBody {
                conversation_id: dm,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Wrap {
                    advertise_tx: Tag::from_bytes([0; 32]),
                    kem_ct: reject,
                },
            },
        )
        .expect("tx");
    let mut short_ss = vec![0u8; 32];
    short_ss[0] = 0xee;
    short_ss[1] = 0xfe;
    peer_wrap
        .insert_body(
            Tag::from_bytes([0x31; 32]),
            DurableBody {
                conversation_id: dm,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Wrap {
                    advertise_tx: Tag::from_bytes([0; 32]),
                    kem_ct: short_ss,
                },
            },
        )
        .expect("tx");
    engine.absorb_peer_wraps(&mut peer_wrap, dm);
    engine
        .mint_if_owed(&mut peer_wrap, &rng, dm, &dm_secret)
        .expect("ackwrap");
    assert!(
        peer_wrap
            .established(dm)
            .expect("c")
            .ratchet
            .known
            .iter()
            .any(|row| !row.from_us)
    );
    assert!(
        peer_wrap
            .bodies()
            .iter()
            .any(|body| matches!(body.payload, TxPayload::Ack { .. }))
    );
    let mut skipped_ack = invited.state.clone();
    let wrap_a = Tag::from_bytes([0x21; 32]);
    let wrap_b = Tag::from_bytes([0x22; 32]);
    let ack_a = Tag::from_bytes([0x23; 32]);
    let hash_a = Tag::from_bytes([0x24; 32]);
    let hash_b = Tag::from_bytes([0x25; 32]);
    {
        let chains = skipped_ack.chains_mut(cid).expect("c");
        chains
            .last_acks
            .insert(Actor::handshake(), BTreeSet::from([wrap_a, wrap_b, ack_a]));
    }
    for (id, payload) in [
        (
            wrap_a,
            TxPayload::Wrap {
                advertise_tx: Tag::from_bytes([0; 32]),
                kem_ct: vec![2; 32],
            },
        ),
        (
            wrap_b,
            TxPayload::Wrap {
                advertise_tx: Tag::from_bytes([0; 32]),
                kem_ct: vec![3; 32],
            },
        ),
        (
            ack_a,
            TxPayload::Ack {
                ratchet_ack: hash_a,
            },
        ),
        (
            Tag::from_bytes([0x26; 32]),
            TxPayload::Ack {
                ratchet_ack: hash_b,
            },
        ),
    ] {
        let _ = skipped_ack.insert_body(
            id,
            DurableBody {
                conversation_id: cid,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload,
            },
        );
    }
    engine
        .post_handshake_packets(&mut skipped_ack, &rng, cid, &secret, notice_tx)
        .expect("skipack");

    let mut quiet = invited.state.clone();
    quiet.edit_bodies(|txs| {
        txs.get_mut(&notice_tx).expect("n").payload = TxPayload::Confirm;
    });
    engine
        .post_handshake_packets(&mut quiet, &rng, cid, &secret, notice_tx)
        .expect("identity-policy");
    quiet.put_dm(
        uid,
        iid,
        dm,
        super::super::state::IdentityNode::direct(dm_secret, cid),
    );
    quiet.established_mut(dm).expect("c").ratchet.since = 50;
    engine
        .mint_if_owed(&mut quiet, &rng, dm, &dm_secret)
        .expect("quiet-ad");
    assert!(
        quiet
            .bodies()
            .iter()
            .any(|body| matches!(body.payload, TxPayload::Advertise { .. }))
    );
    let child = ConversationId::from_bytes([8; 32]);
    quiet.put_dm(
        uid,
        iid,
        child,
        IdentityNode::direct(Secret::from_bytes([1; 32]), cid),
    );
    let sync_child = ConversationId::from_bytes([3; 32]);
    quiet.put_sync(
        sync_child,
        super::super::state::DeviceNode::sync(
            Secret::from_bytes([2; 32]),
            cid,
            crate::protocol::v1::DeviceId::from_bytes([0; 32]),
        ),
    );
    assert_eq!(quiet.established_parent(sync_child), Some(cid));
    let _ = format!("{:?}", quiet.established(dm).expect("dm").ratchet);
    assert_eq!(
        super::super::ratchet::conversation_policy(&quiet, ConversationId::from_bytes([9; 32])),
        None
    );
    assert_eq!(
        super::super::ratchet::conversation_policy(&quiet, child),
        Some(Policy::Classic)
    );
    let sync_cid = ConversationId::from_bytes([4; 32]);
    let ticket = quiet.ticket(cid).expect("t").clone();
    quiet.put_sync_invitee(
        sync_cid,
        super::super::party::InviteePhase::TicketReceived {
            ticket: ticket.clone(),
            list_from: crate::protocol::v1::TimeBin::from_u64(1),
        },
    );
    assert!(super::super::ratchet::conversation_policy(&quiet, sync_cid).is_none());
    let sync_tx = Tag::from_bytes([0x11; 32]);
    quiet
        .insert_body(
            sync_tx,
            DurableBody {
                conversation_id: sync_cid,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Confirm,
            },
        )
        .expect("tx");
    let sync_len = quiet.tx_count();
    engine
        .post_handshake_packets(&mut quiet, &rng, sync_cid, &ticket.secret, sync_tx)
        .expect("sync-none");
    assert_eq!(quiet.tx_count(), sync_len);
    let notice = invited
        .state
        .body(&notice_tx)
        .expect("orig")
        .payload
        .clone();
    quiet.edit_bodies(|txs| {
        txs.get_mut(&notice_tx).expect("n").payload = notice;
    });
    assert_eq!(
        super::super::ratchet::conversation_policy(&quiet, child),
        Some(Policy::Classic)
    );

    let mut hidden = invited.state.clone();
    hidden.put_dm(
        uid,
        iid,
        dm,
        super::super::state::IdentityNode::direct(dm_secret, cid),
    );
    hidden
        .insert_body(
            Tag::from_bytes([0x52; 32]),
            DurableBody {
                conversation_id: dm,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Advertise {
                    encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![4; 32]),
                },
            },
        )
        .expect("tx");
    hidden
        .established_mut(dm)
        .expect("c")
        .last_acks
        .insert(Actor::handshake(), BTreeSet::from([notice_tx]));
    hidden.established_mut(dm).expect("c").ratchet.since = 50;
    let ads_before = hidden
        .bodies()
        .iter()
        .filter(|body| matches!(body.payload, TxPayload::Advertise { .. }))
        .count();
    engine
        .mint_if_owed(&mut hidden, &rng, dm, &dm_secret)
        .expect("hidden");
    let ads_after = hidden
        .bodies()
        .iter()
        .filter(|body| matches!(body.payload, TxPayload::Advertise { .. }))
        .count();
    assert!(ads_after > ads_before);
    assert!(hidden.established(dm).expect("c").ratchet.known.is_empty());

    let mut mix_state = invited.state.clone();
    mix_state.put_dm(
        uid,
        iid,
        dm,
        super::super::state::IdentityNode::direct(dm_secret, cid),
    );
    {
        let chains = mix_state.established_mut(dm).expect("c");
        let mut chain = super::super::super::chain::join(
            engine.suite.hmac(),
            &dm_secret,
            ConversationSort::DirectMessage,
            &[],
        )
        .expect("join");
        chain.packet_seq = PacketSeq::from_u64(8);
        chains.send.insert(Actor::handshake(), chain);
        for i in 0..8u8 {
            chains.ratchet.known.push(KnownShared {
                wrap_tx: Tag::from_bytes([0x60 + i; 32]),
                shared: Secret::from_bytes([i; 32]),
                ct_hash: Tag::from_bytes([0x70 + i; 32]),
                from_us: true,
                encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(Vec::new()),
            });
        }
    }
    for i in 0..8u8 {
        let wrap_tx = Tag::from_bytes([0x60 + i; 32]);
        let ct_hash = Tag::from_bytes([0x70 + i; 32]);
        mix_state
            .insert_body(
                wrap_tx,
                DurableBody {
                    conversation_id: dm,
                    hlc: Hlc {
                        wall_ms: 0,
                        counter: 0,
                    },
                    payload: TxPayload::Wrap {
                        advertise_tx: Tag::from_bytes([0; 32]),
                        kem_ct: vec![i; 32],
                    },
                },
            )
            .expect("tx");
        mix_state
            .insert_body(
                Tag::from_bytes([0x80 + i; 32]),
                DurableBody {
                    conversation_id: dm,
                    hlc: Hlc {
                        wall_ms: 0,
                        counter: 0,
                    },
                    payload: TxPayload::Ack {
                        ratchet_ack: ct_hash,
                    },
                },
            )
            .expect("tx");
    }
    let before = mix_state
        .established(dm)
        .expect("c")
        .send
        .get(&Actor::handshake())
        .expect("send")
        .clone();
    let mixed_chain = engine
        .mixed_chain(
            &mix_state,
            dm,
            ConversationSort::DirectMessage,
            &before,
            true,
        )
        .expect("mix");
    assert_eq!(mixed_chain.epoch, PacketEpoch::from_u64(1));

    let mut few = invited.state.clone();
    {
        let chains = few.chains_mut(cid).expect("c");
        let mut chain = chains.send.get(&Actor::handshake()).expect("send").clone();
        chain.packet_seq = PacketSeq::from_u64(8);
        chains.send.insert(Actor::handshake(), chain);
    }
    let _ = few.insert_body(
        Tag::from_bytes([0x91; 32]),
        DurableBody {
            conversation_id: cid,
            hlc: Hlc {
                wall_ms: 0,
                counter: 0,
            },
            payload: TxPayload::Wrap {
                advertise_tx: Tag::from_bytes([0; 32]),
                kem_ct: vec![9; 32],
            },
        },
    );
    let _ = few.insert_body(
        Tag::from_bytes([0x93; 32]),
        DurableBody {
            conversation_id: cid,
            hlc: Hlc {
                wall_ms: 0,
                counter: 0,
            },
            payload: TxPayload::Ack {
                ratchet_ack: Tag::from_bytes([0x92; 32]),
            },
        },
    );
    engine
        .post_handshake_packets(&mut few, &rng, cid, &secret, notice_tx)
        .expect("nomix");
    assert_eq!(
        few.chains(cid)
            .expect("c")
            .send
            .get(&Actor::handshake())
            .expect("send")
            .epoch,
        PacketEpoch::from_u64(0)
    );

    let mut recv_state = invited.state.clone();
    let start = {
        let chains = recv_state.chains_mut(cid).expect("c");
        let mut chain = chains.send.get(&Actor::handshake()).expect("send").clone();
        chain.packet_seq = PacketSeq::from_u64(8);
        chains.recv.insert(Actor::handshake(), chain.clone());
        chain
    };
    for i in 0..8u8 {
        let wrap_tx = Tag::from_bytes([0x60 + i; 32]);
        let ct_hash = Tag::from_bytes([0x70 + i; 32]);
        let _ = recv_state.insert_body(
            wrap_tx,
            DurableBody {
                conversation_id: cid,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Wrap {
                    advertise_tx: Tag::from_bytes([0; 32]),
                    kem_ct: vec![i; 32],
                },
            },
        );
        let _ = recv_state.insert_body(
            Tag::from_bytes([0xa0 + i; 32]),
            DurableBody {
                conversation_id: cid,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Ack {
                    ratchet_ack: ct_hash,
                },
            },
        );
    }
    let mixed = mix(
        engine.suite.hmac(),
        &start,
        ConversationSort::HandshakeDm,
        &crate::protocol::v1::Secret::from_bytes([0; 32]),
    )
    .expect("mx");
    let body = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &mixed),
        &PacketPlain::XorAck(PacketXorAck {
            actor_id: Vec::new(),
            packet_seq: 0,
            set_xor: Tag::from_bytes([3; 32]),
        }),
    )
    .expect("seal");
    let opened = engine
        .ingest_packet(recv_state, &rng, channel, tag, &body)
        .expect("recv-mix");
    assert_eq!(
        opened
            .state
            .chains(cid)
            .expect("c")
            .recv
            .get(&Actor::handshake())
            .expect("recv")
            .epoch,
        PacketEpoch::from_u64(0)
    );

    let mut folded = invited.state.clone();
    folded.put_dm(
        uid,
        iid,
        dm,
        super::super::state::IdentityNode::direct(dm_secret, cid),
    );
    {
        let chains = folded.chains_mut(cid).expect("c");
        chains.skipped_mks.insert(
            Actor::handshake(),
            vec![super::super::super::chain::CachedMk {
                mk: super::super::super::chain::MessageKey::from_bytes([6; 32]),
                expires_at: UnixSeconds::from_u64(9),
                tx_id: None,
            }],
        );
        let est = folded.established_mut(dm).expect("dm");
        est.ratchet.since = 4;
        let id = Tag::from_bytes([1; 32]);
        est.ratchet.minted.insert(id);
        est.ratchet.unused.push(UnusedSk {
            tx_id: id,
            pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1]),
            sk: vec![2],
        });
        est.ratchet.known.push(KnownShared {
            wrap_tx: Tag::from_bytes([2; 32]),
            shared: Secret::from_bytes([3; 32]),
            ct_hash: Tag::from_bytes([4; 32]),
            from_us: true,
            encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![5]),
        });
    }
    folded.cover_last_acks();
    let snap = engine.fold(folded).expect("fold");
    let back = engine.apply_folded(&snap.snapshot).expect("apply");
    assert!(back.established(cid).is_none());
    assert_eq!(
        back.chains(cid)
            .expect("c")
            .skipped_mks
            .get(&Actor::handshake())
            .expect("skip")
            .len(),
        1
    );
    assert_eq!(back.established(dm).expect("dm").ratchet.since, 4);
    assert_eq!(back.established(dm).expect("dm").ratchet.unused.len(), 1);
    assert_eq!(back.established(dm).expect("dm").ratchet.known.len(), 1);
    let bare = super::super::super::chain::join(
        engine.suite.hmac(),
        &secret,
        ConversationSort::HandshakeDm,
        &[],
    )
    .expect("bare");
    let mut late = bare.clone();
    late.packet_seq = PacketSeq::from_u64(8);
    assert!(
        engine
            .mixed_chain(
                &EngineState::new(),
                cid,
                ConversationSort::HandshakeDm,
                &late,
                true
            )
            .is_none()
    );

    let mut boom = Engine::new(suite_with_kem(Arc::new(BoomKem)), engine.defaults().clone());
    boom.dek = engine.dek.clone();
    let mut boom_state = invited.state.clone();
    let peer = vec![6u8; 32];
    let peer_hash = Tag::from_bytes(engine.suite.hash().hash(&peer));
    let _ = boom_state.insert_body(
        Tag::from_bytes([0x55; 32]),
        DurableBody {
            conversation_id: cid,
            hlc: Hlc {
                wall_ms: 0,
                counter: 0,
            },
            payload: TxPayload::Advertise {
                encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(peer),
            },
        },
    );
    let _ = boom_state.insert_body(
        Tag::from_bytes([0x56; 32]),
        DurableBody {
            conversation_id: cid,
            hlc: Hlc {
                wall_ms: 0,
                counter: 0,
            },
            payload: TxPayload::Ack {
                ratchet_ack: peer_hash,
            },
        },
    );
    let boom_len = boom_state.tx_count();
    boom.post_handshake_packets(&mut boom_state, &rng, cid, &secret, notice_tx)
        .expect("boom");
    assert_eq!(boom_state.tx_count(), boom_len);
    boom_state.put_dm(
        uid,
        iid,
        dm,
        super::super::state::IdentityNode::direct(dm_secret, cid),
    );
    let boom_pk = vec![6u8; 32];
    let boom_hash = Tag::from_bytes(boom.suite.hash().hash(&boom_pk));
    boom_state
        .insert_body(
            Tag::from_bytes([0x55; 32]),
            DurableBody {
                conversation_id: dm,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Advertise {
                    encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(boom_pk),
                },
            },
        )
        .expect("boom-ad");
    boom_state
        .insert_body(
            Tag::from_bytes([0x56; 32]),
            DurableBody {
                conversation_id: dm,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Ack {
                    ratchet_ack: boom_hash,
                },
            },
        )
        .expect("boom-ack");
    boom_state.established_mut(dm).expect("c").ratchet.since = 50;
    assert!(
        boom.mint_if_owed(&mut boom_state, &rng, dm, &dm_secret)
            .expect("boom-mint")
            .is_none()
    );

    let mut short = Engine::new(
        suite_with_kem(Arc::new(ShortWrap)),
        engine.defaults().clone(),
    );
    let wrapped = short
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("swrap");
    let mut short_state = invited.state.clone();
    short_state.put_dm(
        uid,
        iid,
        dm,
        super::super::state::IdentityNode::direct(dm_secret, cid),
    );
    let old_pk = vec![8u8; 32];
    let new_pk = vec![9u8; 32];
    short_state
        .established_mut(dm)
        .expect("c")
        .ratchet
        .known
        .push(KnownShared {
            wrap_tx: Tag::from_bytes([0x59; 32]),
            shared: Secret::from_bytes([8; 32]),
            ct_hash: Tag::from_bytes([0x5a; 32]),
            from_us: true,
            encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(old_pk.clone()),
        });
    short_state
        .insert_body(
            Tag::from_bytes([0x57; 32]),
            DurableBody {
                conversation_id: dm,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Advertise {
                    encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(old_pk),
                },
            },
        )
        .expect("tx");
    short_state
        .insert_body(
            Tag::from_bytes([0x58; 32]),
            DurableBody {
                conversation_id: dm,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Ack {
                    ratchet_ack: Tag::from_bytes(engine.suite.hash().hash(&[8u8; 32])),
                },
            },
        )
        .expect("tx");
    short_state
        .insert_body(
            Tag::from_bytes([0x5b; 32]),
            DurableBody {
                conversation_id: dm,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Advertise {
                    encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(new_pk.clone()),
                },
            },
        )
        .expect("tx");
    short_state
        .insert_body(
            Tag::from_bytes([0x5c; 32]),
            DurableBody {
                conversation_id: dm,
                hlc: Hlc {
                    wall_ms: 0,
                    counter: 0,
                },
                payload: TxPayload::Ack {
                    ratchet_ack: Tag::from_bytes(engine.suite.hash().hash(&new_pk)),
                },
            },
        )
        .expect("tx");
    short_state.established_mut(dm).expect("c").ratchet.since = 50;
    let unused_before = short_state.established(dm).expect("c").ratchet.unused.len();
    short
        .mint_if_owed(&mut short_state, &rng, dm, &dm_secret)
        .expect("short");
    assert!(short_state.established(dm).expect("c").ratchet.unused.len() > unused_before);

    let b64 = engine.suite.b64u();
    let z = super::super::super::codec::bstr(b64, &[0u8; 32]);
    let mut parsed = EngineState::new();
    let dm = |ratchet: Json| {
        Json::Array(vec![Json::Object(vec![
            ("user_id".into(), z.clone()),
            (
                "identities".into(),
                Json::Array(vec![Json::Object(vec![
                    ("identity_id".into(), z.clone()),
                    ("name".into(), Json::Null),
                    ("pic".into(), Json::Null),
                    (
                        "conversations".into(),
                        Json::Array(vec![Json::Object(vec![
                            ("conversation_id".into(), z.clone()),
                            (
                                "direct_message".into(),
                                Json::Object(vec![
                                    ("secret".into(), z.clone()),
                                    ("parent".into(), z.clone()),
                                ]),
                            ),
                            ("ratchet".into(), ratchet),
                        ])]),
                    ),
                ])]),
            ),
        ])])
    };
    for ratchet in [
        Json::Number(1),
        Json::Object(vec![("since".into(), Json::Bool(true))]),
        Json::Object(vec![
            ("since".into(), Json::Number(1)),
            ("minted".into(), Json::Number(1)),
        ]),
        Json::Object(vec![
            ("since".into(), Json::Number(1)),
            ("minted".into(), Json::Array(vec![Json::Number(1)])),
        ]),
        Json::Object(vec![
            ("since".into(), Json::Number(1)),
            ("minted".into(), Json::Array(Vec::new())),
            ("unused".into(), Json::Number(1)),
        ]),
        Json::Object(vec![
            ("since".into(), Json::Number(1)),
            ("minted".into(), Json::Array(Vec::new())),
            ("unused".into(), Json::Array(vec![Json::Number(1)])),
        ]),
        Json::Object(vec![
            ("since".into(), Json::Number(1)),
            ("minted".into(), Json::Array(Vec::new())),
            ("unused".into(), Json::Array(vec![Json::Object(vec![])])),
        ]),
        Json::Object(vec![
            ("since".into(), Json::Number(1)),
            ("minted".into(), Json::Array(Vec::new())),
            ("unused".into(), Json::Array(Vec::new())),
            ("known".into(), Json::Number(1)),
        ]),
        Json::Object(vec![
            ("since".into(), Json::Number(1)),
            ("minted".into(), Json::Array(Vec::new())),
            ("unused".into(), Json::Array(Vec::new())),
            ("known".into(), Json::Array(vec![Json::Number(1)])),
        ]),
        Json::Object(vec![
            ("since".into(), Json::Number(1)),
            ("minted".into(), Json::Array(Vec::new())),
            ("unused".into(), Json::Array(Vec::new())),
            (
                "known".into(),
                Json::Array(vec![Json::Object(vec![(
                    "from_us".into(),
                    Json::Number(1),
                )])]),
            ),
        ]),
    ] {
        assert!(super::super::fold_tree::install_users(b64, &mut parsed, &dm(ratchet)).is_err());
    }
    struct HugeCompress;
    impl crate::protocol::v1::Compress for HugeCompress {
        fn compress(&self, _data: &[u8]) -> Vec<u8> {
            vec![0; 10_000]
        }
        fn decompress(
            &self,
            data: &[u8],
            _limit: usize,
        ) -> Result<Vec<u8>, crate::protocol::v1::CompressError> {
            Ok(data.to_vec())
        }
    }
    let _ = crate::protocol::v1::Compress::decompress(&HugeCompress, &[1, 2], 8).expect("dec");
    let mut huge = Engine::new(
        crate::protocol::v1::Suite::new(
            Arc::new(crate::protocol::v1::fixtures::XorHmac),
            Arc::new(HugeCompress),
            Arc::new(crate::protocol::v1::fixtures::HexB64),
            Arc::new(crate::protocol::v1::fixtures::XorAead),
            Arc::new(crate::protocol::v1::fixtures::DetJson),
            Arc::new(crate::protocol::v1::fixtures::EchoKem),
            Arc::new(crate::protocol::v1::fixtures::EchoSign),
            Arc::new(crate::protocol::v1::fixtures::XorHash),
            Arc::new(crate::protocol::v1::fixtures::EchoArgon),
        ),
        engine.defaults().clone(),
    );
    huge.wrap_dek(
        EngineState::new(),
        &rng,
        Policy::Classic,
        &UnlockSecret::Passphrase("passpass".into()),
    )
    .expect("hwrap");
    let mut huge_state = invited.state.clone();
    assert_eq!(
        huge.post_handshake_packets(&mut huge_state, &rng, cid, &secret, notice_tx)
            .unwrap_err(),
        EngineError::BodyTooLarge
    );
}
