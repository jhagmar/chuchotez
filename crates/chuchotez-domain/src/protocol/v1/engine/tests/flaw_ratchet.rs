use super::support::established_pair;
use crate::protocol::v1::payload::{DurableBody, Hlc, TxPayload};
use crate::protocol::v1::{ConversationId, Policy, Tag};

#[test]
fn absorb_peer_wraps_binds_the_named_advertise() {
    let mut pair = established_pair();
    let cid = pair.ada_ids.conversation_id;
    let policy = Policy::Classic;
    let kem_len = crate::protocol::v1::kem_ct_len(policy);
    let first = Tag::from_bytes([0xa1; 32]);
    let second = Tag::from_bytes([0xa2; 32]);
    let wrap_tx = Tag::from_bytes([0xa3; 32]);
    {
        let chains = pair.ada.established_mut(cid).expect("row");
        chains.ratchet.unused.push(super::super::chains::UnusedSk {
            tx_id: first,
            pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1; 32]),
            sk: vec![1; 32],
        });
        chains.ratchet.unused.push(super::super::chains::UnusedSk {
            tx_id: second,
            pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![2; 32]),
            sk: vec![2; 32],
        });
    }
    pair.ada
        .insert_body(
            wrap_tx,
            DurableBody {
                conversation_id: cid,
                hlc: Hlc {
                    wall_ms: 1,
                    counter: 0,
                },
                payload: TxPayload::Wrap {
                    advertise_tx: Tag::from_bytes([0; 32]),
                    kem_ct: vec![9; kem_len],
                },
            },
        )
        .expect("wrap");
    pair.engine.absorb_peer_wraps(&mut pair.ada, cid);
    let unused: Vec<_> = pair
        .ada
        .established(cid)
        .expect("row")
        .ratchet
        .unused
        .iter()
        .map(|u| u.tx_id)
        .collect();
    assert!(
        unused.contains(&first) && unused.contains(&second),
        "a wrap that does not name its advertise leaves both unused keys in place"
    );
    let _ = ConversationId::from_bytes([0; 32]);
}

#[test]
fn ratchet_known_drops_after_the_wrap_is_mixed() {
    let mut pair = established_pair();
    let cid = pair.ada_ids.conversation_id;
    {
        let chains = pair.ada.established_mut(cid).expect("row");
        for i in 0..8u8 {
            chains
                .ratchet
                .known
                .push(super::super::chains::KnownShared {
                    wrap_tx: Tag::from_bytes([0xb1 + i; 32]),
                    shared: crate::protocol::v1::Secret::from_bytes([3 + i; 32]),
                    ct_hash: Tag::from_bytes([0xc1 + i; 32]),
                    from_us: true,
                    encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![4; 32]),
                });
        }
    }
    for i in 0..8u8 {
        pair.ada
            .insert_body(
                Tag::from_bytes([0xb1 + i; 32]),
                DurableBody {
                    conversation_id: cid,
                    hlc: Hlc {
                        wall_ms: 1,
                        counter: 0,
                    },
                    payload: TxPayload::Wrap {
                        advertise_tx: Tag::from_bytes([0; 32]),
                        kem_ct: vec![i; 32],
                    },
                },
            )
            .expect("wrap");
        pair.ada
            .insert_body(
                Tag::from_bytes([0xd1 + i; 32]),
                DurableBody {
                    conversation_id: cid,
                    hlc: Hlc {
                        wall_ms: 1,
                        counter: 0,
                    },
                    payload: TxPayload::Ack {
                        ratchet_ack: Tag::from_bytes([0xc1 + i; 32]),
                    },
                },
            )
            .expect("ack");
    }
    pair.ada.cover_last_acks();
    for i in 0..9 {
        pair.ada = pair
            .engine
            .send_text(pair.ada, &pair.rng, pair.ada_ids, &format!("mix-{i}"), None)
            .expect("send")
            .state;
    }
    let known = pair.ada.established(cid).expect("row").ratchet.known.len();
    assert_eq!(known, 7, "a mixed shared leaves ratchet.known");
}
