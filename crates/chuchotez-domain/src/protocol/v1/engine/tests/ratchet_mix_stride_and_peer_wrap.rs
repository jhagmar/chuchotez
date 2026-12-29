//! ratchet mix stride and peer wrap.

use super::support::established_pair;
use crate::protocol::v1::Tag;
use crate::protocol::v1::payload::{DurableBody, Hlc, TxPayload};

#[test]
fn mix_runs_on_the_eighth_durable_packet() {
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
    for i in 0..8 {
        pair.ada = pair
            .engine
            .send_text(pair.ada, &pair.rng, pair.ada_ids, &format!("mix-{i}"), None)
            .expect("send")
            .state;
    }
    let known = pair.ada.established(cid).expect("row").ratchet.known.len();
    assert_eq!(
        known, 7,
        "every 8th durable packet mixes when the FIFO holds 8 shareds"
    );
}

#[test]
fn established_ingest_unwraps_a_peer_wrap() {
    let mut pair = established_pair();
    for i in 0..40 {
        pair.bob
            .established_mut(pair.bob_ids.conversation_id)
            .expect("bob")
            .ratchet
            .since = 50;
        pair.bob = pair
            .engine
            .send_text(pair.bob, &pair.rng, pair.bob_ids, &format!("b{i}"), None)
            .expect("bob")
            .state;
        let bob_writes = pair.engine.poll(&pair.bob).expect("bp").write_durable;
        pair.bob = super::support::ack_all(&pair.engine, pair.bob);
        pair.ada =
            super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &bob_writes);
        pair.ada.cover_last_acks();
        pair.bob.cover_last_acks();
        pair.ada
            .established_mut(pair.ada_ids.conversation_id)
            .expect("ada")
            .ratchet
            .since = 50;
        pair.ada = pair
            .engine
            .send_text(pair.ada, &pair.rng, pair.ada_ids, &format!("n{i}"), None)
            .expect("ada")
            .state;
        let ada_writes = pair.engine.poll(&pair.ada).expect("ap").write_durable;
        pair.ada = super::support::ack_all(&pair.engine, pair.ada);
        pair.bob =
            super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &ada_writes);
        pair.ada.cover_last_acks();
        pair.bob.cover_last_acks();
        if pair
            .bob
            .established(pair.bob_ids.conversation_id)
            .expect("row")
            .ratchet
            .known
            .iter()
            .any(|row| !row.from_us)
        {
            break;
        }
    }
    let bob_cid = pair.bob_ids.conversation_id;
    pair.ada
        .established_mut(pair.ada_ids.conversation_id)
        .expect("ada")
        .ratchet
        .since = 50;
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "wrap", None)
        .expect("wrap")
        .state;
    let wrap_writes = pair.engine.poll(&pair.ada).expect("wp").write_durable;
    pair.ada = super::support::ack_all(&pair.engine, pair.ada);
    pair.bob = super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &wrap_writes);
    assert!(
        pair.bob
            .established(bob_cid)
            .expect("row")
            .ratchet
            .known
            .iter()
            .any(|row| !row.from_us),
        "established ingest unwraps a peer TxWrap into ratchet.known"
    );
}
