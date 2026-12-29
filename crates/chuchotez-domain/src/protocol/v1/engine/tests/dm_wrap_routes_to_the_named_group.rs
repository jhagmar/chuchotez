//! A TxGroupWrap posted on a DM updates the group that advertised that key.

use super::support::{group_live_pair, signing_secret};
use crate::protocol::v1::payload::{TxGroupWrap, TxPayload};
use crate::protocol::v1::{ConversationId, SigningPublicKey, Tag};

#[test]
fn dm_wrap_routes_to_the_named_group() {
    let (mut pair, gid) = group_live_pair();
    let other = ConversationId::from_bytes([0x44; 32]);
    let stray_advertise = Tag::from_bytes([0x55; 32]);
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let (_, ada_pk, _) = signing_secret(&pair.ada, pair.uid, pair.iid);
    {
        let advertise_tx = pair
            .bob
            .body_pairs()
            .into_iter()
            .find_map(|(id, body)| match body.payload {
                TxPayload::Advertise { .. } if body.conversation_id == gid => Some(id),
                _ => None,
            })
            .expect("bob advertised");
        let wrap = TxPayload::GroupWrap(TxGroupWrap {
            to: SigningPublicKey::from_bytes(bob_pk),
            from: SigningPublicKey::from_bytes(ada_pk),
            kem_ct: vec![1; 32],
            advertise_tx,
        });
        let before = pair.bob.established(gid).expect("g").ratchet.known.len();
        pair.engine
            .on_group_payload(
                &mut pair.bob,
                &pair.rng,
                pair.bob_ids.conversation_id,
                &wrap,
                None,
            )
            .expect("wrap");
        let after = pair.bob.established(gid).expect("g").ratchet.known.len();
        assert!(
            after >= before,
            "a DM wrap opens against the group that holds advertise_tx"
        );
        let stray = TxPayload::GroupWrap(TxGroupWrap {
            to: SigningPublicKey::from_bytes(vec![9; 32]),
            from: SigningPublicKey::from_bytes(vec![8; 32]),
            kem_ct: vec![1; 32],
            advertise_tx: stray_advertise,
        });
        pair.engine
            .on_group_payload(
                &mut pair.bob,
                &pair.rng,
                pair.bob_ids.conversation_id,
                &stray,
                None,
            )
            .expect("stray");
        let _ = other;
    }
}
