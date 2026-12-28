//! A roster ingested on GroupOffer keeps the invite channels.

use super::support::{ack_all, established_pair, ingest_durable, signing_secret};
use crate::protocol::Rng;
use crate::protocol::v1::payload::{GroupMember, TxGroupRoster, TxPayload};
use crate::protocol::v1::{
    Address, Conversation, Defaults, DurableChannel, GroupQuery, Kind, NotificationPrivacy,
};

#[test]
fn offer_roster_keeps_invite_channels() {
    let mut pair = established_pair();
    let channel = DurableChannel::new(
        Kind::try_from("https").expect("k"),
        Address::try_from("https://relay.example/g").expect("a"),
    );
    let defaults = Defaults::try_new(
        vec![channel.clone()],
        Vec::new(),
        true,
        true,
        true,
        None,
        false,
        NotificationPrivacy::Name,
    )
    .expect("d");
    pair.ada = pair
        .engine
        .set_defaults(pair.ada, &pair.rng, defaults)
        .expect("set")
        .state;
    let (grouped, gid) = pair
        .engine
        .create_group(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id],
            "Team",
            None,
        )
        .expect("group");
    pair.ada = grouped.state;
    let invite_writes = pair.engine.poll(&pair.ada).expect("i").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &invite_writes);
    match pair
        .engine
        .get_conversation(&pair.bob, pair.ie_uid, pair.ie_iid, gid)
        .expect("offer")
    {
        Conversation::Group(GroupQuery::GroupOffer(_)) => {}
        other => panic!("{other:?}"),
    }
    let live = super::super::group::group_live(&pair.ada, gid).expect("owner");
    let (policy, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let (_, _, ada_sk) = signing_secret(&pair.ada, pair.uid, pair.iid);
    let mut members = live.members.clone();
    members.push(GroupMember {
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk),
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![7; 32]),
        send_tag_key: crate::protocol::v1::TagKey::from_bytes([8; 32]),
        eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([9; 32]),
    });
    let mut roster = TxGroupRoster {
        group_id: gid,
        epoch: 1,
        members,
        sig: vec![0; crate::protocol::v1::sign::sign_sig_len(policy)],
    };
    let json = crate::protocol::v1::codec::payload_to_json(
        pair.engine.suite.b64u(),
        &TxPayload::GroupRoster(roster.clone()),
    );
    let bytes = pair.engine.suite.canonical_json().encode(&json);
    roster.sig = pair
        .engine
        .suite
        .sign()
        .sign(policy, &ada_sk, &bytes, &pair.rng.random32())
        .expect("sig");
    pair.engine
        .on_group_payload(
            &mut pair.bob,
            &pair.rng,
            gid,
            &TxPayload::GroupRoster(roster),
            None,
        )
        .expect("roster");
    let kept = super::super::group::group_live(&pair.bob, gid).expect("live");
    assert_eq!(
        kept.persistents,
        vec![channel],
        "a roster on GroupOffer keeps the invite persistents"
    );
}
