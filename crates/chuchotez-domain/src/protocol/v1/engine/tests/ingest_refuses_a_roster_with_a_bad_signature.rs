//! Ingest refuses a roster whose signature does not check.

use super::support::{group_live_pair, signing_secret};
use crate::protocol::Rng;
use crate::protocol::v1::EngineError;
use crate::protocol::v1::chain::{join, mk, next_fragment, packed_tx, seal_packet, set_xor_for};
use crate::protocol::v1::payload::{ConversationSort, DurableBody, Hlc, TxGroupRoster, TxPayload};

#[test]
fn ingest_refuses_a_roster_with_a_bad_signature() {
    let (mut pair, gid) = group_live_pair();
    let live = super::super::group::group_live(&pair.ada, gid).expect("live");
    let (policy, ada_pk, _) = signing_secret(&pair.ada, pair.uid, pair.iid);
    let roster = TxGroupRoster {
        group_id: gid,
        epoch: live.epoch.saturating_add(1),
        members: live.members.clone(),
        sig: vec![0; crate::protocol::v1::sign::sign_sig_len(policy)],
    };
    let payload = TxPayload::GroupRoster(roster);
    let secret = pair.ada.established_secret(gid).expect("secret");
    let tx_id = pair.engine.tx_id(&secret, &payload);
    let body = DurableBody {
        conversation_id: gid,
        hlc: Hlc {
            wall_ms: 1_700_000_000_000,
            counter: 99,
        },
        payload,
    };
    let actor = crate::protocol::v1::Actor::signing(ada_pk.clone());
    let mut chain = pair
        .ada
        .established(gid)
        .and_then(|c| c.send.get(&actor).cloned())
        .unwrap_or_else(|| {
            join(
                pair.engine.suite.hmac(),
                &secret,
                ConversationSort::Group,
                &ada_pk,
            )
            .expect("join")
        });
    let mut packed = packed_tx(&pair.engine.suite, &body);
    let set_xor = set_xor_for(pair.ada.body_pairs(), gid);
    let mut sealed = Vec::new();
    let mut frag_i = 0u64;
    loop {
        let (plain, n) = next_fragment(
            &pair.engine.suite,
            &packed,
            tx_id,
            set_xor,
            chain.packet_seq.as_u64(),
            frag_i,
            actor.as_bytes(),
        )
        .expect("frag");
        let finished = matches!(
            plain,
            crate::protocol::v1::payload::PacketPlain::TxFragLast(_)
        );
        sealed.push(
            seal_packet(
                &pair.engine.suite,
                &pair.rng,
                &mk(pair.engine.suite.hmac(), &chain),
                &plain,
            )
            .expect("seal"),
        );
        chain = crate::protocol::v1::chain::step(pair.engine.suite.hmac(), &chain);
        packed = packed.get(n..).unwrap_or_default().to_vec();
        frag_i = frag_i.saturating_add(1);
        if finished {
            break;
        }
    }
    let owner = live
        .members
        .iter()
        .find(|member| member.signing_pk.as_bytes() == ada_pk.as_slice())
        .expect("owner");
    let tag = super::super::live::bin_tag(
        pair.engine.suite.hmac(),
        owner.send_tag_key,
        b"chuchotez/1/group-persist-bin",
        crate::protocol::v1::payload::time_bin(pair.ada.ticked.expect("tick")),
    );
    let err = pair
        .engine
        .ingest_list(
            pair.bob,
            &pair.rng,
            live.persistents[0].clone(),
            tag,
            &sealed,
        )
        .unwrap_err();
    assert_eq!(
        err,
        EngineError::MalformedPayload,
        "a roster whose signature does not check is refused"
    );
}
