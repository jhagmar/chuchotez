//! Apply of group leave, accept, and reject matches live ingest.

use super::support::{ack_all, established_pair, group_live_pair, ingest_durable};
use crate::protocol::v1::{Conversation, ConversationRef, GroupEnd, GroupQuery};

#[test]
fn apply_restores_group_leave_accept_and_reject() {
    let (mut pair, gid) = group_live_pair();
    pair.bob.persist_log.clear();
    pair.bob.cover_last_acks();
    let folded = pair.engine.fold(pair.bob.clone()).expect("fold");
    let left = pair
        .engine
        .leave_group(
            pair.bob.clone(),
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: gid,
            },
        )
        .expect("leave");
    let rec = left.persist()[0].clone();
    let restored = pair.engine.apply_folded(&folded.snapshot).expect("reload");
    let applied = pair.engine.apply(restored, &rec).expect("apply leave");
    match pair
        .engine
        .get_conversation(&applied, pair.ie_uid, pair.ie_iid, gid)
        .expect("q")
    {
        Conversation::Group(GroupQuery::GroupFailed(GroupEnd::Left)) => {}
        other => panic!("{other:?}"),
    }

    let mut offer_pair = established_pair();
    let (grouped, offer_gid) = offer_pair
        .engine
        .create_group(
            offer_pair.ada.clone(),
            &offer_pair.rng,
            offer_pair.uid,
            offer_pair.iid,
            &[offer_pair.ada_ids.conversation_id],
            "Team",
            None,
        )
        .expect("group");
    offer_pair.ada = grouped.state;
    let invites = offer_pair
        .engine
        .poll(&offer_pair.ada)
        .expect("i")
        .write_durable;
    offer_pair.ada = ack_all(&offer_pair.engine, offer_pair.ada);
    offer_pair.bob = ingest_durable(
        &mut offer_pair.engine,
        &offer_pair.rng,
        offer_pair.bob,
        &invites,
    );
    offer_pair.bob.persist_log.clear();
    offer_pair.bob.cover_last_acks();
    let offer_fold = offer_pair
        .engine
        .fold(offer_pair.bob.clone())
        .expect("fold offer");
    let accepted = offer_pair
        .engine
        .accept_group(
            offer_pair.bob.clone(),
            &offer_pair.rng,
            ConversationRef {
                user_id: offer_pair.ie_uid,
                identity_id: offer_pair.ie_iid,
                conversation_id: offer_gid,
            },
        )
        .expect("accept");
    let accept_rec = accepted.persist()[0].clone();
    let offer_restored = offer_pair
        .engine
        .apply_folded(&offer_fold.snapshot)
        .expect("reload offer");
    let accepted_apply = offer_pair
        .engine
        .apply(offer_restored, &accept_rec)
        .expect("apply accept");
    match offer_pair
        .engine
        .get_conversation(
            &accepted_apply,
            offer_pair.ie_uid,
            offer_pair.ie_iid,
            offer_gid,
        )
        .expect("aq")
    {
        Conversation::Group(GroupQuery::GroupEstablished(_)) => {}
        other => panic!("{other:?}"),
    }

    let mut reject_pair = established_pair();
    let (grouped, reject_gid) = reject_pair
        .engine
        .create_group(
            reject_pair.ada.clone(),
            &reject_pair.rng,
            reject_pair.uid,
            reject_pair.iid,
            &[reject_pair.ada_ids.conversation_id],
            "Team",
            None,
        )
        .expect("group");
    reject_pair.ada = grouped.state;
    let invites = reject_pair
        .engine
        .poll(&reject_pair.ada)
        .expect("i")
        .write_durable;
    reject_pair.ada = ack_all(&reject_pair.engine, reject_pair.ada);
    reject_pair.bob = ingest_durable(
        &mut reject_pair.engine,
        &reject_pair.rng,
        reject_pair.bob,
        &invites,
    );
    reject_pair.bob.persist_log.clear();
    reject_pair.bob.cover_last_acks();
    let reject_fold = reject_pair
        .engine
        .fold(reject_pair.bob.clone())
        .expect("fold reject");
    let rejected = reject_pair
        .engine
        .reject_group(
            reject_pair.bob.clone(),
            &reject_pair.rng,
            ConversationRef {
                user_id: reject_pair.ie_uid,
                identity_id: reject_pair.ie_iid,
                conversation_id: reject_gid,
            },
        )
        .expect("reject");
    let reject_rec = rejected.persist()[0].clone();
    let reject_restored = reject_pair
        .engine
        .apply_folded(&reject_fold.snapshot)
        .expect("reload reject");
    let rejected_apply = reject_pair
        .engine
        .apply(reject_restored, &reject_rec)
        .expect("apply reject");
    match reject_pair
        .engine
        .get_conversation(
            &rejected_apply,
            reject_pair.ie_uid,
            reject_pair.ie_iid,
            reject_gid,
        )
        .expect("rq")
    {
        Conversation::Group(GroupQuery::GroupFailed(GroupEnd::OfferRejected)) => {}
        other => panic!("{other:?}"),
    }
}
