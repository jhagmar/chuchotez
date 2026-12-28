//! Group invite, accept, reject, kick, and leave fill MutateOk.pings.

use super::support::{ack_all, established_pair, group_live_pair, ingest_durable};
use crate::protocol::v1::{ConversationPrefs, ConversationRef, NotificationPrivacy, Wake};

fn publish_wake(
    pair: &mut super::support::Pair,
    who_bob: bool,
    ids: ConversationRef,
    endpoint: &str,
) {
    let wake = Wake::try_new(endpoint, &[4; 65], &[5; 16], None).expect("wake");
    let prefs = ConversationPrefs {
        read_receipts: true,
        online_visible: true,
        send_typing: true,
        disappear_after: None,
        notification_privacy: NotificationPrivacy::Name,
        wake: Some(wake),
    };
    if who_bob {
        let set = pair
            .engine
            .set_conversation_prefs(pair.bob.clone(), &pair.rng, ids, prefs)
            .expect("bob prefs");
        pair.bob = set.state;
        let writes = pair.engine.poll(&pair.bob).expect("p").write_durable;
        pair.bob = ack_all(&pair.engine, pair.bob.clone());
        pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada.clone(), &writes);
    } else {
        let set = pair
            .engine
            .set_conversation_prefs(pair.ada.clone(), &pair.rng, ids, prefs)
            .expect("ada prefs");
        pair.ada = set.state;
        let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
        pair.ada = ack_all(&pair.engine, pair.ada.clone());
        pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob.clone(), &writes);
    }
}

#[test]
fn group_mutate_fills_wake_pings() {
    let mut pair = established_pair();
    let bob_ids = pair.bob_ids;
    publish_wake(&mut pair, true, bob_ids, "https://push.example/bob");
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
    assert!(
        grouped
            .pings()
            .iter()
            .any(|p| p.endpoint == "https://push.example/bob"),
        "create_group pings the invitee Wake"
    );
    pair.ada = grouped.state;
    let invite_writes = pair.engine.poll(&pair.ada).expect("i").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &invite_writes);
    let ada_ids = pair.ada_ids;
    publish_wake(&mut pair, false, ada_ids, "https://push.example/ada");
    let offer = pair
        .engine
        .list_conversations(&pair.bob, pair.ie_uid, pair.ie_iid)
        .expect("list")
        .into_iter()
        .find(|row| row.conversation_id == gid)
        .expect("offer");
    let accepted = pair
        .engine
        .accept_group(
            pair.bob.clone(),
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: offer.conversation_id,
            },
        )
        .expect("accept");
    assert!(
        accepted
            .pings()
            .iter()
            .any(|p| p.endpoint == "https://push.example/ada"),
        "accept_group pings the owner Wake"
    );

    let (mut live, gid) = group_live_pair();
    let live_ids = ConversationRef {
        user_id: live.uid,
        identity_id: live.iid,
        conversation_id: gid,
    };
    publish_wake(&mut live, false, live_ids, "https://push.example/ada-k");
    let group_ids = ConversationRef {
        user_id: live.uid,
        identity_id: live.iid,
        conversation_id: gid,
    };
    let (_, bob_pk, _) = super::support::signing_secret(&live.bob, live.ie_uid, live.ie_iid);
    let kicked = live
        .engine
        .kick_group_member(live.ada.clone(), &live.rng, group_ids, &bob_pk)
        .expect("kick");
    assert!(
        kicked
            .pings()
            .iter()
            .any(|p| p.endpoint == "https://push.example/ada-k"),
        "kick_group_member pings remaining members with Wake"
    );

    let (mut leaving, gid) = group_live_pair();
    let leaving_ids = ConversationRef {
        user_id: leaving.uid,
        identity_id: leaving.iid,
        conversation_id: gid,
    };
    publish_wake(
        &mut leaving,
        false,
        leaving_ids,
        "https://push.example/ada-g",
    );
    let left = leaving
        .engine
        .leave_group(
            leaving.bob.clone(),
            &leaving.rng,
            ConversationRef {
                user_id: leaving.ie_uid,
                identity_id: leaving.ie_iid,
                conversation_id: gid,
            },
        )
        .expect("leave");
    assert!(
        left.pings()
            .iter()
            .any(|p| p.endpoint == "https://push.example/ada-g"),
        "leave_group pings members with Wake"
    );

    let mut reject_pair = established_pair();
    let reject_ids = reject_pair.ada_ids;
    publish_wake(
        &mut reject_pair,
        false,
        reject_ids,
        "https://push.example/ada-r",
    );
    let (grouped, gid) = reject_pair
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
    let invite_writes = reject_pair
        .engine
        .poll(&reject_pair.ada)
        .expect("i")
        .write_durable;
    reject_pair.ada = ack_all(&reject_pair.engine, reject_pair.ada);
    reject_pair.bob = ingest_durable(
        &mut reject_pair.engine,
        &reject_pair.rng,
        reject_pair.bob,
        &invite_writes,
    );
    let rejected = reject_pair
        .engine
        .reject_group(
            reject_pair.bob,
            &reject_pair.rng,
            ConversationRef {
                user_id: reject_pair.ie_uid,
                identity_id: reject_pair.ie_iid,
                conversation_id: gid,
            },
        )
        .expect("reject");
    assert!(
        rejected
            .pings()
            .iter()
            .any(|p| p.endpoint == "https://push.example/ada-r"),
        "reject_group pings the owner Wake"
    );
}
