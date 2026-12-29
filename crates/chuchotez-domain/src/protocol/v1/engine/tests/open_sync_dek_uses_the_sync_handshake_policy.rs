//! open_sync_dek uses the Sync handshake Notice Policy.

use super::support::ack_all;
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::TxPayload;
use crate::protocol::v1::{ConversationRef, EngineState, IdentityId, Policy, UnlockSecret, UserId};

#[test]
fn open_sync_dek_uses_the_sync_handshake_policy() {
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
    let (created, _) = engine.create_user(ticked.state, &rng).expect("user");
    let (invited, sid) = engine
        .create_sync_invite(
            created.state,
            &rng,
            Policy::Classic,
            1_800_000_000,
            "phone",
            None,
        )
        .expect("sinv");
    let ids = ConversationRef {
        user_id: UserId::from_bytes([0; 32]),
        identity_id: IdentityId::from_bytes([0; 32]),
        conversation_id: sid,
    };
    let ticket = engine
        .ticket_host_string(&invited.state, &ids)
        .expect("ticket");
    let notice_writes: Vec<_> = engine
        .poll(&invited.state)
        .expect("p")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let mut phone = ack_all(&engine, invited.state);

    let ie_tick = engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("ie tick");
    let (received, _) = engine
        .receive_sync_ticket(ie_tick.state, &rng, &ticket)
        .expect("recv");
    let named_ie = engine
        .set_device_name(received.state, &rng, "tablet")
        .expect("dn");
    let bodies: Vec<Vec<u8>> = notice_writes.iter().map(|w| w.2.clone()).collect();
    let minted = engine
        .ingest_list(
            named_ie.state,
            &rng,
            notice_writes[0].0.clone(),
            notice_writes[0].1,
            &bodies,
        )
        .expect("ing");
    let intro_writes: Vec<_> = engine
        .poll(&minted.state)
        .expect("ip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let mut tablet = ack_all(&engine, minted.state);
    let intro_bodies: Vec<Vec<u8>> = intro_writes.iter().map(|w| w.2.clone()).collect();
    let inv_minted = engine
        .ingest_list(
            phone,
            &rng,
            intro_writes[0].0.clone(),
            intro_writes[0].1,
            &intro_bodies,
        )
        .expect("iing");
    let inv_intro_writes: Vec<_> = engine
        .poll(&inv_minted.state)
        .expect("iip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    phone = ack_all(&engine, inv_minted.state);
    tablet = engine
        .ingest_list(
            tablet,
            &rng,
            inv_intro_writes[0].0.clone(),
            inv_intro_writes[0].1,
            &inv_intro_writes
                .iter()
                .map(|w| w.2.clone())
                .collect::<Vec<_>>(),
        )
        .expect("ieing")
        .state;
    tablet = engine
        .confirm_established(tablet, &rng, ids)
        .expect("ieconf")
        .state;
    let confirmed = engine.confirm_established(phone, &rng, ids).expect("conf");
    for write in confirmed.state.writes.clone() {
        if let Ok(ok) =
            engine.ingest_packet(tablet.clone(), &rng, write.channel, write.tag, &write.body)
        {
            tablet = ok.state;
        }
    }
    let ct = tablet
        .bodies()
        .into_iter()
        .find_map(|body| match body.payload {
            TxPayload::SyncDek { ct } => Some(ct),
            _ => None,
        })
        .expect("sync dek wrap");
    engine.lock();
    engine.open_sync_dek(&tablet, &ct).expect("first open");
    let uid = engine.list_users(&tablet).expect("users")[0];
    let (created, iid) = engine
        .create_identity(tablet, &rng, uid, Policy::Hybrid)
        .expect("hid");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Tab")
        .expect("name");
    let (invited_dm, _) = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("dm");
    engine.lock();
    engine
        .open_sync_dek(&invited_dm.state, &ct)
        .expect("openSyncDek uses the Sync handshake Policy");
}
