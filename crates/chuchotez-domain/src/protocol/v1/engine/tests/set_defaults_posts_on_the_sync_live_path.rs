//! set_defaults posts EngineSetDefaults on the Sync live path.

use super::support::{ingest_durable, sync_after_user};
use crate::protocol::v1::Defaults;
use crate::protocol::v1::payload::TxPayload;

#[test]
fn set_defaults_posts_on_the_sync_live_path() {
    let (mut engine, rng, phone, tablet, _) = sync_after_user();
    let before = tablet
        .bodies()
        .iter()
        .filter(|body| matches!(body.payload, TxPayload::EngineSetDefaults { .. }))
        .count();
    let defaults = engine.get_defaults(&phone).expect("d");
    let defaults = Defaults::try_new(
        defaults.persistents().to_vec(),
        defaults.ephemerals().to_vec(),
        defaults.read_receipts(),
        defaults.online_visible(),
        defaults.send_typing(),
        Some(9),
        defaults.publish_wake(),
        defaults.notification_privacy(),
    )
    .expect("d2");
    let updated = engine.set_defaults(phone, &rng, defaults).expect("set");
    let writes = engine.poll(&updated.state).expect("p");
    let tablet = ingest_durable(&mut engine, &rng, tablet, &writes.write_durable);
    let after = tablet
        .bodies()
        .iter()
        .filter(|body| matches!(body.payload, TxPayload::EngineSetDefaults { .. }))
        .count();
    assert!(
        after > before,
        "the peer Sync row stores the new EngineSetDefaults"
    );
}
