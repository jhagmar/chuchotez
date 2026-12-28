//! setDisplayName refuses an unknown identity.

use super::support::unlock_tick;
use crate::protocol::v1::{EngineError, IdentityId};

#[test]
fn set_display_name_refuses_unknown_identity() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    assert_eq!(
        engine
            .set_display_name(
                created.state,
                &rng,
                uid,
                IdentityId::from_bytes([9; 32]),
                "Ghost",
            )
            .unwrap_err(),
        EngineError::UnknownIds
    );
}
