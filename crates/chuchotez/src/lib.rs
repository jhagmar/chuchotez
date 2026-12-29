//! Chuchotez is a communications backend the app author does not operate.
//!
//! Construct a [`v1::Engine`] with [`v1::std_engine`] or
//! [`v1::Engine::new`] plus [`v1::std_suite`]. Keep [`v1::EngineState`] and
//! unlock a DEK. Supply [`Rng`] on every call that needs entropy.
//!
//! ```
//! use chuchotez::v1;
//! use chuchotez::{RANDOM32_LEN, Random32, Rng};
//!
//! struct HostRng;
//!
//! impl Rng for HostRng {
//!     fn random32(&self) -> Random32 {
//!         Random32::from_bytes([1; RANDOM32_LEN])
//!     }
//! }
//!
//! let persistents = vec![v1::DurableChannel::new(
//!     v1::Kind::try_from("nostr").expect("kind"),
//!     v1::Address::try_from("wss://relay.example").expect("addr"),
//! )];
//! let defaults = v1::Defaults::try_new(
//!     persistents,
//!     Vec::new(),
//!     true,
//!     true,
//!     true,
//!     None,
//!     false,
//!     v1::NotificationPrivacy::Name,
//! )
//! .expect("defaults");
//! let mut engine = v1::std_engine(defaults);
//! let rng = HostRng;
//! let wrapped = engine
//!     .wrap_dek(v1::EngineState::new(), &rng, v1::Policy::Classic, &v1::UnlockSecret::Passphrase("passpass".into()))
//!     .expect("wrap");
//! let ticked = engine
//!     .tick(wrapped.state, 1_700_000_000)
//!     .expect("tick");
//! let (created, user_id) = engine.create_user(ticked.state, &rng).expect("user");
//! let (created, identity_id) = engine
//!     .create_identity(created.state, &rng, user_id, v1::Policy::Classic)
//!     .expect("identity");
//! let (invited, conversation_id) = engine
//!     .create_invite(created.state, &rng, user_id, identity_id, 1_700_003_600, None)
//!     .expect("invite");
//! let ids = v1::ConversationRef {
//!     user_id,
//!     identity_id,
//!     conversation_id,
//! };
//! let ticket = engine
//!     .ticket_host_string(&invited.state, &ids)
//!     .expect("ticket");
//! assert!(!ticket.is_empty());
//! ```

pub use chuchotez_adapters::{
    AesGcm, Base64Ct, Deflate, LibcruxHmac, LibcruxKem, LibcruxSha256, LibcruxSign, Rfc8785,
    RustcryptoArgon2id, nfc,
};
pub use chuchotez_domain::{Policy, RANDOM32_LEN, Random32, Random32Bytes, Rng, VERSION, protocol};

/// First on-wire layout: engine and portable adapters.
pub mod v1 {
    pub use chuchotez_adapters::v1::{std_engine, std_suite};
    pub use chuchotez_domain::v1::*;
}

#[cfg(test)]
mod tests {
    use super::v1;
    use super::{RANDOM32_LEN, Random32, Rng};
    use std::cell::Cell;

    struct HostRng;

    impl Rng for HostRng {
        fn random32(&self) -> Random32 {
            Random32::from_bytes([3; RANDOM32_LEN])
        }
    }

    struct CounterRng(Cell<u64>);

    impl Rng for CounterRng {
        fn random32(&self) -> Random32 {
            let i = self.0.get();
            self.0.set(i + 1);
            let mut bytes = [0u8; RANDOM32_LEN];
            bytes[RANDOM32_LEN - 8..].copy_from_slice(&i.to_be_bytes());
            Random32::from_bytes(bytes)
        }
    }

    fn sample_defaults() -> v1::Defaults {
        let persistents = vec![v1::DurableChannel::new(
            v1::Kind::try_from("nostr").expect("kind"),
            v1::Address::try_from("wss://relay.example").expect("addr"),
        )];
        v1::Defaults::try_new(
            persistents,
            Vec::new(),
            true,
            true,
            true,
            None,
            false,
            v1::NotificationPrivacy::Name,
        )
        .expect("defaults")
    }

    #[test]
    fn host_keeps_engine_and_engine_state() {
        let mut engine = v1::std_engine(sample_defaults());
        let rng = HostRng;
        let wrapped = engine
            .wrap_dek(
                v1::EngineState::new(),
                &rng,
                v1::Policy::Classic,
                &v1::UnlockSecret::Passphrase("passpass".into()),
            )
            .expect("wrap");
        let ticked = engine.tick(wrapped.state, 1_700_000_000).expect("tick");
        let (created, user_id) = engine.create_user(ticked.state, &rng).expect("user");
        let (created, identity_id) = engine
            .create_identity(created.state, &rng, user_id, v1::Policy::Classic)
            .expect("identity");
        let users = engine.list_users(&created.state).expect("users");
        assert_eq!(users[0], user_id);
        let ids = engine
            .list_identities(&created.state, user_id)
            .expect("ids");
        assert_eq!(ids[0], identity_id);
        engine.lock();
        assert!(format!("{engine:?}").contains("locked"));
    }

    #[test]
    fn book_describes_shipped_live_path_and_group_mint() {
        let book = include_str!("../../../docs/book.md");
        assert!(
            !book.contains("Live-path sends and group mint wait on later slices."),
            "book.md describes shipped live-path sends and group mint"
        );
    }

    #[test]
    fn std_engine_ingests_invite_notice() {
        let mut engine = v1::std_engine(sample_defaults());
        let rng = CounterRng(Cell::new(0));
        let wrapped = engine
            .wrap_dek(
                v1::EngineState::new(),
                &rng,
                v1::Policy::Classic,
                &v1::UnlockSecret::Passphrase("passpass".into()),
            )
            .expect("wrap");
        let ticked = engine.tick(wrapped.state, 1_700_000_000).expect("tick");
        let (created, user_id) = engine.create_user(ticked.state, &rng).expect("user");
        let (created, identity_id) = engine
            .create_identity(created.state, &rng, user_id, v1::Policy::Classic)
            .expect("identity");
        let (invited, conversation_id) = engine
            .create_invite(
                created.state,
                &rng,
                user_id,
                identity_id,
                1_800_000_000,
                None,
            )
            .expect("invite");
        let ids = v1::ConversationRef {
            user_id,
            identity_id,
            conversation_id,
        };
        let ticket = engine
            .ticket_host_string(&invited.state, &ids)
            .expect("ticket");
        let poll = engine.poll(&invited.state).expect("poll");
        let write = &poll.write_durable[0];
        let bodies: Vec<Vec<u8>> = poll.write_durable.iter().map(|w| w.body.clone()).collect();
        let invitee = engine
            .tick(v1::EngineState::new(), 1_700_000_000)
            .expect("itick");
        let (ie_user, ie_uid) = engine.create_user(invitee.state, &rng).expect("iu");
        let (ie_id, ie_iid) = engine
            .create_identity(ie_user.state, &rng, ie_uid, v1::Policy::Classic)
            .expect("ii");
        let (received, _) = engine
            .receive_ticket(ie_id.state, &rng, ie_uid, ie_iid, &ticket)
            .expect("recv");
        let ingested = engine
            .ingest_list(
                received.state,
                &rng,
                write.channel.clone(),
                write.tag,
                &bodies,
            )
            .expect("ingest");
        let rows = engine
            .list_conversations(&ingested.state, ie_uid, ie_iid)
            .expect("rows");
        let invite_received = matches!(
            rows[0].conversation,
            v1::Conversation::HandshakeDm(v1::Handshake::Invitee(
                v1::HandshakeInvitee::InviteReceived {
                    policy: v1::Policy::Classic,
                    ..
                }
            ))
        );
        assert!(invite_received);
    }

    fn ack_all(engine: &v1::Engine, mut state: v1::EngineState) -> v1::EngineState {
        loop {
            let poll = engine.poll(&state).expect("poll");
            if poll.write_durable.is_empty() {
                return state;
            }
            for w in poll.write_durable {
                state = engine
                    .write_ack(state, w.channel, w.tag, &w.body)
                    .expect("ack")
                    .state;
            }
        }
    }

    #[test]
    fn std_engine_opens_chat_packets_whose_deflate_ends_in_zero() {
        let mut engine = v1::std_engine(sample_defaults());
        let rng = CounterRng(Cell::new(0));
        let wrapped = engine
            .wrap_dek(
                v1::EngineState::new(),
                &rng,
                v1::Policy::Classic,
                &v1::UnlockSecret::Passphrase("passpass".into()),
            )
            .expect("wrap");
        let now = 1_700_000_000;
        let ticked = engine.tick(wrapped.state, now).expect("tick");
        let (created, uid) = engine.create_user(ticked.state, &rng).expect("user");
        let (created, iid) = engine
            .create_identity(created.state, &rng, uid, v1::Policy::Classic)
            .expect("id");
        let named = engine
            .set_display_name(created.state, &rng, uid, iid, "Ada")
            .expect("name");
        let (invited, cid) = engine
            .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
            .expect("inv");
        let ids = v1::ConversationRef {
            user_id: uid,
            identity_id: iid,
            conversation_id: cid,
        };
        let ticket = engine.ticket_host_string(&invited.state, &ids).expect("t");
        let notice: Vec<_> = engine.poll(&invited.state).expect("p").write_durable;
        let mut ada = ack_all(&engine, invited.state);
        let ie_tick = engine.tick(v1::EngineState::new(), now).expect("it");
        let (ie_user, ie_uid) = engine.create_user(ie_tick.state, &rng).expect("iu");
        let (ie_id, ie_iid) = engine
            .create_identity(ie_user.state, &rng, ie_uid, v1::Policy::Classic)
            .expect("ii");
        let ie_named = engine
            .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
            .expect("in");
        let (received, _) = engine
            .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket)
            .expect("recv");
        let notice_bodies: Vec<_> = notice.iter().map(|w| w.body.clone()).collect();
        let minted = engine
            .ingest_list(
                received.state,
                &rng,
                notice[0].channel.clone(),
                notice[0].tag,
                &notice_bodies,
            )
            .expect("notice");
        let intro: Vec<_> = engine.poll(&minted.state).expect("ip").write_durable;
        let mut bob = ack_all(&engine, minted.state);
        let intro_bodies: Vec<_> = intro.iter().map(|w| w.body.clone()).collect();
        ada = engine
            .ingest_list(
                ada,
                &rng,
                intro[0].channel.clone(),
                intro[0].tag,
                &intro_bodies,
            )
            .expect("intro")
            .state;
        let owner_intro: Vec<_> = engine.poll(&ada).expect("oip").write_durable;
        ada = ack_all(&engine, ada);
        let owner_bodies: Vec<_> = owner_intro.iter().map(|w| w.body.clone()).collect();
        bob = engine
            .ingest_list(
                bob,
                &rng,
                owner_intro[0].channel.clone(),
                owner_intro[0].tag,
                &owner_bodies,
            )
            .expect("ieintro")
            .state;
        let ie_ids = v1::ConversationRef {
            user_id: ie_uid,
            identity_id: ie_iid,
            conversation_id: cid,
        };
        bob = engine
            .confirm_established(bob, &rng, ie_ids)
            .expect("ieconf")
            .state;
        ada = engine
            .confirm_established(ada, &rng, ids)
            .expect("conf")
            .state;
        let child = engine
            .list_conversations(&ada, uid, iid)
            .expect("list")
            .into_iter()
            .find_map(|row| match row.conversation {
                v1::Conversation::DirectMessage(_) => Some(row.conversation_id),
                _ => None,
            })
            .expect("child");
        let bob_child = engine
            .list_conversations(&bob, ie_uid, ie_iid)
            .expect("blist")
            .into_iter()
            .find_map(|row| match row.conversation {
                v1::Conversation::DirectMessage(_) => Some(row.conversation_id),
                _ => None,
            })
            .expect("bchild");
        let ada_ids = v1::ConversationRef {
            user_id: uid,
            identity_id: iid,
            conversation_id: child,
        };
        for n in 0..400u32 {
            let sent = engine
                .send_text(ada, &rng, ada_ids, &format!("m{n}"), None)
                .expect("send");
            ada = sent.state;
            let writes: Vec<_> = engine.poll(&ada).expect("sp").write_durable;
            ada = ack_all(&engine, ada);
            for w in writes {
                bob = engine
                    .ingest_packet(bob, &rng, w.channel, w.tag, &w.body)
                    .expect("chat packet")
                    .state;
            }
        }
        let _ = bob_child;
    }
}
