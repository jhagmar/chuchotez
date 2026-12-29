//! DM and Sync tickets.

use super::super::codec::{ticket_from_json, ticket_to_json};
use super::super::payload::{
    DurableBody, TICKET_MAX_UNCOMPRESSED, Ticket, TxNotice, TxPayload, time_bin,
};
use super::super::{
    ConversationId, DisplayName, DurableChannel, EngineError, IdentityId, KemSeed, Policy, Secret,
    UnixSeconds, UserId,
};
use super::party::{InviteePhase, InviterPhase};
use super::query::*;
use super::{Engine, EngineState};
use crate::protocol::Rng;
impl Engine {
    /// Create a DM invite. Posts sealed `PacketTxFragLast` (and `More`) of the
    /// `TxNotice` at InviteTag. Handshake packets carry empty `actor_id`.
    pub fn create_invite(
        &self,
        mut state: EngineState,
        rng: &dyn Rng,
        user_id: UserId,
        identity_id: IdentityId,
        expires: u64,
        persistents: Option<Vec<DurableChannel>>,
    ) -> Result<(MutateOk, ConversationId), EngineError> {
        let now = Self::require_tick(&state)?;
        if state.device.keys.is_none() {
            self.ensure_device_keys(&mut state, rng, Policy::Classic)?;
        }
        let expires = UnixSeconds::from_u64(expires);
        if expires <= now {
            return Err(EngineError::ExpiresNotAfterNow);
        }
        let defaults = self.get_defaults(&state)?;
        let persistents = persistents.unwrap_or_else(|| defaults.persistents().to_vec());
        super::super::defaults::check_channel_bounds(&persistents, &[])
            .map_err(|_| EngineError::ChannelBounds)?;
        if state.identity(user_id, identity_id).is_none() {
            return Err(EngineError::UnknownIds);
        }
        let identity_policy = self.identity_policy(&state, &user_id, &identity_id)?;
        let conversation_id = ConversationId::from(rng.random32());
        let secret = Secret::from(rng.random32());
        let ticket = Ticket {
            secret,
            persistents: persistents.clone(),
            expires,
        };
        let intake = self
            .suite
            .kem()
            .generate(
                identity_policy,
                &KemSeed::from_pair(rng.random32(), rng.random32()),
            )
            .map_err(|_| EngineError::MalformedPayload)?;
        let payload = TxPayload::Notice(TxNotice {
            policy: identity_policy,
            intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(
                intake.public_bytes().to_vec(),
            ),
            persistents: persistents.clone(),
            ephemerals: defaults.ephemerals().to_vec(),
            expires,
        });
        let tx_id = self.tx_id(&secret, &payload);
        let body = DurableBody {
            conversation_id,
            hlc: state.mint_hlc(now),
            payload,
        };
        state.put_dm_inviter(
            user_id,
            identity_id,
            conversation_id,
            InviterPhase::InviteCreated {
                ticket,
                intake,
                list_from: time_bin(now),
            },
        );
        let persist = self.persist_record(&state, state.next_seq, &body)?;
        state.persist_log.insert(state.next_seq, tx_id);
        state.next_seq = state.next_seq.saturating_add(1);
        state.insert_body(tx_id, body)?;
        #[rustfmt::skip]
        self.post_handshake_packets(&mut state, rng, conversation_id, &secret, tx_id)?;
        Ok((
            MutateOk {
                state,
                persist: vec![persist],
                pings: Vec::new(),
            },
            conversation_id,
        ))
    }

    pub(super) fn identity_policy(
        &self,
        state: &EngineState,
        user_id: &UserId,
        identity_id: &IdentityId,
    ) -> Result<Policy, EngineError> {
        state
            .bodies()
            .iter()
            .find_map(|tx| match &tx.payload {
                TxPayload::EngineCreateIdentity {
                    user_id: u,
                    identity_id: i,
                    policy,
                    ..
                } if u == user_id && i == identity_id => Some(*policy),
                _ => None,
            })
            .ok_or(EngineError::UnknownIds)
    }

    /// Ticket host string.
    pub fn ticket_host_string(
        &self,
        state: &EngineState,
        ids: &ConversationRef,
    ) -> Result<String, EngineError> {
        match state.scope_of(ids.conversation_id) {
            Some(super::state::ConversationScope::Identity { user, identity })
                if user == ids.user_id && identity == ids.identity_id => {}
            Some(super::state::ConversationScope::Device) => {}
            _ => return Err(EngineError::UnknownIds),
        }
        let ticket = state
            .ticket(ids.conversation_id)
            .ok_or(EngineError::UnknownIds)?;
        let json = ticket_to_json(self.suite.b64u(), ticket);
        let packed = self
            .suite
            .compress()
            .compress(&self.suite.canonical_json().encode(&json));
        (packed.len() <= TICKET_MAX_UNCOMPRESSED)
            .then_some(())
            .ok_or(EngineError::MalformedTicket)?;
        Ok(self.suite.b64u().encode(&packed))
    }

    /// Receive a ticket.
    pub fn receive_ticket(
        &self,
        mut state: EngineState,
        rng: &dyn Rng,
        user_id: UserId,
        identity_id: IdentityId,
        ticket_host_string: &str,
    ) -> Result<(MutateOk, ConversationId), EngineError> {
        let now = Self::require_tick(&state)?;
        if state.identity(user_id, identity_id).is_none() {
            return Err(EngineError::UnknownIds);
        }
        if state.device.keys.is_none() {
            self.ensure_device_keys(&mut state, rng, Policy::Classic)?;
        }
        let ticket = self.parse_ticket_host_string(ticket_host_string)?;
        if ticket.expires.as_u64() <= now.as_u64() {
            return Err(EngineError::MalformedTicket);
        }
        let conversation_id = ConversationId::from(rng.random32());
        state.put_dm_invitee(
            user_id,
            identity_id,
            conversation_id,
            InviteePhase::TicketReceived {
                ticket,
                list_from: time_bin(now),
            },
        );
        Ok((
            MutateOk {
                state,
                persist: Vec::new(),
                pings: Vec::new(),
            },
            conversation_id,
        ))
    }

    /// List users.
    pub fn list_users(&self, state: &EngineState) -> Result<Vec<UserId>, EngineError> {
        Ok(state.users.keys().copied().collect())
    }

    /// List identities.
    pub fn list_identities(
        &self,
        state: &EngineState,
        user_id: UserId,
    ) -> Result<Vec<IdentityId>, EngineError> {
        Ok(state
            .users
            .get(&user_id)
            .map(|user| {
                user.identities
                    .iter()
                    .filter(|(_, ident)| !ident.deleted)
                    .map(|(id, _)| *id)
                    .collect()
            })
            .unwrap_or_default())
    }

    /// Create a Sync invite. Posts sealed `PacketTxFragLast` (and `More`) of
    /// the `TxNotice` at InviteTag with empty `actor_id`.
    pub fn create_sync_invite(
        &self,
        mut state: EngineState,
        rng: &dyn Rng,
        policy: Policy,
        expires: u64,
        device_name: &str,
        persistents: Option<Vec<DurableChannel>>,
    ) -> Result<(MutateOk, ConversationId), EngineError> {
        let now = Self::require_tick(&state)?;
        if state.users.values().any(|user| {
            user.identities
                .iter()
                .any(|(id, row)| !row.deleted && state.display_name(*id).is_none())
        }) {
            return Err(EngineError::WrongPhase);
        }
        self.ensure_device_keys(&mut state, rng, policy)?;
        if sync_peer_count(&state) >= 4 {
            return Err(EngineError::MemberCap);
        }
        let expires = UnixSeconds::from_u64(expires);
        if expires <= now {
            return Err(EngineError::ExpiresNotAfterNow);
        }
        let name =
            DisplayName::try_from(device_name).map_err(|_| EngineError::MalformedDisplayName)?;
        let defaults = self.get_defaults(&state)?;
        let persistents = persistents.unwrap_or_else(|| defaults.persistents().to_vec());
        super::super::defaults::check_channel_bounds(&persistents, &[])
            .map_err(|_| EngineError::ChannelBounds)?;
        let conversation_id = ConversationId::from(rng.random32());
        let secret = Secret::from(rng.random32());
        let intake = self
            .suite
            .kem()
            .generate(policy, &KemSeed::from_pair(rng.random32(), rng.random32()))
            .map_err(|_| EngineError::MalformedPayload)?;
        let payload = TxPayload::Notice(TxNotice {
            policy,
            intake_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(
                intake.public_bytes().to_vec(),
            ),
            persistents: persistents.clone(),
            ephemerals: defaults.ephemerals().to_vec(),
            expires,
        });
        let tx_id = self.tx_id(&secret, &payload);
        let body = DurableBody {
            conversation_id,
            hlc: state.mint_hlc(now),
            payload,
        };
        let ticket = Ticket {
            secret,
            persistents: persistents.clone(),
            expires,
        };
        state.put_sync_inviter(
            conversation_id,
            InviterPhase::InviteCreated {
                ticket,
                intake,
                list_from: time_bin(now),
            },
        );
        let persist = self.persist_record(&state, state.next_seq, &body)?;
        state.persist_log.insert(state.next_seq, tx_id);
        state.next_seq = state.next_seq.saturating_add(1);
        state.insert_body(tx_id, body)?;
        state.device.name = Some(name);
        #[rustfmt::skip]
        self.post_handshake_packets(&mut state, rng, conversation_id, &secret, tx_id)?;
        Ok((
            MutateOk {
                state,
                persist: vec![persist],
                pings: Vec::new(),
            },
            conversation_id,
        ))
    }

    /// Receive a Sync ticket on an empty engine.
    pub fn receive_sync_ticket(
        &self,
        state: EngineState,
        rng: &dyn Rng,
        ticket_host_string: &str,
    ) -> Result<(MutateOk, ConversationId), EngineError> {
        if !state.users.is_empty() {
            return Err(EngineError::EmptyEngineRequired);
        }
        let now = Self::require_tick(&state)?;
        let mut state = state;
        let ticket = self.parse_ticket_host_string(ticket_host_string)?;
        if ticket.expires.as_u64() <= now.as_u64() {
            return Err(EngineError::MalformedTicket);
        }
        let conversation_id = ConversationId::from(rng.random32());
        state.put_sync_invitee(
            conversation_id,
            InviteePhase::TicketReceived {
                ticket,
                list_from: time_bin(now),
            },
        );
        Ok((
            MutateOk {
                state,
                persist: Vec::new(),
                pings: Vec::new(),
            },
            conversation_id,
        ))
    }
    pub(super) fn parse_ticket_host_string(
        &self,
        ticket_host_string: &str,
    ) -> Result<Ticket, EngineError> {
        if ticket_host_string.len() > super::super::limits::TICKET_HOST_MAX_LEN {
            return Err(EngineError::MalformedTicket);
        }
        let packed = self
            .suite
            .b64u()
            .decode(ticket_host_string)
            .map_err(|_| EngineError::MalformedTicket)?;
        let canonical = self
            .suite
            .compress()
            .decompress(&packed, TICKET_MAX_UNCOMPRESSED)
            .map_err(|_| EngineError::MalformedTicket)?;
        let json = self
            .suite
            .canonical_json()
            .decode(&canonical)
            .map_err(|_| EngineError::MalformedTicket)?;
        ticket_from_json(self.suite.b64u(), &json).map_err(|_| EngineError::MalformedTicket)
    }
}

fn sync_peer_count(state: &EngineState) -> usize {
    state
        .device
        .conversations
        .iter()
        .filter(|(cid, node)| match &node.kind {
            super::party::DeviceConversation::Synchronization { .. } => true,
            super::party::DeviceConversation::SyncHandshake { .. } => {
                state.child_of(**cid).is_none()
            }
        })
        .count()
}
