//! Group create, offer, accept, roster, kick, and leave.

use super::super::codec::payload_to_json;
use super::super::hmac::{HmacSha256Key, expand};
use super::super::payload::{
    GroupMember, PACKET_NONCE_LEN, TxGroupInvite, TxGroupRoster, TxGroupWrap, TxPayload,
};
use super::super::sign::sign_sig_len;
use super::super::{
    AeadKey, AeadNonce, ConversationId, DisplayName, EngineError, IdentityId, KemSeed, Policy,
    ProfilePic, Secret, SigningPublicKey, Tag, TagKey, UserId,
};
use super::helpers::{invitee_intro_for, inviter_intro_for, tx_watermarked};
use super::party::{GroupLive, GroupOffer, GroupPending, GroupPhase, IdentityConversation};
use super::query::{
    Conversation, ConversationRef, GroupMemberView, GroupPendingView, GroupQuery, MutateOk,
};
use super::state::{EngineState, IdentityNode};
use super::{Engine, GroupEstablishedView, GroupOfferView};
use crate::protocol::Rng;

const GROUP_SECRET_INFO: &[u8] = super::super::limits::GROUP_SECRET_INFO;

type IdentityKeys = (Policy, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

impl Engine {
    /// Create a group from Established DMs.
    #[allow(clippy::too_many_arguments)]
    pub fn create_group(
        &self,
        mut state: EngineState,
        rng: &dyn Rng,
        user_id: UserId,
        identity_id: IdentityId,
        contact_conversation_ids: &[ConversationId],
        name: &str,
        photo: Option<&[u8]>,
    ) -> Result<(MutateOk, ConversationId), EngineError> {
        if contact_conversation_ids.is_empty() || contact_conversation_ids.len() > 31 {
            return Err(EngineError::MemberCap);
        }
        let _ = Self::require_tick(&state)?;
        let ids = ConversationRef {
            user_id,
            identity_id,
            conversation_id: ConversationId::from_bytes([0; 32]),
        };
        self.require_ids(&state, &ids)?;
        if state.display_name(identity_id).is_none() {
            return Err(EngineError::WrongPhase);
        }
        let name = DisplayName::try_from(name).map_err(|_| EngineError::MalformedDisplayName)?;
        let photo = match photo {
            None => None,
            Some(bytes) => {
                Some(ProfilePic::try_from(bytes).map_err(|_| EngineError::MalformedPayload)?)
            }
        };
        let (policy, enc_pk, sign_pk, _enc_sk, _sign_sk) =
            self.identity_secret(&state, &user_id, &identity_id)?;
        let mut peers = Vec::new();
        for dm in contact_conversation_ids {
            let peer = dm_peer(&state, *dm, &sign_pk).ok_or(EngineError::WrongPhase)?;
            if peers.iter().any(|(pk, _, _)| pk == &peer.0) {
                return Err(EngineError::DuplicateMember);
            }
            peers.push((peer.0, peer.1, *dm));
        }
        let defaults = self.get_defaults(&state)?;
        let group_id = ConversationId::from(rng.random32());
        let secret = Secret::from(rng.random32());
        let owner = GroupMember {
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(sign_pk.clone()),
            encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(enc_pk),
            send_tag_key: TagKey::from(rng.random32()),
            eph_send_tag_key: TagKey::from(rng.random32()),
        };
        let mut pending = Vec::new();
        let mut payloads_by_dm: Vec<(ConversationId, TxPayload)> = Vec::new();
        for (signing_pk, encryption_pk, dm) in &peers {
            #[rustfmt::skip]
            let group_secret_ct = seal_group_secret(self, rng, policy, encryption_pk.as_bytes(), secret.as_bytes())?;
            pending.push(GroupPending {
                signing_pk: signing_pk.clone(),
                encryption_pk: encryption_pk.clone(),
                from_conversation_id: *dm,
                name: name.clone(),
                photo: photo.clone(),
            });
            payloads_by_dm.push((
                *dm,
                TxPayload::GroupInvite(TxGroupInvite {
                    group_id,
                    owner_signing_pk: super::super::SigningPublicKey::from_bytes(sign_pk.clone()),
                    owner_send_tag_key: owner.send_tag_key,
                    owner_eph_send_tag_key: owner.eph_send_tag_key,
                    persistents: defaults.persistents().to_vec(),
                    ephemerals: defaults.ephemerals().to_vec(),
                    name: name.clone(),
                    photo: photo.clone(),
                    invitee_signing_pk: signing_pk.clone(),
                    group_secret_ct,
                }),
            ));
        }
        state.put_dm(
            user_id,
            identity_id,
            group_id,
            IdentityNode {
                kind: IdentityConversation::Group(GroupPhase::Live(Box::new(GroupLive {
                    secret,
                    prior_secrets: Vec::new(),
                    prior_members: Vec::new(),
                    name,
                    photo,
                    owner_signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(sign_pk),
                    persistents: defaults.persistents().to_vec(),
                    ephemerals: defaults.ephemerals().to_vec(),
                    members: vec![owner],
                    pending,
                    epoch: 0,
                    log: std::collections::BTreeMap::new(),
                    chains: super::chains::EstablishedChains::default(),
                    list_from: super::super::payload::time_bin(Self::require_tick(&state)?),
                }))),
            },
        );
        let mut persist = Vec::new();
        let mut pings = Vec::new();
        for (dm, payload) in payloads_by_dm {
            let dm_ids = ConversationRef {
                user_id,
                identity_id,
                conversation_id: dm,
            };
            let minted = self.mint_on(state, rng, &dm_ids, payload)?;
            persist.extend(minted.persist);
            pings.extend(self.fill_ping(&minted.state, dm));
            state = minted.state;
        }
        Ok((
            MutateOk {
                state,
                persist,
                pings,
            },
            group_id,
        ))
    }

    /// Invite another contact into a group.
    pub fn add_group_member(
        &self,
        state: EngineState,
        rng: &dyn Rng,
        ids: ConversationRef,
        contact_conversation_id: ConversationId,
    ) -> Result<MutateOk, EngineError> {
        self.gate_chat(&state, &ids)?;
        let (policy, _, sign_pk, _, _) =
            self.identity_secret(&state, &ids.user_id, &ids.identity_id)?;
        let peer =
            dm_peer(&state, contact_conversation_id, &sign_pk).ok_or(EngineError::WrongPhase)?;
        let live = match group_phase(&state, ids.conversation_id) {
            Some(GroupPhase::Live(live))
                if live.owner_signing_pk.as_bytes() == sign_pk.as_slice() =>
            {
                live.clone()
            }
            Some(GroupPhase::Live(_)) => return Err(EngineError::NotOwner),
            _ => return Err(EngineError::WrongPhase),
        };
        if live.members.len() + live.pending.len() >= super::super::limits::GROUP_MEMBER_CAP {
            return Err(EngineError::MemberCap);
        }
        if live.pending.iter().any(|p| p.signing_pk == peer.0)
            || live.members.iter().any(|m| m.signing_pk == peer.0)
        {
            return Err(EngineError::WrongPhase);
        }
        #[rustfmt::skip]
        let group_secret_ct = seal_group_secret(self, rng, policy, &peer.1, live.secret.as_bytes())?;
        let owner = live
            .members
            .iter()
            .find(|member| member.signing_pk == live.owner_signing_pk)
            .expect("owner member");
        let payload = TxPayload::GroupInvite(TxGroupInvite {
            group_id: ids.conversation_id,
            owner_signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(sign_pk),
            owner_send_tag_key: owner.send_tag_key,
            owner_eph_send_tag_key: owner.eph_send_tag_key,
            persistents: live.persistents.clone(),
            ephemerals: live.ephemerals.clone(),
            name: live.name.clone(),
            photo: live.photo.clone(),
            invitee_signing_pk: peer.0.clone(),
            group_secret_ct,
        });
        #[rustfmt::skip]
        let mut ok = self.mint_on(state, rng, &ConversationRef { conversation_id: contact_conversation_id, ..ids }, payload)?;
        if let Some(GroupPhase::Live(row)) = group_phase_mut(&mut ok.state, ids.conversation_id) {
            row.pending.push(GroupPending {
                signing_pk: peer.0.clone(),
                encryption_pk: peer.1.clone(),
                from_conversation_id: contact_conversation_id,
                name: row.name.clone(),
                photo: row.photo.clone(),
            });
        }
        ok.pings
            .extend(self.fill_ping(&ok.state, contact_conversation_id));
        Ok(ok)
    }

    /// Accept a group offer.
    pub fn accept_group(
        &self,
        state: EngineState,
        rng: &dyn Rng,
        ids: ConversationRef,
    ) -> Result<MutateOk, EngineError> {
        let offer = match group_phase(&state, ids.conversation_id) {
            Some(GroupPhase::Offer(offer)) => offer.clone(),
            _ => return Err(EngineError::WrongPhase),
        };
        if state.display_name(ids.identity_id).is_none() {
            return Err(EngineError::WrongPhase);
        }
        let (_, enc_pk, sign_pk, _, _) =
            self.identity_secret(&state, &ids.user_id, &ids.identity_id)?;
        let send_tag_key = TagKey::from(rng.random32());
        let eph_send_tag_key = TagKey::from(rng.random32());
        let payload = TxPayload::GroupAccept {
            group_id: ids.conversation_id,
            send_tag_key,
            eph_send_tag_key,
        };
        #[rustfmt::skip]
        let mut ok = self.mint_on(state, rng, &ConversationRef { conversation_id: offer.from_conversation_id, ..ids }, payload)?;
        ok.pings
            .extend(self.fill_ping(&ok.state, offer.from_conversation_id));
        let member = GroupMember {
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(sign_pk.clone()),
            encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(enc_pk),
            send_tag_key,
            eph_send_tag_key,
        };
        let owner_encryption_pk = dm_peer(&ok.state, offer.from_conversation_id, &sign_pk)
            .map(|(_, encryption_pk)| encryption_pk)
            .unwrap_or_else(|| crate::protocol::v1::EncryptionPublicKey::from_bytes(Vec::new()));
        let list_from = super::super::payload::time_bin(ok.state.ticked.expect("ticked"));
        let phase = group_phase_mut(&mut ok.state, ids.conversation_id).expect("offer");
        *phase = GroupPhase::Live(Box::new(GroupLive {
            secret: offer.secret,
            prior_secrets: Vec::new(),
            prior_members: Vec::new(),
            name: offer.name,
            photo: offer.photo,
            owner_signing_pk: offer.owner_signing_pk.clone(),
            persistents: if offer.persistents.is_empty() {
                self.defaults.persistents().to_vec()
            } else {
                offer.persistents
            },
            ephemerals: offer.ephemerals,
            members: vec![
                GroupMember {
                    signing_pk: offer.owner_signing_pk,
                    encryption_pk: owner_encryption_pk,
                    send_tag_key: offer.owner_send_tag_key,
                    eph_send_tag_key: offer.owner_eph_send_tag_key,
                },
                member,
            ],
            pending: Vec::new(),
            epoch: 0,
            log: std::collections::BTreeMap::new(),
            chains: super::chains::EstablishedChains::default(),
            list_from,
        }));
        Ok(ok)
    }

    /// Reject a group offer.
    pub fn reject_group(
        &self,
        state: EngineState,
        rng: &dyn Rng,
        ids: ConversationRef,
    ) -> Result<MutateOk, EngineError> {
        let offer = match group_phase(&state, ids.conversation_id) {
            Some(GroupPhase::Offer(offer)) => offer.clone(),
            _ => return Err(EngineError::WrongPhase),
        };
        let payload = TxPayload::GroupReject {
            group_id: ids.conversation_id,
        };
        #[rustfmt::skip]
        let mut ok = self.mint_on(state, rng, &ConversationRef { conversation_id: offer.from_conversation_id, ..ids }, payload)?;
        ok.pings
            .extend(self.fill_ping(&ok.state, offer.from_conversation_id));
        if let Some(phase) = group_phase_mut(&mut ok.state, ids.conversation_id) {
            *phase = GroupPhase::Failed(super::query::GroupEnd::OfferRejected);
        }
        Ok(ok)
    }

    /// Kick a group member, or drop a group offer.
    pub fn kick_group_member(
        &self,
        mut state: EngineState,
        rng: &dyn Rng,
        ids: ConversationRef,
        signing_pk: &[u8],
    ) -> Result<MutateOk, EngineError> {
        match group_phase(&state, ids.conversation_id) {
            Some(GroupPhase::Offer(_)) => {
                self.require_ids(&state, &ids)?;
                let _ = state.drop_conversation(ids.conversation_id);
                return Ok(MutateOk {
                    state,
                    persist: Vec::new(),
                    pings: Vec::new(),
                });
            }
            Some(GroupPhase::Live(_)) => {}
            _ => return Err(EngineError::WrongPhase),
        }
        let (_, _, sign_pk, _, _) = self.identity_secret(&state, &ids.user_id, &ids.identity_id)?;
        let owner = group_live(&state, ids.conversation_id).is_some_and(|live| {
            live.owner_signing_pk == crate::protocol::v1::SigningPublicKey::from_bytes(sign_pk)
        });
        if !owner {
            return Err(EngineError::NotOwner);
        }
        if group_live(&state, ids.conversation_id).is_some_and(|live| {
            live.pending.iter().any(|p| {
                p.signing_pk == crate::protocol::v1::SigningPublicKey::from_bytes(signing_pk)
            })
        }) {
            return Err(EngineError::WrongPhase);
        }
        if group_live(&state, ids.conversation_id).is_some_and(|live| {
            !live.members.iter().any(|member| {
                member.signing_pk == crate::protocol::v1::SigningPublicKey::from_bytes(signing_pk)
            })
        }) {
            return Err(EngineError::WrongPhase);
        }
        let payload = TxPayload::GroupKick {
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(signing_pk.to_vec()),
        };
        let mut ok = self.mint_on(state, rng, &ids, payload)?;
        let (_, _, local_signing, _, _) =
            self.identity_secret(&ok.state, &ids.user_id, &ids.identity_id)?;
        let live = live_mut(&mut ok.state, ids.conversation_id).expect("live");
        depart_member(
            live,
            &crate::protocol::v1::SigningPublicKey::from_bytes(signing_pk),
        );
        live.epoch = live.epoch.saturating_add(1);
        #[rustfmt::skip]
        rekey_after_drop(self.suite.hmac(), live, &crate::protocol::v1::SigningPublicKey::from_bytes(signing_pk), Some(local_signing.as_slice()))?;
        self.post_roster(&mut ok.state, rng, ids)?;
        ok.pings
            .extend(self.fill_ping(&ok.state, ids.conversation_id));
        Ok(ok)
    }

    /// Leave a group.
    pub fn leave_group(
        &self,
        state: EngineState,
        rng: &dyn Rng,
        ids: ConversationRef,
    ) -> Result<MutateOk, EngineError> {
        if !matches!(
            group_phase(&state, ids.conversation_id),
            Some(GroupPhase::Live(_))
        ) {
            return Err(EngineError::WrongPhase);
        }
        let mut ok = self.mint_on(state, rng, &ids, TxPayload::GroupLeave)?;
        ok.pings
            .extend(self.fill_ping(&ok.state, ids.conversation_id));
        if let Some(phase) = group_phase_mut(&mut ok.state, ids.conversation_id) {
            *phase = GroupPhase::Failed(super::query::GroupEnd::Left);
        }
        Ok(ok)
    }

    pub(super) fn rename_group(
        &self,
        mut state: EngineState,
        rng: &dyn Rng,
        ids: ConversationRef,
        name: DisplayName,
    ) -> Result<MutateOk, EngineError> {
        self.require_owner(&state, &ids)?;
        if let Some(GroupPhase::Live(live)) = group_phase_mut(&mut state, ids.conversation_id) {
            live.name = name.clone();
        }
        let payload = TxPayload::Name { name };
        let secret = self.conv_secret(&state, &ids.conversation_id)?;
        let ok = self.mint_on(state, rng, &ids, payload.clone())?;
        self.finish_chat(ok, ids.conversation_id, &secret, &payload)
    }

    pub(super) fn rephoto_group(
        &self,
        mut state: EngineState,
        rng: &dyn Rng,
        ids: ConversationRef,
        photo: Option<ProfilePic>,
    ) -> Result<MutateOk, EngineError> {
        self.require_owner(&state, &ids)?;
        if let Some(GroupPhase::Live(live)) = group_phase_mut(&mut state, ids.conversation_id) {
            live.photo = photo.clone();
        }
        let payload = TxPayload::Photo { profile_pic: photo };
        let secret = self.conv_secret(&state, &ids.conversation_id)?;
        let ok = self.mint_on(state, rng, &ids, payload.clone())?;
        self.finish_chat(ok, ids.conversation_id, &secret, &payload)
    }

    pub(super) fn delete_group(
        &self,
        state: EngineState,
        rng: &dyn Rng,
        ids: &ConversationRef,
    ) -> Option<MutateOk> {
        if !matches!(
            group_phase(&state, ids.conversation_id),
            Some(GroupPhase::Live(_))
        ) {
            return None;
        }
        self.leave_group(state, rng, *ids).ok()
    }

    pub(super) fn on_group_payload(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        cid: ConversationId,
        payload: &TxPayload,
        sender: Option<&[u8]>,
    ) -> Result<(), EngineError> {
        let group_cid = self.group_cid_for(state, cid, payload);
        match payload {
            TxPayload::GroupInvite(invite) => self.note_invite(state, invite, sender),
            TxPayload::GroupAccept {
                group_id,
                send_tag_key,
                eph_send_tag_key,
            } => self.note_accept(
                state,
                rng,
                *group_id,
                sender,
                *send_tag_key,
                *eph_send_tag_key,
            ),
            TxPayload::GroupRoster(roster) => {
                self.note_roster(state, group_cid, roster)?;
                let unused = state
                    .established(group_cid)
                    .map(|chains| chains.ratchet.unused.len())
                    .unwrap_or(0);
                if unused == 0
                    && let Some((user, identity)) = self.owner_ids(state, group_cid)
                {
                    #[rustfmt::skip]
                    self.mint_group_advertise(state, rng, ConversationRef { user_id: user, identity_id: identity, conversation_id: group_cid })?;
                }
                Ok(())
            }
            TxPayload::GroupLeave => self.note_leave(state, group_cid, sender),
            TxPayload::GroupKick { signing_pk } => {
                self.note_kick(state, group_cid, signing_pk, sender)?;
                if group_live(state, group_cid).is_some()
                    && let Some((user, identity)) = self.owner_ids(state, group_cid)
                {
                    let ids = ConversationRef {
                        user_id: user,
                        identity_id: identity,
                        conversation_id: group_cid,
                    };
                    self.post_group_wraps(state, rng, ids)?;
                    self.mint_group_advertise(state, rng, ids)?;
                }
                Ok(())
            }
            TxPayload::GroupReject { group_id } => self.note_reject(state, *group_id, sender),
            TxPayload::GroupWrap(wrap) => self.note_wrap(state, group_cid, wrap, sender),
            TxPayload::Advertise { .. } => {
                self.wrap_member_advertise(state, rng, group_cid, sender)
            }
            TxPayload::Name { name } => {
                self.note_group_name(state, group_cid, name, sender);
                Ok(())
            }
            TxPayload::Photo { profile_pic } => {
                self.note_group_photo(state, group_cid, profile_pic, sender);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn note_group_name(
        &self,
        state: &mut EngineState,
        cid: ConversationId,
        name: &DisplayName,
        sender: Option<&[u8]>,
    ) {
        let Some(live) = group_live(state, cid) else {
            return;
        };
        if sender.is_some_and(|pk| pk != live.owner_signing_pk.as_bytes()) {
            return;
        }
        if let Some(live) = live_mut(state, cid) {
            live.name = name.clone();
        }
    }

    fn note_group_photo(
        &self,
        state: &mut EngineState,
        cid: ConversationId,
        photo: &Option<ProfilePic>,
        sender: Option<&[u8]>,
    ) {
        let Some(live) = group_live(state, cid) else {
            return;
        };
        if sender.is_some_and(|pk| pk != live.owner_signing_pk.as_bytes()) {
            return;
        }
        if let Some(live) = live_mut(state, cid) {
            live.photo = photo.clone();
        }
    }

    #[cfg(test)]
    pub(super) fn apply_group_payload(
        &self,
        state: &mut EngineState,
        cid: ConversationId,
        payload: &TxPayload,
    ) -> Result<(), EngineError> {
        self.apply_group_payload_from(state, cid, payload, None)
    }

    pub(super) fn apply_group_payload_from(
        &self,
        state: &mut EngineState,
        cid: ConversationId,
        payload: &TxPayload,
        sender: Option<&[u8]>,
    ) -> Result<(), EngineError> {
        let group_cid = self.group_cid_for(state, cid, payload);
        match payload {
            TxPayload::GroupInvite(invite) => self.note_invite(state, invite, sender),
            TxPayload::GroupAccept {
                group_id,
                send_tag_key,
                eph_send_tag_key,
            } => self.apply_accept(
                state,
                cid,
                *group_id,
                sender,
                *send_tag_key,
                *eph_send_tag_key,
            ),
            TxPayload::GroupRoster(roster) => self.note_roster(state, group_cid, roster),
            TxPayload::GroupLeave => {
                self.note_leave(state, group_cid, sender)?;
                if let Some(pk) = sender
                    && let Some((user, identity)) = self.owner_ids(state, group_cid)
                    && let Ok((_, _, local, _, _)) = self.identity_secret(state, &user, &identity)
                    && local == pk
                    && let Some(phase) = group_phase_mut(state, group_cid)
                {
                    *phase = GroupPhase::Failed(super::query::GroupEnd::Left);
                }
                Ok(())
            }
            TxPayload::GroupKick { signing_pk } => {
                self.note_kick(state, group_cid, signing_pk, sender)
            }
            TxPayload::GroupReject { group_id } => {
                if matches!(group_phase(state, *group_id), Some(GroupPhase::Offer(_)))
                    && let Some(phase) = group_phase_mut(state, *group_id)
                {
                    *phase = GroupPhase::Failed(super::query::GroupEnd::OfferRejected);
                    return Ok(());
                }
                self.note_reject(state, *group_id, sender)
            }
            TxPayload::GroupWrap(wrap) => self.note_wrap(state, group_cid, wrap, sender),
            TxPayload::Name { name } => {
                self.note_group_name(state, group_cid, name, sender);
                Ok(())
            }
            TxPayload::Photo { profile_pic } => {
                self.note_group_photo(state, group_cid, profile_pic, sender);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn apply_accept(
        &self,
        state: &mut EngineState,
        cid: ConversationId,
        group_id: ConversationId,
        sender: Option<&[u8]>,
        send_tag_key: TagKey,
        eph_send_tag_key: TagKey,
    ) -> Result<(), EngineError> {
        if matches!(group_phase(state, group_id), Some(GroupPhase::Offer(_))) {
            return self.apply_local_accept(state, group_id, send_tag_key, eph_send_tag_key);
        }
        if let Some(pk) = sender {
            return self.note_accept_applied_from(
                state,
                group_id,
                pk,
                send_tag_key,
                eph_send_tag_key,
            );
        }
        let _ = cid;
        self.note_accept_applied(state, group_id, send_tag_key, eph_send_tag_key)
    }

    #[rustfmt::skip]
    pub(super) fn apply_local_accept(
        &self,
        state: &mut EngineState,
        group_id: ConversationId,
        send_tag_key: TagKey,
        eph_send_tag_key: TagKey,
    ) -> Result<(), EngineError> {
        let Some(GroupPhase::Offer(offer)) = group_phase(state, group_id).cloned() else {
            return Ok(());
        };
        if let Some((user, identity)) = self.owner_ids(state, group_id) {
            let (_, enc_pk, sign_pk, _, _) = self.identity_secret(state, &user, &identity)?;
            let member = GroupMember {
                signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(sign_pk.clone()),
                encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(enc_pk),
                send_tag_key,
                eph_send_tag_key,
            };
            let owner_encryption_pk = dm_peer(state, offer.from_conversation_id, &sign_pk)
                .map(|(_, encryption_pk)| encryption_pk)
                .unwrap_or_else(|| crate::protocol::v1::EncryptionPublicKey::from_bytes(Vec::new()));
            let list_from = super::super::payload::time_bin(state.ticked.expect("ticked"));
            let phase = group_phase_mut(state, group_id).expect("offer");
            *phase = GroupPhase::Live(Box::new(GroupLive {
                secret: offer.secret,
                prior_secrets: Vec::new(),
                prior_members: Vec::new(),
                name: offer.name,
                photo: offer.photo,
                owner_signing_pk: offer.owner_signing_pk.clone(),
                persistents: if offer.persistents.is_empty() {
                    self.defaults.persistents().to_vec()
                } else {
                    offer.persistents
                },
                ephemerals: offer.ephemerals,
                members: vec![
                    GroupMember {
                        signing_pk: offer.owner_signing_pk,
                        encryption_pk: owner_encryption_pk,
                        send_tag_key: offer.owner_send_tag_key,
                        eph_send_tag_key: offer.owner_eph_send_tag_key,
                    },
                    member,
                ],
                pending: Vec::new(),
                epoch: 0,
                log: std::collections::BTreeMap::new(),
                chains: super::chains::EstablishedChains::default(),
                list_from, })); }
        Ok(())
    }

    fn note_accept_applied_from(
        &self,
        state: &mut EngineState,
        group_id: ConversationId,
        sender: &[u8],
        send_tag_key: TagKey,
        eph_send_tag_key: TagKey,
    ) -> Result<(), EngineError> {
        let Some(live) = group_live(state, group_id) else {
            return Ok(());
        };
        let Some(pending) = live
            .pending
            .iter()
            .find(|p| p.signing_pk.as_bytes() == sender)
            .cloned()
        else {
            return Ok(());
        };
        if live
            .members
            .iter()
            .any(|member| member.signing_pk == pending.signing_pk)
        {
            return Ok(());
        }
        let member = GroupMember {
            signing_pk: pending.signing_pk.clone(),
            encryption_pk: pending.encryption_pk.clone(),
            send_tag_key,
            eph_send_tag_key,
        };
        let live = live_mut(state, group_id).expect("live");
        live.pending.retain(|p| p.signing_pk != pending.signing_pk);
        live.members.push(member);
        live.epoch = live.epoch.saturating_add(1);
        Ok(())
    }

    #[rustfmt::skip]
    fn group_cid_for(
        &self,
        state: &EngineState,
        cid: ConversationId,
        payload: &TxPayload,
    ) -> ConversationId {
        if group_live(state, cid).is_some() {
            return cid;
        }
        if let TxPayload::GroupRoster(roster) = payload {
            if group_phase(state, roster.group_id).is_some() {
                return roster.group_id;
            }
            return cid;
        }
        let TxPayload::GroupWrap(wrap) = payload else {
            return cid;
        };
        for user in state.users.values() {
            for ident in user.identities.values() {
                for (group_id, node) in &ident.conversations {
                    let IdentityConversation::Group(GroupPhase::Live(live)) = &node.kind else {
                        continue;
                    };
                    if live.owner_signing_pk != wrap.from
                        && !live
                            .members
                            .iter()
                            .any(|member| member.signing_pk == wrap.from)
                    {
                        continue;
                    }
                    if let Some(chains) = state.established(*group_id) && chains.ratchet.unused.iter().any(|sk| sk.tx_id == wrap.advertise_tx) { return *group_id; }
                }
            }
        }
        cid
    }

    fn note_wrap(
        &self,
        state: &mut EngineState,
        cid: ConversationId,
        wrap: &TxGroupWrap,
        sender: Option<&[u8]>,
    ) -> Result<(), EngineError> {
        let Some((user, identity)) = self.owner_ids(state, cid) else {
            return Ok(());
        };
        let Some(live) = group_live(state, cid) else {
            return Ok(());
        };
        if wrap.from != live.owner_signing_pk
            && !live
                .members
                .iter()
                .any(|member| member.signing_pk == wrap.from)
        {
            return Ok(());
        }
        if sender.is_some_and(|pk| pk != wrap.from.as_bytes()) {
            return Ok(());
        }
        let (policy, _, sign_pk, _, _) = self.identity_secret(state, &user, &identity)?;
        if wrap.to.as_bytes() != sign_pk.as_slice() {
            return Ok(());
        }
        if wrap.kem_ct.len() != super::super::kem::kem_ct_len(policy) {
            return Ok(());
        }
        let unused = state
            .established(cid)
            .map(|c| c.ratchet.unused.clone())
            .unwrap_or_default();
        let Some(unused_sk) = unused.iter().find(|sk| sk.tx_id == wrap.advertise_tx) else {
            return Ok(());
        };
        let sk = unused_sk.sk.clone();
        let Ok(shared) = self.suite.kem().unwrap(policy, &sk, &wrap.kem_ct) else {
            return Ok(());
        };
        if shared.len() != super::super::kem::KEM_SHARED_LEN {
            return Ok(());
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&shared);
        let wrap_tx = state
            .body_pairs()
            .into_iter()
            .find_map(|(id, body)| match &body.payload {
                TxPayload::GroupWrap(found) if found == wrap && body.conversation_id == cid => {
                    Some(id)
                }
                _ => None,
            });
        if let Some(chains) = state.established_mut(cid)
            && let Some(wrap_tx) = wrap_tx
        {
            chains
                .ratchet
                .unused
                .retain(|sk| sk.tx_id != wrap.advertise_tx);
            chains.ratchet.known.push(super::chains::KnownShared {
                wrap_tx,
                shared: crate::protocol::v1::Secret::from_bytes(bytes),
                ct_hash: super::ratchet::digest_tag(self, &wrap.kem_ct),
                from_us: false,
                encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(Vec::new()),
            });
        }
        Ok(())
    }

    #[rustfmt::skip]
    pub(super) fn note_kick(
        &self,
        state: &mut EngineState,
        cid: ConversationId,
        signing_pk: &SigningPublicKey,
        sender: Option<&[u8]>,
    ) -> Result<(), EngineError> {
        let Some(live) = group_live(state, cid) else {
            return Ok(());
        };
        if let Some(pk) = sender
            && pk != live.owner_signing_pk.as_bytes()
        {
            return Ok(());
        }
        if signing_pk.as_bytes() == live.owner_signing_pk.as_bytes() {
            return Ok(());
        }
        let local = self
            .owner_ids(state, cid)
            .and_then(|(user, identity)| self.identity_secret(state, &user, &identity).ok())
            .map(|(_, _, sign, _, _)| sign);
        if local
            .as_ref()
            .is_some_and(|sign| sign.as_slice() == signing_pk.as_bytes())
        {
            if let Some(phase) = group_phase_mut(state, cid) {
                *phase = GroupPhase::Failed(super::query::GroupEnd::Kicked);
            }
            return Ok(());
        }
        if let Some(live) = live_mut(state, cid) {
            let present = live
                .members
                .iter()
                .any(|member| member.signing_pk == *signing_pk);
            depart_member(live, signing_pk);
            if present {
                rekey_after_drop(self.suite.hmac(), live, signing_pk, local.as_deref())?;
            } }
        Ok(())
    }

    pub(super) fn mint_group_advertise(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        ids: ConversationRef,
    ) -> Result<(), EngineError> {
        if group_live(state, ids.conversation_id).is_none() {
            return Ok(());
        }
        let secret = self.conv_secret(state, &ids.conversation_id)?;
        let (policy, _, _, _, _) = self.identity_secret(state, &ids.user_id, &ids.identity_id)?;
        let seed = KemSeed::from_pair(rng.random32(), rng.random32());
        let keys = self
            .suite
            .kem()
            .generate(policy, &seed)
            .map_err(|_| EngineError::MalformedPayload)?;
        let advertise = TxPayload::Advertise {
            encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(
                keys.public_bytes().to_vec(),
            ),
        };
        let (advertise_tx, advertise_body, _) =
            self.merge_tx(state, &secret, ids.conversation_id, advertise)?;
        let chains = state
            .established_mut(ids.conversation_id)
            .expect("live group");
        chains.ratchet.minted.insert(advertise_tx);
        if chains.ratchet.unused.len() >= 8 {
            chains.ratchet.unused.remove(0);
        }
        chains.ratchet.unused.push(super::chains::UnusedSk {
            tx_id: advertise_tx,
            pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(keys.public_bytes().to_vec()),
            sk: keys.secret_bytes().to_vec(),
        });
        self.remember_sender(state, ids.conversation_id, advertise_tx);
        self.post_live(
            state,
            rng,
            ids.conversation_id,
            &secret,
            advertise_tx,
            &advertise_body.payload,
        )
    }

    pub(super) fn latest_member_advertise(
        &self,
        state: &EngineState,
        gid: ConversationId,
        signing_pk: &SigningPublicKey,
    ) -> Option<(Tag, crate::protocol::v1::EncryptionPublicKey)> {
        let senders = state.established(gid)?.chat_senders.clone();
        let mut best: Option<(u64, u64, Tag, crate::protocol::v1::EncryptionPublicKey)> = None;
        for (id, body) in state.body_pairs() {
            if body.conversation_id != gid {
                continue;
            }
            let TxPayload::Advertise { encaps_pk } = &body.payload else {
                continue;
            };
            let Some(sender) = senders.get(&id) else {
                continue;
            };
            if sender.as_bytes() != signing_pk.as_bytes() {
                continue;
            }
            let key = (body.hlc.wall_ms, body.hlc.counter);
            if best
                .as_ref()
                .is_none_or(|(wall, counter, _, _)| key > (*wall, *counter))
            {
                best = Some((key.0, key.1, id, encaps_pk.clone()));
            }
        }
        best.map(|(_, _, id, pk)| (id, pk))
    }

    pub(super) fn wrap_already_posted(
        &self,
        state: &EngineState,
        gid: ConversationId,
        to: &SigningPublicKey,
        advertise_tx: Tag,
    ) -> bool {
        let Some(live) = group_live(state, gid) else {
            return false;
        };
        let secret = live.secret;
        state.body_pairs().into_iter().any(|(id, body)| {
            body.conversation_id == gid
                && matches!(
                    &body.payload,
                    TxPayload::GroupWrap(wrap)
                        if wrap.to == *to && wrap.advertise_tx == advertise_tx
                )
                && self.tx_id(&secret, &body.payload) == id
        })
    }

    pub(super) fn wrap_member_advertise(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        gid: ConversationId,
        sender: Option<&[u8]>,
    ) -> Result<(), EngineError> {
        let Some(pk) = sender else {
            return Ok(());
        };
        let Some(live) = group_live(state, gid) else {
            return Ok(());
        };
        let (user, identity) = self.owner_ids(state, gid).expect("owner");
        let (_, _, sign_pk, _, _) = self.identity_secret(state, &user, &identity)?;
        if live.owner_signing_pk.as_bytes() != sign_pk.as_slice() {
            return Ok(());
        }
        let Some(member) = live
            .members
            .iter()
            .find(|member| member.signing_pk.as_bytes() == pk)
            .cloned()
        else {
            return Ok(());
        };
        self.post_group_wrap(state, rng, gid, &member)
    }

    pub(super) fn wrap_watermarked_group(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        cid: ConversationId,
    ) -> Result<(), EngineError> {
        let Some((user, identity)) = state.owner(cid) else {
            return Ok(());
        };
        let Some(live) = group_live(state, cid) else {
            return Ok(());
        };
        let Ok((_, _, sign_pk, _, _)) = self.identity_secret(state, &user, &identity) else {
            return Ok(());
        };
        if live.owner_signing_pk.as_bytes() != sign_pk.as_slice() {
            return Ok(());
        }
        self.post_group_wraps(
            state,
            rng,
            ConversationRef {
                user_id: user,
                identity_id: identity,
                conversation_id: cid,
            },
        )
    }

    pub(super) fn post_group_wraps(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        ids: ConversationRef,
    ) -> Result<(), EngineError> {
        let Some(live) = group_live(state, ids.conversation_id) else {
            return Ok(());
        };
        if let Some((user, identity)) = self.owner_ids(state, ids.conversation_id)
            && let Ok((_, _, sign_pk, _, _)) = self.identity_secret(state, &user, &identity)
        {
            let local = crate::protocol::v1::SigningPublicKey::from_bytes(sign_pk);
            let others: Vec<_> = live
                .members
                .iter()
                .filter(|member| member.signing_pk != local)
                .cloned()
                .collect();
            for member in others {
                self.post_group_wrap(state, rng, ids.conversation_id, &member)?;
            }
        }
        Ok(())
    }

    #[rustfmt::skip]
    pub(super) fn post_group_wrap(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        gid: ConversationId,
        member: &GroupMember,
    ) -> Result<(), EngineError> {
        let Some((advertise_tx, encaps_pk)) =
            self.latest_member_advertise(state, gid, &member.signing_pk)
        else {
            return Ok(());
        };
        if self.wrap_already_posted(state, gid, &member.signing_pk, advertise_tx) {
            return Ok(());
        }
        if !tx_watermarked(state, advertise_tx) {
            return Ok(());
        }
        let live = group_live(state, gid).expect("live");
        let secret = live.secret;
        let (user, identity) = self.owner_ids(state, gid).expect("owner");
        let (policy, _, sign_pk, _, _) = self.identity_secret(state, &user, &identity)?;
        if encaps_pk.len() != super::super::kem::kem_pk_len(policy) {
            return Ok(());
        }
        let seed = KemSeed::from_pair(rng.random32(), rng.random32());
        let (shared, kem_ct) = self
            .suite
            .kem()
            .wrap(policy, encaps_pk.as_bytes(), &seed)
            .map_err(|_| EngineError::MalformedPayload)?;
        if shared.len() != super::super::kem::KEM_SHARED_LEN {
            return Err(EngineError::MalformedPayload);
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&shared);
        let wrap = TxPayload::GroupWrap(TxGroupWrap {
            to: member.signing_pk.clone(),
            from: crate::protocol::v1::SigningPublicKey::from_bytes(sign_pk),
            kem_ct: kem_ct.clone(),
            advertise_tx,
        });
        let (tx_id, body, _) = self.merge_tx(state, &secret, gid, wrap.clone())?;
        self.remember_sender(state, gid, tx_id);
        if let Some(chains) = state.established_mut(gid) {
            chains.ratchet.minted.insert(tx_id);
            chains.ratchet.known.push(super::chains::KnownShared {
                wrap_tx: tx_id,
                shared: Secret::from_bytes(bytes),
                ct_hash: super::ratchet::digest_tag(self, &kem_ct),
                from_us: true,
                encaps_pk: encaps_pk.clone(),
            });
        }
        self.post_live(state, rng, gid, &secret, tx_id, &body.payload)?;
        if let Some(dm) = self.dm_with_peer(state, user, identity, member.signing_pk.as_bytes()) {
            let dm_secret = self.conv_secret(state, &dm)?;
            let (dm_wrap, _, _) = self.merge_tx(state, &dm_secret, dm, wrap.clone())?;
            #[rustfmt::skip]
            self.post_live(state, rng, dm, &dm_secret, dm_wrap, &wrap)?; }
        Ok(())
    }

    pub(super) fn note_reject(
        &self,
        state: &mut EngineState,
        group_id: ConversationId,
        sender: Option<&[u8]>,
    ) -> Result<(), EngineError> {
        let Some(live) = live_mut(state, group_id) else {
            return Ok(());
        };
        if let Some(pk) = sender {
            live.pending
                .retain(|pending| pending.signing_pk.as_bytes() != pk);
        } else if let Some(pending) = live.pending.first().cloned() {
            live.pending
                .retain(|row| row.signing_pk != pending.signing_pk);
        }
        Ok(())
    }

    pub(super) fn note_accept_applied(
        &self,
        state: &mut EngineState,
        group_id: ConversationId,
        send_tag_key: TagKey,
        eph_send_tag_key: TagKey,
    ) -> Result<(), EngineError> {
        let Some(live) = group_live(state, group_id) else {
            return Ok(());
        };
        let Some(pending) = live.pending.first().cloned() else {
            return Ok(());
        };
        if live
            .members
            .iter()
            .any(|member| member.signing_pk == pending.signing_pk)
        {
            return Ok(());
        }
        let member = GroupMember {
            signing_pk: pending.signing_pk.clone(),
            encryption_pk: pending.encryption_pk.clone(),
            send_tag_key,
            eph_send_tag_key,
        };
        let live = live_mut(state, group_id).expect("live");
        live.pending.retain(|p| p.signing_pk != pending.signing_pk);
        live.members.push(member);
        live.epoch = live.epoch.saturating_add(1);
        Ok(())
    }

    pub(super) fn group_view(
        &self,
        state: &EngineState,
        cid: ConversationId,
    ) -> Option<Conversation> {
        let phase = group_phase(state, cid)?;
        Some(Conversation::Group(match phase {
            GroupPhase::Offer(offer) => GroupQuery::GroupOffer(GroupOfferView {
                name: offer.name.clone(),
                photo: offer.photo.clone(),
                owner_signing_pk: offer.owner_signing_pk.clone(),
                from_conversation_id: offer.from_conversation_id,
            }),
            GroupPhase::Live(live) => {
                let now = state
                    .ticked
                    .unwrap_or(super::super::UnixSeconds::from_u64(0));
                let typing_of = |signing: &[u8]| {
                    live.chains
                        .typing
                        .get(&crate::protocol::v1::Actor::signing(signing.to_vec()))
                        .and_then(|note| {
                            (now.as_u64() < note.at.as_u64().saturating_add(6)).then_some(
                                super::query::TypingView {
                                    composing: note.composing,
                                    last_active: note.at,
                                },
                            )
                        })
                };
                let presence_of = |signing: &[u8]| {
                    live.chains
                        .presence
                        .get(&crate::protocol::v1::Actor::signing(signing.to_vec()))
                        .copied()
                        .map(|at| super::query::PresenceView { last_active: at })
                };
                GroupQuery::GroupEstablished(GroupEstablishedView {
                    name: live.name.clone(),
                    photo: live.photo.clone(),
                    owner_signing_pk: live.owner_signing_pk.clone(),
                    members: live
                        .members
                        .iter()
                        .map(|m| GroupMemberView {
                            signing_pk: m.signing_pk.clone(),
                            encryption_pk: m.encryption_pk.clone(),
                            name: self.member_name(state, cid, &m.signing_pk, &live.name),
                            photo: self.member_photo(state, cid, &m.signing_pk),
                            typing: typing_of(m.signing_pk.as_bytes()),
                            presence: presence_of(m.signing_pk.as_bytes()),
                        })
                        .collect(),
                    pending: live
                        .pending
                        .iter()
                        .map(|p| GroupPendingView {
                            signing_pk: p.signing_pk.clone(),
                            from_conversation_id: p.from_conversation_id,
                            name: p.name.clone(),
                            photo: p.photo.clone(),
                        })
                        .collect(),
                    persistents: live.persistents.clone(),
                    ephemerals: live.ephemerals.clone(),
                    last_active: state.established(cid).and_then(|chains| chains.presence_at),
                    local_prefs: super::chat::local_prefs(self, state, cid),
                    messages: self.dm_view(state, cid).messages,
                })
            }
            GroupPhase::Failed(reason) => GroupQuery::GroupFailed(*reason),
        }))
    }

    pub(super) fn group_disappear_blocked(
        &self,
        state: &EngineState,
        ids: &ConversationRef,
        disappear_after: Option<u64>,
    ) -> Result<(), EngineError> {
        let Some(live) = group_live(state, ids.conversation_id) else {
            return Ok(());
        };
        let current = super::chat::latest_disappear(state, ids.conversation_id).unwrap_or(None);
        if disappear_after == current {
            return Ok(());
        }
        let (_, _, sign_pk, _, _) = self.identity_secret(state, &ids.user_id, &ids.identity_id)?;
        if live.owner_signing_pk == crate::protocol::v1::SigningPublicKey::from_bytes(sign_pk) {
            Ok(())
        } else {
            Err(EngineError::NotOwner)
        }
    }

    fn require_owner(&self, state: &EngineState, ids: &ConversationRef) -> Result<(), EngineError> {
        let Some(live) = group_live(state, ids.conversation_id) else {
            return Err(EngineError::WrongPhase);
        };
        let (_, _, sign_pk, _, _) = self.identity_secret(state, &ids.user_id, &ids.identity_id)?;
        if live.owner_signing_pk == crate::protocol::v1::SigningPublicKey::from_bytes(sign_pk) {
            Ok(())
        } else {
            Err(EngineError::NotOwner)
        }
    }

    fn note_invite(
        &self,
        state: &mut EngineState,
        invite: &TxGroupInvite,
        sender: Option<&[u8]>,
    ) -> Result<(), EngineError> {
        if sender.is_some_and(|pk| pk != invite.owner_signing_pk.as_bytes()) {
            return Ok(());
        }
        let Some((user, identity)) = self.identity_for_signing(state, &invite.invitee_signing_pk)
        else {
            return Ok(());
        };
        if group_phase(state, invite.group_id).is_some() {
            return Ok(());
        }
        let (_, _, _, enc_sk, _) = self.identity_secret(state, &user, &identity)?;
        let policy = self.identity_policy(state, &user, &identity)?;
        let secret = open_group_secret(self, policy, &enc_sk, &invite.group_secret_ct)?;
        state.put_dm(
            user,
            identity,
            invite.group_id,
            IdentityNode {
                kind: IdentityConversation::Group(GroupPhase::Offer(Box::new(GroupOffer {
                    secret: Secret::from_bytes(secret),
                    name: invite.name.clone(),
                    photo: invite.photo.clone(),
                    owner_signing_pk: invite.owner_signing_pk.clone(),
                    owner_send_tag_key: invite.owner_send_tag_key,
                    owner_eph_send_tag_key: invite.owner_eph_send_tag_key,
                    from_conversation_id: self
                        .dm_with_peer(state, user, identity, &invite.owner_signing_pk)
                        .unwrap_or(invite.group_id),
                    persistents: invite.persistents.clone(),
                    ephemerals: invite.ephemerals.clone(),
                }))),
            },
        );
        Ok(())
    }

    fn note_accept(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        group_id: ConversationId,
        sender: Option<&[u8]>,
        send_tag_key: TagKey,
        eph_send_tag_key: TagKey,
    ) -> Result<(), EngineError> {
        let Some(live) = group_live(state, group_id) else {
            return Ok(());
        };
        let Some(pending) = sender
            .and_then(|pk| {
                live.pending
                    .iter()
                    .find(|p| p.signing_pk.as_bytes() == pk)
                    .cloned()
            })
            .or_else(|| {
                sender
                    .is_none()
                    .then(|| live.pending.first().cloned())
                    .flatten()
            })
        else {
            return Ok(());
        };
        let member = GroupMember {
            signing_pk: pending.signing_pk.clone(),
            encryption_pk: pending.encryption_pk.clone(),
            send_tag_key,
            eph_send_tag_key,
        };
        let live = live_mut(state, group_id).expect("live");
        live.pending.retain(|p| p.signing_pk != pending.signing_pk);
        live.members.push(member);
        live.epoch = live.epoch.saturating_add(1);
        let (user, identity) = self.owner_ids(state, group_id).expect("owner");
        self.post_roster(
            state,
            rng,
            ConversationRef {
                user_id: user,
                identity_id: identity,
                conversation_id: group_id,
            },
        )
    }

    fn note_leave(
        &self,
        state: &mut EngineState,
        cid: ConversationId,
        sender: Option<&[u8]>,
    ) -> Result<(), EngineError> {
        let Some(pk) = sender else {
            return Ok(());
        };
        if let Some(live) = live_mut(state, cid) {
            depart_member(
                live,
                &crate::protocol::v1::SigningPublicKey::from_bytes(pk.to_vec()),
            );
        }
        Ok(())
    }

    #[rustfmt::skip]
    fn note_roster(
        &self,
        state: &mut EngineState,
        cid: ConversationId,
        roster: &TxGroupRoster,
    ) -> Result<(), EngineError> {
        if roster.group_id != cid {
            return Ok(());
        }
        let Some((user, identity)) = self.owner_ids(state, cid) else {
            return Ok(());
        };
        let (
            owner_signing_pk,
            secret,
            name,
            photo,
            log,
            mut persistents,
            mut ephemerals,
            pending,
            chains,
            list_from,
            prior_secrets,
            prior_members,
            from_offer,
        ) = match group_phase(state, cid) {
            Some(GroupPhase::Live(live)) => (
                live.owner_signing_pk.clone(),
                live.secret,
                live.name.clone(),
                live.photo.clone(),
                live.log.clone(),
                live.persistents.clone(),
                live.ephemerals.clone(),
                live.pending.clone(),
                live.chains.clone(),
                live.list_from,
                live.prior_secrets.clone(),
                live.prior_members.clone(),
                false,
            ),
            Some(GroupPhase::Offer(offer)) => (
                offer.owner_signing_pk.clone(),
                offer.secret,
                offer.name.clone(),
                offer.photo.clone(),
                std::collections::BTreeMap::new(),
                offer.persistents.clone(),
                offer.ephemerals.clone(),
                Vec::new(),
                super::chains::EstablishedChains::default(),
                super::super::payload::time_bin(state.ticked.expect("ticked")),
                Vec::new(),
                Vec::new(),
                true,
            ),
            _ => return Ok(()),
        };
        self.verify_roster(&owner_signing_pk, roster)?;
        if let Some(GroupPhase::Live(live)) = group_phase(state, cid)
            && roster.epoch <= live.epoch
        {
            return Ok(());
        }
        let (_, _, sign_pk, _, _) = self.identity_secret(state, &user, &identity)?;
        if !roster
            .members
            .iter()
            .any(|m| m.signing_pk.as_bytes() == sign_pk.as_slice())
        {
            if let Some(phase) = group_phase_mut(state, cid) {
                *phase = GroupPhase::Failed(super::query::GroupEnd::Kicked);
            }
            return Ok(());
        }
        if from_offer && persistents.is_empty() {
            let defaults = self.get_defaults(state)?;
            persistents = defaults.persistents().to_vec();
            if ephemerals.is_empty() {
                ephemerals = defaults.ephemerals().to_vec();
            }
        }
        let mut prior_members = prior_members;
        let mut dropped = Vec::new();
        if let Some(GroupPhase::Live(live)) = group_phase(state, cid) {
            for member in &live.members {
                if !roster
                    .members
                    .iter()
                    .any(|kept| kept.signing_pk == member.signing_pk)
                {
                    dropped.push(member.signing_pk.clone());
                    if !prior_members
                        .iter()
                        .any(|kept| kept.signing_pk == member.signing_pk)
                    {
                        prior_members.push(member.clone());
                    }
                }
            }
        }
        if let Some(phase) = group_phase_mut(state, cid) {
            *phase = GroupPhase::Live(Box::new(GroupLive {
                secret,
                prior_secrets,
                prior_members,
                name,
                photo,
                owner_signing_pk,
                persistents,
                ephemerals,
                members: roster.members.clone(),
                pending,
                epoch: roster.epoch,
                log,
                chains,
                list_from,
            }));
        }
        if let Some(live) = live_mut(state, cid) {
            for signing_pk in dropped {
                #[rustfmt::skip]
                rekey_after_drop(self.suite.hmac(), live, &signing_pk, Some(sign_pk.as_slice()))?;
            }
            let _ = live.epoch; }
        Ok(())
    }

    #[rustfmt::skip]
    pub(super) fn post_roster(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        ids: ConversationRef,
    ) -> Result<(), EngineError> {
        let Some(live) = group_live(state, ids.conversation_id) else {
            return Ok(());
        };
        let members = live.members.clone();
        let epoch = live.epoch;
        let secret = live.secret;
        let owner_pk = live.owner_signing_pk.clone();
        let (policy, _, _, _, sign_sk) =
            self.identity_secret(state, &ids.user_id, &ids.identity_id)?;
        let mut roster = TxGroupRoster {
            group_id: ids.conversation_id,
            epoch,
            members: members.clone(),
            sig: vec![0; sign_sig_len(policy)],
        };
        let bytes = self.roster_bytes(&roster)?;
        roster.sig = self
            .suite
            .sign()
            .sign(policy, &sign_sk, &bytes, &rng.random32())
            .map_err(|_| EngineError::MalformedPayload)?;
        #[rustfmt::skip]
        let (roster_tx, body, _) = self.merge_tx(state, &secret, ids.conversation_id, TxPayload::GroupRoster(roster))?;
        #[rustfmt::skip]
        self.post_live(state, rng, ids.conversation_id, &secret, roster_tx, &body.payload)?;
        let others: Vec<_> = members
            .into_iter()
            .filter(|m| m.signing_pk != owner_pk)
            .collect();
        if others.is_empty() {
            return Ok(());
        }
        let roster_payload = state.body(&roster_tx).expect("roster").payload.clone();
        for member in &others {
            if let Some(dm) = self.dm_with_peer(
                state,
                ids.user_id,
                ids.identity_id,
                member.signing_pk.as_bytes(),
            ) {
                let dm_secret = self.conv_secret(state, &dm)?;
                let (dm_roster, _, _) =
                    self.merge_tx(state, &dm_secret, dm, roster_payload.clone())?;
                #[rustfmt::skip]
                self.post_live(state, rng, dm, &dm_secret, dm_roster, &roster_payload)?; }
        }
        self.post_group_wraps(state, rng, ids)?;
        let unused = state
            .established(ids.conversation_id)
            .map(|chains| chains.ratchet.unused.len())
            .unwrap_or(0);
        if unused == 0 {
            self.mint_group_advertise(state, rng, ids)?;
        }
        Ok(())
    }

    fn roster_bytes(&self, roster: &TxGroupRoster) -> Result<Vec<u8>, EngineError> {
        let json = payload_to_json(self.suite.b64u(), &TxPayload::GroupRoster(roster.clone()));
        Ok(self.suite.canonical_json().encode(&json))
    }

    pub(super) fn gate_roster_sig(
        &self,
        state: &EngineState,
        cid: ConversationId,
        payload: &TxPayload,
    ) -> Result<(), EngineError> {
        let TxPayload::GroupRoster(roster) = payload else {
            return Ok(());
        };
        let group_cid = self.group_cid_for(state, cid, payload);
        let owner = match group_phase(state, group_cid) {
            Some(GroupPhase::Live(live)) => live.owner_signing_pk.as_bytes(),
            Some(GroupPhase::Offer(offer)) => offer.owner_signing_pk.as_bytes(),
            _ => return Ok(()),
        };
        self.verify_roster(owner, roster)
    }

    fn verify_roster(&self, owner_pk: &[u8], roster: &TxGroupRoster) -> Result<(), EngineError> {
        for policy in [Policy::Classic, Policy::PostQuantum, Policy::Hybrid] {
            let mut body = roster.clone();
            body.sig = vec![0; sign_sig_len(policy)];
            let bytes = self.roster_bytes(&body)?;
            if self
                .suite
                .sign()
                .verify(policy, owner_pk, &bytes, &roster.sig)
                .is_ok()
            {
                return Ok(());
            }
        }
        Err(EngineError::MalformedPayload)
    }

    fn identity_secret(
        &self,
        state: &EngineState,
        user_id: &UserId,
        identity_id: &IdentityId,
    ) -> Result<IdentityKeys, EngineError> {
        state
            .bodies()
            .iter()
            .find_map(|tx| match &tx.payload {
                TxPayload::EngineCreateIdentity {
                    user_id: u,
                    identity_id: i,
                    policy,
                    encryption,
                    signing,
                } if u == user_id && i == identity_id => Some((
                    *policy,
                    encryption.public_bytes().to_vec(),
                    signing.public_bytes().to_vec(),
                    encryption.secret_bytes().to_vec(),
                    signing.secret_bytes().to_vec(),
                )),
                _ => None,
            })
            .ok_or(EngineError::UnknownIds)
    }

    fn identity_for_signing(
        &self,
        state: &EngineState,
        signing_pk: &[u8],
    ) -> Option<(UserId, IdentityId)> {
        state.bodies().iter().find_map(|tx| match &tx.payload {
            TxPayload::EngineCreateIdentity {
                user_id,
                identity_id,
                signing,
                ..
            } if signing.public_bytes() == signing_pk => Some((*user_id, *identity_id)),
            _ => None,
        })
    }

    fn dm_with_peer(
        &self,
        state: &EngineState,
        user: UserId,
        identity: IdentityId,
        peer_signing: &[u8],
    ) -> Option<ConversationId> {
        let (_, _, local, _, _) = self.identity_secret(state, &user, &identity).ok()?;
        state
            .identity(user, identity)?
            .conversations
            .iter()
            .find_map(|(cid, node)| {
                if matches!(node.kind, IdentityConversation::DirectMessage { .. })
                    && dm_peer(state, *cid, &local)
                        .is_some_and(|(pk, _)| pk.as_bytes() == peer_signing)
                {
                    Some(*cid)
                } else {
                    None
                }
            })
    }

    fn owner_ids(&self, state: &EngineState, cid: ConversationId) -> Option<(UserId, IdentityId)> {
        state.owner(cid)
    }

    #[rustfmt::skip]
    pub(super) fn member_name(
        &self,
        state: &EngineState,
        cid: ConversationId,
        signing_pk: &crate::protocol::v1::SigningPublicKey,
        fallback: &DisplayName,
    ) -> DisplayName {
        if let Some((user, identity)) = state.owner(cid)
            && let Ok((_, _, local, _, _)) = self.identity_secret(state, &user, &identity)
            && local == signing_pk.as_bytes()
            && let Some(name) = state.display_name(identity)
        {
            return name.clone();
        }
        let mut resolved = fallback.clone();
        if let Some((user, identity)) = state.owner(cid)
            && let Some(dm) = self.dm_with_peer(state, user, identity, signing_pk.as_bytes())
        {
            let senders = state
                .established(dm)
                .map(|chains| chains.chat_senders.clone())
                .unwrap_or_default();
            let mut best: Option<(u64, u64, [u8; 32], DisplayName)> = None;
            for (id, tx) in state.body_pairs() {
                if tx.conversation_id != dm {
                    continue;
                }
                let Some(sender) = senders.get(&id) else {
                    continue;
                };
                if sender.as_bytes() != signing_pk.as_bytes() {
                    continue;
                }
                let TxPayload::Name { name } = &tx.payload else {
                    continue;
                };
                let idb = *id.as_bytes();
                let replace = best.as_ref().is_none_or(|(wall, counter, prev, _)| {
                    (tx.hlc.wall_ms, tx.hlc.counter, idb) > (*wall, *counter, *prev)
                });
                if replace {
                    best = Some((tx.hlc.wall_ms, tx.hlc.counter, idb, name.clone()));
                }
            }
            if let Some((_, _, _, name)) = best {
                resolved = name;
            } else if let Some(parent) = state.established_parent(dm) {
                let mut found = None;
                if let Some(intro) = invitee_intro_for(state, parent)
                    && intro.signing_pk == *signing_pk
                {
                    found = Some(intro.name.clone());
                }
                if found.is_none()
                    && let Some(intro) = inviter_intro_for(state, parent)
                    && intro.signing_pk == *signing_pk
                {
                    found = Some(intro.name.clone());
                }
                if let Some(name) = found {
                    resolved = name;
                } }
        }
        resolved
    }

    #[rustfmt::skip]
    fn member_photo(
        &self,
        state: &EngineState,
        cid: ConversationId,
        signing_pk: &crate::protocol::v1::SigningPublicKey,
    ) -> Option<crate::protocol::v1::ProfilePic> {
        if let Some((user, identity)) = state.owner(cid)
            && let Ok((_, _, local, _, _)) = self.identity_secret(state, &user, &identity)
            && local == signing_pk.as_bytes()
        {
            return state.profile_pic(identity);
        }
        let mut resolved = None;
        if let Some((user, identity)) = state.owner(cid)
            && let Some(dm) = self.dm_with_peer(state, user, identity, signing_pk.as_bytes())
        {
            let senders = state
                .established(dm)
                .map(|chains| chains.chat_senders.clone())
                .unwrap_or_default();
            let mut best: Option<(u64, u64, [u8; 32], Option<crate::protocol::v1::ProfilePic>)> =
                None;
            for (id, tx) in state.body_pairs() {
                if tx.conversation_id != dm {
                    continue;
                }
                let Some(sender) = senders.get(&id) else {
                    continue;
                };
                if sender.as_bytes() != signing_pk.as_bytes() {
                    continue;
                }
                let TxPayload::Photo { profile_pic } = &tx.payload else {
                    continue;
                };
                let idb = *id.as_bytes();
                let replace = best.as_ref().is_none_or(|(wall, counter, prev, _)| {
                    (tx.hlc.wall_ms, tx.hlc.counter, idb) > (*wall, *counter, *prev)
                });
                if replace {
                    best = Some((tx.hlc.wall_ms, tx.hlc.counter, idb, profile_pic.clone()));
                }
            }
            if let Some((_, _, _, photo)) = best {
                resolved = photo;
            } else if let Some(parent) = state.established_parent(dm) {
                let mut found = None;
                if let Some(intro) = invitee_intro_for(state, parent)
                    && intro.signing_pk == *signing_pk
                {
                    found = Some(intro.profile_pic.clone());
                }
                if found.is_none()
                    && let Some(intro) = inviter_intro_for(state, parent)
                    && intro.signing_pk == *signing_pk
                {
                    found = Some(intro.profile_pic.clone());
                }
                if found.is_some() {
                    resolved = found.flatten();
                } }
        }
        resolved
    }
}

pub(super) fn group_phase(state: &EngineState, cid: ConversationId) -> Option<&GroupPhase> {
    for user in state.users.values() {
        for ident in user.identities.values() {
            if let Some(IdentityConversation::Group(phase)) =
                ident.conversations.get(&cid).map(|n| &n.kind)
            {
                return Some(phase);
            }
        }
    }
    None
}

pub(super) fn live_mut(state: &mut EngineState, cid: ConversationId) -> Option<&mut GroupLive> {
    match group_phase_mut(state, cid) {
        Some(GroupPhase::Live(live)) => Some(live),
        _ => None,
    }
}

#[cfg(test)]
pub(super) fn roster_body(payload: &TxPayload) -> Option<TxGroupRoster> {
    match payload {
        TxPayload::GroupRoster(body) => Some(body.clone()),
        _ => None,
    }
}

pub(super) fn group_phase_mut(
    state: &mut EngineState,
    cid: ConversationId,
) -> Option<&mut GroupPhase> {
    for user in state.users.values_mut() {
        for ident in user.identities.values_mut() {
            if let Some(node) = ident.conversations.get_mut(&cid)
                && let IdentityConversation::Group(phase) = &mut node.kind
            {
                return Some(phase);
            }
        }
    }
    None
}

#[rustfmt::skip]
fn rekey_after_drop(
    hmac: &dyn super::super::hmac::HmacSha256,
    live: &mut GroupLive,
    signing_pk: &SigningPublicKey,
    local: Option<&[u8]>,
) -> Result<(), EngineError> {
    let mut info = super::super::limits::GROUP_REKEY_INFO.to_vec();
    info.extend_from_slice(signing_pk.as_bytes());
    live.prior_secrets.push(live.secret);
    live.secret = Secret::from_bytes(
        expand(
            hmac,
            &HmacSha256Key::from_bytes(*live.secret.as_bytes()),
            &info,
        )
        .into_bytes(),
    );
    live.chains.prior_recv.push(live.chains.recv.clone());
    live.chains.send.clear();
    live.chains.recv.clear();
    if let Some(sign) = local {
        let chain = super::super::chain::join(hmac, &live.secret, super::super::payload::ConversationSort::Group, sign)?;
        live.chains
            .send
            .insert(crate::protocol::v1::Actor::signing(sign.to_vec()), chain); }
    Ok(())
}

fn depart_member(live: &mut GroupLive, signing_pk: &SigningPublicKey) {
    if let Some(index) = live
        .members
        .iter()
        .position(|member| member.signing_pk == *signing_pk)
    {
        let member = live.members.remove(index);
        if !live
            .prior_members
            .iter()
            .any(|kept| kept.signing_pk == member.signing_pk)
        {
            live.prior_members.push(member);
        }
    }
}

pub(super) fn group_live(state: &EngineState, cid: ConversationId) -> Option<&GroupLive> {
    match group_phase(state, cid) {
        Some(GroupPhase::Live(live)) => Some(live),
        _ => None,
    }
}

pub(super) fn dm_peer(
    state: &EngineState,
    dm: ConversationId,
    local_sign: &[u8],
) -> Option<(
    super::super::SigningPublicKey,
    super::super::EncryptionPublicKey,
)> {
    let parent = state.established_parent(dm)?;
    let inviter = inviter_intro_for(state, parent)?;
    let invitee = invitee_intro_for(state, parent)?;
    if inviter.signing_pk.as_bytes() == local_sign {
        Some((invitee.signing_pk.clone(), invitee.encryption_pk.clone()))
    } else if invitee.signing_pk.as_bytes() == local_sign {
        Some((inviter.signing_pk.clone(), inviter.encryption_pk.clone()))
    } else {
        None
    }
}

fn seal_group_secret(
    engine: &Engine,
    rng: &dyn Rng,
    policy: Policy,
    pk: &[u8],
    group_secret: &[u8],
) -> Result<Vec<u8>, EngineError> {
    let seed = KemSeed::from_pair(rng.random32(), rng.random32());
    let (shared, ct) = engine
        .suite
        .kem()
        .wrap(policy, pk, &seed)
        .map_err(|_| EngineError::MalformedPayload)?;
    let key = expand(
        engine.suite.hmac(),
        &HmacSha256Key::from_bytes(shared32(&shared)),
        GROUP_SECRET_INFO,
    )
    .into_bytes();
    let rnd = rng.random32();
    let mut nonce = [0u8; PACKET_NONCE_LEN];
    nonce.copy_from_slice(&rnd.as_bytes()[..PACKET_NONCE_LEN]);
    let sealed = engine.suite.aead().seal(
        &AeadKey::from_bytes(key),
        &AeadNonce::from_bytes(nonce),
        b"",
        group_secret,
    );
    let mut out = ct;
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

fn open_group_secret(
    engine: &Engine,
    policy: Policy,
    sk: &[u8],
    packed: &[u8],
) -> Result<[u8; 32], EngineError> {
    let ct_len = super::super::kem::kem_ct_len(policy);
    if packed.len() <= ct_len + PACKET_NONCE_LEN {
        return Err(EngineError::MalformedPayload);
    }
    let (ct, rest) = packed.split_at(ct_len);
    let shared = engine
        .suite
        .kem()
        .unwrap(policy, sk, ct)
        .map_err(|_| EngineError::MalformedPayload)?;
    let key = expand(
        engine.suite.hmac(),
        &HmacSha256Key::from_bytes(shared32(&shared)),
        GROUP_SECRET_INFO,
    )
    .into_bytes();
    let (nonce_bytes, aead_ct) = rest.split_at(PACKET_NONCE_LEN);
    let mut nonce = [0u8; PACKET_NONCE_LEN];
    nonce.copy_from_slice(nonce_bytes);
    let plain = engine
        .suite
        .aead()
        .open(
            &AeadKey::from_bytes(key),
            &AeadNonce::from_bytes(nonce),
            b"",
            aead_ct,
        )
        .map_err(|_| EngineError::MalformedPayload)?;
    plain.try_into().map_err(|_| EngineError::MalformedPayload)
}

fn shared32(shared: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let n = shared.len().min(32);
    out[..n].copy_from_slice(&shared[..n]);
    out
}

pub(super) fn group_json(
    b64u: &dyn super::super::Base64Url,
    phase: &GroupPhase,
) -> super::super::Json {
    use super::super::Json;
    let bstr = |bytes: &[u8]| Json::String(b64u.encode(bytes));
    match phase {
        GroupPhase::Failed(reason) => {
            Json::Object(vec![("failed".into(), Json::String(format!("{reason:?}")))])
        }
        GroupPhase::Offer(offer) => Json::Object(vec![
            ("offer".into(), Json::Bool(true)),
            ("secret".into(), bstr(offer.secret.as_bytes())),
            ("name".into(), Json::String(offer.name.as_str().into())),
            ("owner".into(), bstr(&offer.owner_signing_pk)),
            (
                "owner_send_tag_key".into(),
                bstr(offer.owner_send_tag_key.as_bytes()),
            ),
            (
                "owner_eph_send_tag_key".into(),
                bstr(offer.owner_eph_send_tag_key.as_bytes()),
            ),
            ("from".into(), bstr(offer.from_conversation_id.as_bytes())),
            (
                "photo".into(),
                match &offer.photo {
                    Some(pic) => bstr(pic.as_bytes()),
                    None => Json::Null,
                },
            ),
            (
                "persistents".into(),
                Json::Array(
                    offer
                        .persistents
                        .iter()
                        .map(super::super::codec::durable_json)
                        .collect(),
                ),
            ),
            (
                "ephemerals".into(),
                Json::Array(
                    offer
                        .ephemerals
                        .iter()
                        .map(super::super::codec::ephemeral_json)
                        .collect(),
                ),
            ),
        ]),
        GroupPhase::Live(live) => Json::Object(vec![
            ("secret".into(), bstr(live.secret.as_bytes())),
            (
                "prior_secrets".into(),
                Json::Array(
                    live.prior_secrets
                        .iter()
                        .map(|secret| bstr(secret.as_bytes()))
                        .collect(),
                ),
            ),
            (
                "prior_members".into(),
                Json::Array(
                    live.prior_members
                        .iter()
                        .map(|member| member_json(b64u, member))
                        .collect(),
                ),
            ),
            ("name".into(), Json::String(live.name.as_str().into())),
            ("owner".into(), bstr(&live.owner_signing_pk)),
            ("epoch".into(), Json::Number(live.epoch)),
            ("list_from".into(), Json::Number(live.list_from.as_u64())),
            (
                "photo".into(),
                match &live.photo {
                    Some(pic) => bstr(pic.as_bytes()),
                    None => Json::Null,
                },
            ),
            (
                "persistents".into(),
                Json::Array(
                    live.persistents
                        .iter()
                        .map(super::super::codec::durable_json)
                        .collect(),
                ),
            ),
            (
                "ephemerals".into(),
                Json::Array(
                    live.ephemerals
                        .iter()
                        .map(super::super::codec::ephemeral_json)
                        .collect(),
                ),
            ),
            (
                "members".into(),
                Json::Array(
                    live.members
                        .iter()
                        .map(|member| member_json(b64u, member))
                        .collect(),
                ),
            ),
            (
                "pending".into(),
                Json::Array(
                    live.pending
                        .iter()
                        .map(|row| pending_json(b64u, row))
                        .collect(),
                ),
            ),
        ]),
    }
}

pub(super) fn parse_group(
    b64u: &dyn super::super::Base64Url,
    value: &super::super::Json,
) -> Result<GroupPhase, EngineError> {
    use super::super::Json;
    let Json::Object(m) = value else {
        return Err(EngineError::MalformedPersist);
    };
    let field = |name: &str| {
        m.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
            .ok_or(EngineError::MalformedPersist)
    };
    if let Some(failed) = m.iter().find(|(k, _)| k == "failed").map(|(_, v)| v) {
        let Json::String(reason) = failed else {
            return Err(EngineError::MalformedPersist);
        };
        let end = match reason.as_str() {
            "OfferRejected" => super::query::GroupEnd::OfferRejected,
            "Kicked" => super::query::GroupEnd::Kicked,
            "Left" => super::query::GroupEnd::Left,
            _ => return Err(EngineError::MalformedPersist),
        };
        return Ok(GroupPhase::Failed(end));
    }
    let secret = Secret::from_bytes(decode32(b64u, field("secret")?)?);
    let name = match field("name")? {
        Json::String(s) => {
            DisplayName::try_from(s.as_str()).map_err(|_| EngineError::MalformedPersist)?
        }
        _ => return Err(EngineError::MalformedPersist),
    };
    let owner = decode_vec(b64u, field("owner")?)?;
    if m.iter().any(|(k, _)| k == "offer") {
        let from = ConversationId::from_bytes(decode32(b64u, field("from")?)?);
        return Ok(GroupPhase::Offer(Box::new(GroupOffer {
            secret,
            name,
            photo: match optional_field(m, "photo") {
                Some(Json::Null) | None => None,
                Some(other) => Some(
                    ProfilePic::try_from(decode_vec(b64u, other)?.as_slice())
                        .map_err(|_| EngineError::MalformedPersist)?,
                ),
            },
            owner_signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(owner),
            owner_send_tag_key: super::super::TagKey::from_bytes(decode32(
                b64u,
                field("owner_send_tag_key")?,
            )?),
            owner_eph_send_tag_key: super::super::TagKey::from_bytes(decode32(
                b64u,
                field("owner_eph_send_tag_key")?,
            )?),
            from_conversation_id: from,
            persistents: super::super::codec::parse_durable_list(field("persistents")?)
                .map_err(|_| EngineError::MalformedPersist)?,
            ephemerals: match optional_field(m, "ephemerals") {
                Some(value) => super::super::codec::parse_ephemeral_list(value)
                    .map_err(|_| EngineError::MalformedPersist)?,
                None => Vec::new(),
            },
        })));
    }
    let epoch = match field("epoch")? {
        Json::Number(n) => *n,
        _ => return Err(EngineError::MalformedPersist),
    };
    Ok(GroupPhase::Live(Box::new(GroupLive {
        secret,
        prior_secrets: match optional_field(m, "prior_secrets") {
            Some(Json::Array(items)) => {
                let mut out = Vec::new();
                for item in items {
                    let bytes = decode_vec(b64u, item)?;
                    let arr: [u8; 32] = bytes
                        .try_into()
                        .map_err(|_| EngineError::MalformedPersist)?;
                    out.push(Secret::from_bytes(arr));
                }
                out
            }
            Some(_) => return Err(EngineError::MalformedPersist),
            None => Vec::new(),
        },
        prior_members: match optional_field(m, "prior_members") {
            Some(value) => parse_members(b64u, value)?,
            None => Vec::new(),
        },
        name,
        photo: match optional_field(m, "photo") {
            Some(Json::Null) | None => None,
            Some(other) => Some(
                ProfilePic::try_from(decode_vec(b64u, other)?.as_slice())
                    .map_err(|_| EngineError::MalformedPersist)?,
            ),
        },
        owner_signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(owner),
        persistents: super::super::codec::parse_durable_list(field("persistents")?)
            .map_err(|_| EngineError::MalformedPersist)?,
        ephemerals: match optional_field(m, "ephemerals") {
            Some(value) => super::super::codec::parse_ephemeral_list(value)
                .map_err(|_| EngineError::MalformedPersist)?,
            None => Vec::new(),
        },
        members: match optional_field(m, "members") {
            Some(value) => parse_members(b64u, value)?,
            None => Vec::new(),
        },
        pending: match optional_field(m, "pending") {
            Some(value) => parse_pending(b64u, value)?,
            None => Vec::new(),
        },
        epoch,
        log: std::collections::BTreeMap::new(),
        chains: super::chains::EstablishedChains::default(),
        list_from: match optional_field(m, "list_from") {
            Some(Json::Number(n)) => super::super::TimeBin::from_u64(*n),
            Some(_) => return Err(EngineError::MalformedPersist),
            None => super::super::TimeBin::from_u64(0),
        },
    })))
}

fn optional_field<'a>(
    m: &'a [(String, super::super::Json)],
    key: &str,
) -> Option<&'a super::super::Json> {
    m.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn member_json(
    b64u: &dyn super::super::Base64Url,
    member: &super::super::payload::GroupMember,
) -> super::super::Json {
    use super::super::Json;
    let bstr = |bytes: &[u8]| Json::String(b64u.encode(bytes));
    Json::Object(vec![
        ("signing_pk".into(), bstr(&member.signing_pk)),
        ("encryption_pk".into(), bstr(&member.encryption_pk)),
        ("send_tag_key".into(), bstr(member.send_tag_key.as_bytes())),
        (
            "eph_send_tag_key".into(),
            bstr(member.eph_send_tag_key.as_bytes()),
        ),
    ])
}

fn pending_json(b64u: &dyn super::super::Base64Url, row: &GroupPending) -> super::super::Json {
    use super::super::Json;
    let bstr = |bytes: &[u8]| Json::String(b64u.encode(bytes));
    Json::Object(vec![
        ("signing_pk".into(), bstr(&row.signing_pk)),
        ("encryption_pk".into(), bstr(&row.encryption_pk)),
        ("from".into(), bstr(row.from_conversation_id.as_bytes())),
        ("name".into(), Json::String(row.name.as_str().into())),
        (
            "photo".into(),
            match &row.photo {
                Some(pic) => bstr(pic.as_bytes()),
                None => Json::Null,
            },
        ),
    ])
}

fn parse_members(
    b64u: &dyn super::super::Base64Url,
    value: &super::super::Json,
) -> Result<Vec<super::super::payload::GroupMember>, EngineError> {
    let super::super::Json::Array(items) = value else {
        return Err(EngineError::MalformedPersist);
    };
    items.iter().map(|item| parse_member(b64u, item)).collect()
}

fn parse_member(
    b64u: &dyn super::super::Base64Url,
    value: &super::super::Json,
) -> Result<super::super::payload::GroupMember, EngineError> {
    use super::super::payload::GroupMember;
    let super::super::Json::Object(m) = value else {
        return Err(EngineError::MalformedPersist);
    };
    let field = |name: &str| {
        m.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
            .ok_or(EngineError::MalformedPersist)
    };
    Ok(GroupMember {
        #[rustfmt::skip]
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(decode_vec(b64u, field("signing_pk")?)?),
        #[rustfmt::skip]
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(decode_vec(b64u, field("encryption_pk")?)?),
        send_tag_key: super::super::TagKey::from_bytes(decode32(b64u, field("send_tag_key")?)?),
        #[rustfmt::skip]
        eph_send_tag_key: super::super::TagKey::from_bytes(decode32(b64u, field("eph_send_tag_key")?)?),
    })
}

fn parse_pending(
    b64u: &dyn super::super::Base64Url,
    value: &super::super::Json,
) -> Result<Vec<GroupPending>, EngineError> {
    let super::super::Json::Array(items) = value else {
        return Err(EngineError::MalformedPersist);
    };
    items
        .iter()
        .map(|item| parse_one_pending(b64u, item))
        .collect()
}

fn parse_one_pending(
    b64u: &dyn super::super::Base64Url,
    value: &super::super::Json,
) -> Result<GroupPending, EngineError> {
    let super::super::Json::Object(m) = value else {
        return Err(EngineError::MalformedPersist);
    };
    let field = |name: &str| {
        m.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
            .ok_or(EngineError::MalformedPersist)
    };
    let name = match field("name")? {
        super::super::Json::String(s) => {
            DisplayName::try_from(s.as_str()).map_err(|_| EngineError::MalformedPersist)?
        }
        _ => return Err(EngineError::MalformedPersist),
    };
    Ok(GroupPending {
        #[rustfmt::skip]
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(decode_vec(b64u, field("signing_pk")?)?),
        #[rustfmt::skip]
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(decode_vec(b64u, field("encryption_pk")?)?),
        from_conversation_id: ConversationId::from_bytes(decode32(b64u, field("from")?)?),
        name,
        photo: match optional_field(m, "photo") {
            Some(super::super::Json::Null) | None => None,
            #[rustfmt::skip]
            Some(other) => Some(ProfilePic::try_from(decode_vec(b64u, other)?.as_slice()).map_err(|_| EngineError::MalformedPersist)?),
        },
    })
}

fn decode32(
    b64u: &dyn super::super::Base64Url,
    value: &super::super::Json,
) -> Result<[u8; 32], EngineError> {
    let super::super::Json::String(s) = value else {
        return Err(EngineError::MalformedPersist);
    };
    let bytes = b64u.decode(s).map_err(|_| EngineError::MalformedPersist)?;
    bytes.try_into().map_err(|_| EngineError::MalformedPersist)
}

fn decode_vec(
    b64u: &dyn super::super::Base64Url,
    value: &super::super::Json,
) -> Result<Vec<u8>, EngineError> {
    let super::super::Json::String(s) = value else {
        return Err(EngineError::MalformedPersist);
    };
    b64u.decode(s).map_err(|_| EngineError::MalformedPersist)
}

#[cfg(test)]
mod tests {
    use super::super::super::Json;
    use super::parse_group;
    use crate::protocol::v1::fixtures::test_engine;

    #[test]
    fn group_fold_rejects_bad_shapes() {
        let engine = test_engine();
        let b64 = engine.suite.b64u();
        assert!(parse_group(b64, &Json::Null).is_err());
        assert!(
            parse_group(
                b64,
                &Json::Object(vec![("failed".into(), Json::Bool(true))])
            )
            .is_err()
        );
        for reason in ["OfferRejected", "Kicked", "Left"] {
            assert!(
                parse_group(
                    b64,
                    &Json::Object(vec![("failed".into(), Json::String(reason.into()))])
                )
                .is_ok()
            );
        }
        assert!(
            parse_group(
                b64,
                &Json::Object(vec![("failed".into(), Json::String("nope".into()))])
            )
            .is_err()
        );
        assert!(
            parse_group(
                b64,
                &Json::Object(vec![
                    ("secret".into(), Json::String(b64.encode(&[1; 32]))),
                    ("name".into(), Json::Number(1)),
                    ("owner".into(), Json::String(b64.encode(&[2; 32]))),
                ])
            )
            .is_err()
        );
        assert!(
            parse_group(
                b64,
                &Json::Object(vec![
                    ("offer".into(), Json::Bool(true)),
                    ("secret".into(), Json::String(b64.encode(&[1; 32]))),
                    ("name".into(), Json::String("G".into())),
                    ("owner".into(), Json::String(b64.encode(&[2; 32]))),
                    (
                        "owner_send_tag_key".into(),
                        Json::String(b64.encode(&[4; 32])),
                    ),
                    (
                        "owner_eph_send_tag_key".into(),
                        Json::String(b64.encode(&[5; 32])),
                    ),
                    ("from".into(), Json::String(b64.encode(&[3; 32]))),
                    (
                        "persistents".into(),
                        Json::Array(vec![super::super::super::codec::durable_json(
                            &crate::protocol::v1::fixtures::sample_durable(),
                        )]),
                    ),
                ])
            )
            .is_ok()
        );
        assert!(
            parse_group(
                b64,
                &Json::Object(vec![
                    ("offer".into(), Json::Bool(true)),
                    ("secret".into(), Json::String(b64.encode(&[1; 32]))),
                    ("name".into(), Json::String("G".into())),
                    ("owner".into(), Json::String(b64.encode(&[2; 32]))),
                    (
                        "owner_send_tag_key".into(),
                        Json::String(b64.encode(&[4; 32])),
                    ),
                    (
                        "owner_eph_send_tag_key".into(),
                        Json::String(b64.encode(&[5; 32])),
                    ),
                    ("from".into(), Json::String(b64.encode(&[3; 32]))),
                    ("photo".into(), Json::String(b64.encode(&[1]))),
                ])
            )
            .is_err()
        );
        assert!(
            parse_group(
                b64,
                &Json::Object(vec![
                    ("offer".into(), Json::Bool(true)),
                    ("secret".into(), Json::String(b64.encode(&[1; 32]))),
                    ("name".into(), Json::String("G".into())),
                    ("owner".into(), Json::String(b64.encode(&[2; 32]))),
                    (
                        "owner_send_tag_key".into(),
                        Json::String(b64.encode(&[4; 32])),
                    ),
                    (
                        "owner_eph_send_tag_key".into(),
                        Json::String(b64.encode(&[5; 32])),
                    ),
                    ("from".into(), Json::String(b64.encode(&[3; 32]))),
                    ("photo".into(), Json::Null),
                    (
                        "persistents".into(),
                        Json::Array(vec![super::super::super::codec::durable_json(
                            &crate::protocol::v1::fixtures::sample_durable(),
                        )]),
                    ),
                ])
            )
            .is_ok()
        );
        assert!(
            parse_group(
                b64,
                &Json::Object(vec![
                    ("secret".into(), Json::String(b64.encode(&[1; 32]))),
                    ("name".into(), Json::String("G".into())),
                    ("owner".into(), Json::String(b64.encode(&[2; 32]))),
                    ("epoch".into(), Json::String("no".into())),
                ])
            )
            .is_err()
        );
        assert!(
            parse_group(
                b64,
                &Json::Object(vec![
                    ("secret".into(), Json::String(b64.encode(&[1; 32]))),
                    ("name".into(), Json::String("G".into())),
                    ("owner".into(), Json::String(b64.encode(&[2; 32]))),
                    ("epoch".into(), Json::Number(1)),
                    ("list_from".into(), Json::Bool(true)),
                ])
            )
            .is_err()
        );
        let persistents = Json::Array(vec![super::super::super::codec::durable_json(
            &crate::protocol::v1::fixtures::sample_durable(),
        )]);
        let bare = parse_group(
            b64,
            &Json::Object(vec![
                ("secret".into(), Json::String(b64.encode(&[1; 32]))),
                ("name".into(), Json::String("G".into())),
                ("owner".into(), Json::String(b64.encode(&[2; 32]))),
                ("epoch".into(), Json::Number(1)),
                ("persistents".into(), persistents.clone()),
            ]),
        )
        .expect("bare");
        assert!(matches!(
            bare,
            super::GroupPhase::Live(ref live)
                if live.members.is_empty()
                    && live.photo.is_none()
                    && live.persistents.len() == 1
                    && live.ephemerals.is_empty()
                    && live.pending.is_empty()
        ));
        let row = |extra: Vec<(String, Json)>| {
            let mut members = vec![
                ("secret".into(), Json::String(b64.encode(&[1; 32]))),
                ("name".into(), Json::String("G".into())),
                ("owner".into(), Json::String(b64.encode(&[2; 32]))),
                ("epoch".into(), Json::Number(1)),
            ];
            if extra.iter().all(|(k, _)| k != "persistents") {
                members.push(("persistents".into(), persistents.clone()));
            }
            members.extend(extra);
            Json::Object(members)
        };
        assert!(parse_group(b64, &row(vec![("photo".into(), Json::Null)])).is_ok());
        assert!(
            parse_group(
                b64,
                &row(vec![("photo".into(), Json::String(b64.encode(&[1])))])
            )
            .is_err()
        );
        assert!(parse_group(b64, &row(vec![("persistents".into(), Json::Null)])).is_err());
        assert!(parse_group(b64, &row(vec![("ephemerals".into(), Json::Null)])).is_err());
        assert!(parse_group(b64, &row(vec![("members".into(), Json::Null)])).is_err());
        assert!(
            parse_group(
                b64,
                &row(vec![("members".into(), Json::Array(vec![Json::Null]))])
            )
            .is_err()
        );
        assert!(parse_group(b64, &row(vec![("pending".into(), Json::Null)])).is_err());
        assert!(parse_group(b64, &row(vec![("prior_secrets".into(), Json::Null)])).is_err());
        assert!(
            parse_group(
                b64,
                &row(vec![(
                    "prior_secrets".into(),
                    Json::Array(vec![Json::String(b64.encode(&[1; 8]))])
                )])
            )
            .is_err()
        );
        assert!(
            parse_group(
                b64,
                &row(vec![(
                    "prior_secrets".into(),
                    Json::Array(vec![Json::String(b64.encode(&[7; 32]))])
                )])
            )
            .is_ok()
        );
        assert!(
            parse_group(
                b64,
                &row(vec![("pending".into(), Json::Array(vec![Json::Null]))])
            )
            .is_err()
        );
        let mut webp = vec![0u8; 12];
        webp[0..4].copy_from_slice(b"RIFF");
        webp[8..12].copy_from_slice(b"WEBP");
        let pending = Json::Object(vec![
            ("signing_pk".into(), Json::String(b64.encode(&[4]))),
            ("encryption_pk".into(), Json::String(b64.encode(&[5]))),
            ("from".into(), Json::String(b64.encode(&[6; 32]))),
            ("name".into(), Json::String("Pat".into())),
            ("photo".into(), Json::String(b64.encode(&webp))),
        ]);
        assert!(
            parse_group(
                b64,
                &row(vec![("pending".into(), Json::Array(vec![pending]))])
            )
            .is_ok()
        );
        let bad_name = Json::Object(vec![
            ("signing_pk".into(), Json::String(b64.encode(&[4]))),
            ("encryption_pk".into(), Json::String(b64.encode(&[5]))),
            ("from".into(), Json::String(b64.encode(&[6; 32]))),
            ("name".into(), Json::Number(1)),
        ]);
        assert!(
            parse_group(
                b64,
                &row(vec![("pending".into(), Json::Array(vec![bad_name]))])
            )
            .is_err()
        );
        let pic = crate::protocol::v1::ProfilePic::try_from(webp.as_slice()).expect("pic");
        let with_photo = super::GroupPending {
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![4]),
            encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![5]),
            from_conversation_id: crate::protocol::v1::ConversationId::from_bytes([6; 32]),
            name: crate::protocol::v1::DisplayName::try_from("Pat").expect("n"),
            photo: Some(pic),
        };
        let _ = super::pending_json(b64, &with_photo);
        assert!(parse_group(b64, &Json::Object(vec![("secret".into(), Json::Null)])).is_err());
        assert!(
            parse_group(
                b64,
                &Json::Object(vec![
                    ("secret".into(), Json::String(b64.encode(&[1; 32]))),
                    ("name".into(), Json::String("G".into())),
                    ("owner".into(), Json::Null),
                ])
            )
            .is_err()
        );
    }
}
