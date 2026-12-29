//! Ephemeral-first durable sends on an established DM or Sync conversation.

use super::super::chain::{SendChain, eph_mk, join, mk, open_at, open_plain, seal_packet, step};
use super::super::codec::durable_body_from_json;
use super::super::hmac::{HmacSha256, HmacSha256Key, expand};
use super::super::payload::{
    ConversationSort, PACKET_MAX_UNCOMPRESSED, PacketPlain, PacketPresence, PacketPresenceActive,
    PacketTyping, PacketTypingActive, TxPayload, time_bin,
};
use super::super::{
    Actor, ConversationId, DurableChannel, EngineError, EphemeralChannel, FragIndex, Policy,
    Secret, Tag, TagKey, TimeBin, UnixSeconds,
};
use super::Engine;
use super::heal::{FALLBACK_SECS, LIVE_SECS};
use super::helpers::{
    advance_progress, annotate_cached_mk, frag_parts, invitee_intro_for, inviter_intro_for,
    listen_bins, notice_for, progress_key, prune_cached_mks, set_xor_on, store_durable_last_ack,
};
use super::party::{DeviceConversation, IdentityConversation};
use super::query::{DurableWrite, EphemeralWrite, MutateOk};
use super::state::{BinProgress, EngineState, LivePending};
use crate::protocol::Rng;
use std::collections::BTreeSet;

/// Channel an established packet was posted on.
pub(super) enum LiveChannel<'a> {
    Durable(&'a DurableChannel),
    Eph(&'a EphemeralChannel),
}

pub(super) struct LiveRoute {
    pub(super) sort: ConversationSort,
    pub(super) persistents: Vec<DurableChannel>,
    pub(super) ephemerals: Vec<EphemeralChannel>,
    pub(super) send_tag_key: TagKey,
    pub(super) eph_send_tag_key: TagKey,
    pub(super) actor: Actor,
}

pub(super) fn live_persistent_only(sort: ConversationSort, payload: &TxPayload) -> bool {
    matches!(sort, ConversationSort::Group)
        || matches!(
            payload,
            TxPayload::Advertise { .. } | TxPayload::Wrap { .. } | TxPayload::Ack { .. }
        )
}

/// Presence packet for the live path. The visible form names this device; the quiet form does not.
fn presence_plain(
    visible: bool,
    actor: &[u8],
    seq: u64,
    cid: ConversationId,
    now: u64,
) -> PacketPlain {
    if visible {
        PacketPlain::PresenceActive(PacketPresenceActive {
            actor_id: actor.to_vec(),
            packet_seq: seq,
            conversation_id: cid,
            last_active: now,
        })
    } else {
        PacketPlain::Presence(PacketPresence {
            actor_id: actor.to_vec(),
            packet_seq: seq,
            conversation_id: cid,
        })
    }
}

pub(super) fn bin_tag(hmac: &dyn HmacSha256, key: TagKey, label: &[u8], bin: TimeBin) -> Tag {
    let mut info = label.to_vec();
    info.extend_from_slice(&bin.as_u64().to_be_bytes());
    Tag::from_bytes(expand(hmac, &HmacSha256Key::from_bytes(*key.as_bytes()), &info).into_bytes())
}

/// Established conversations. Handshake rows are omitted because they do not use the live path for chat.
pub(super) fn established_listen_cids(state: &EngineState) -> Vec<ConversationId> {
    established_cids(state)
}

fn established_cids(state: &EngineState) -> Vec<ConversationId> {
    let mut out = Vec::new();
    for user in state.users.values() {
        for ident in user.identities.values() {
            for (cid, node) in &ident.conversations {
                if matches!(node.kind, IdentityConversation::DirectMessage { .. }) {
                    out.push(*cid);
                }
            }
        }
    }
    for (cid, node) in &state.device.conversations {
        if matches!(node.kind, DeviceConversation::Synchronization { .. }) {
            out.push(*cid);
        }
    }
    out
}

impl Engine {
    pub(super) fn deliver_live(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        cid: ConversationId,
        secret: &Secret,
        payloads: &[TxPayload],
    ) -> Result<(), EngineError> {
        if state.established_secret(cid).is_none() {
            return Err(EngineError::WrongPhase);
        }
        for payload in payloads {
            let tx_id = self.tx_id(secret, payload);
            self.post_live(state, rng, cid, secret, tx_id, payload)?;
        }
        Ok(())
    }

    pub(super) fn settle_live(
        &self,
        state: &mut EngineState,
        cid: ConversationId,
        set_xor: Tag,
        now: UnixSeconds,
    ) {
        let chains = state.chains_mut(cid).expect("row");
        for pending in &mut chains.live_pending {
            if pending.set_xor == set_xor {
                pending.acks = pending.acks.saturating_add(1);
            }
        }
        let before = chains.live_pending.len();
        let settled: Vec<_> = chains
            .live_pending
            .iter()
            .filter(|pending| pending.acks >= pending.needed)
            .cloned()
            .collect();
        chains
            .live_pending
            .retain(|pending| pending.acks < pending.needed);
        if chains.live_pending.len() < before {
            chains.live_until = Some(now.saturating_add(LIVE_SECS));
        }
        if let Some(last) = settled.last() {
            let ahead = chains
                .send
                .get(&last.actor)
                .is_none_or(|stored| chain_ahead(&last.sealed_to, stored));
            if ahead {
                chains
                    .send
                    .insert(last.actor.clone(), last.sealed_to.clone());
            }
        }
    }

    #[rustfmt::skip]
    pub(super) fn flush_live(&self, state: &mut EngineState) {
        let now = state.ticked.expect("ticked");
        for cid in established_cids(state) {
            let due: Vec<LivePending> = state
                .established(cid)
                .expect("row")
                .live_pending
                .iter()
                .filter(|pending| now >= pending.sent_at.saturating_add(FALLBACK_SECS))
                .cloned()
                .collect();
            if due.is_empty() {
                continue;
            }
            let Some(route) = self.live_route(state, cid) else {
                continue;
            };
            let tag = bin_tag(
                self.suite.hmac(),
                route.send_tag_key,
                route.sort.persist_label().expect("label"),
                time_bin(now),
            );
            for pending in &due {
                for body in &pending.bodies {
                    for channel in &route.persistents {
                        state.writes.push(DurableWrite {
                            channel: channel.clone(),
                            tag,
                            body: body.clone(),
                        });
                    }
                }
            }
            let chains = state.established_mut(cid).expect("row");
            if let Some(last) = due.last() {
                let ahead = chains
                    .send
                    .get(&last.actor)
                    .is_none_or(|stored| chain_ahead(&last.sealed_to, stored));
                if ahead {
                    #[rustfmt::skip]
                    chains.send.insert(last.actor.clone(), last.sealed_to.clone()); } }
            chains
                .live_pending
                .retain(|pending| now < pending.sent_at.saturating_add(FALLBACK_SECS));
        }
    }

    pub(super) fn post_live(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        cid: ConversationId,
        secret: &Secret,
        tx_id: Tag,
        payload: &TxPayload,
    ) -> Result<(), EngineError> {
        let Some(route) = self.live_route(state, cid) else {
            return Ok(());
        };
        let now = state.ticked.expect("ticked");
        let wait = !live_persistent_only(route.sort, payload) && !route.ephemerals.is_empty();
        let mut chain = self.sending_chain(state, cid, secret, &route)?;
        if wait {
            self.probe_presence(state, rng, cid, &route, &chain, now)?;
        }
        if let Some(owed) = self.mint_if_owed(state, rng, cid, secret)? {
            let owed_payload = state.body(&owed).expect("owed").payload.clone();
            self.post_live(state, rng, cid, secret, owed, &owed_payload)?;
            chain = self.sending_chain(state, cid, secret, &route)?;
        }
        if let Some(mixed) = self.mixed_chain(state, cid, route.sort, &chain, true) {
            let epoch = chain.epoch.as_u64();
            chain = mixed;
            self.drop_mixed_shared(state, cid, true, epoch);
        }
        let body = state.body(&tx_id).expect("tx").clone();
        let mut packed = super::super::chain::packed_tx(&self.suite, &body);
        let set_xor = set_xor_on(state, cid);
        let eph_key = eph_mk(self.suite.hmac(), &chain);
        let mut frag_i = 0u64;
        let mut durable = Vec::new();
        loop {
            #[rustfmt::skip]
            let (packet, n) = super::super::chain::next_fragment(&self.suite, &packed, tx_id, set_xor, chain.packet_seq.as_u64(), frag_i, route.actor.as_bytes())?;
            let finished = matches!(packet, PacketPlain::TxFragLast(_));
            if wait || (route.sort != ConversationSort::Group && !route.ephemerals.is_empty()) {
                let sealed = seal_packet(&self.suite, rng, &eph_key, &packet)?;
                self.push_eph(state, &route, now, sealed);
            }
            let sealed = seal_packet(&self.suite, rng, &mk(self.suite.hmac(), &chain), &packet)?;
            if wait {
                durable.push(sealed);
            } else {
                self.push_durable(state, &route, now, sealed);
            }
            chain = step(self.suite.hmac(), &chain);
            self.note_sent_packet(state, cid);
            packed = packed.get(n..).unwrap_or_default().to_vec();
            frag_i = frag_i.saturating_add(1);
            if finished {
                break;
            }
        }
        if wait {
            let pending = LivePending {
                set_xor,
                sent_at: now,
                bodies: durable,
                sealed_to: chain,
                actor: route.actor,
                acks: 0,
                needed: 1,
            };
            state
                .established_mut(cid)
                .expect("row")
                .live_pending
                .push(pending);
        } else if let Some(chains) = state.established_mut(cid) {
            chains.send.insert(route.actor, chain);
        }
        Ok(())
    }

    pub(super) fn finish_established(
        &self,
        mut state: EngineState,
        rng: &dyn Rng,
        channel: LiveChannel<'_>,
        tag: &Tag,
        body: &[u8],
    ) -> Result<MutateOk, EngineError> {
        let now = Self::require_tick(&state)?;
        let _ = self.require_dek()?;
        if state.device.keys.is_none() {
            self.ensure_device_keys(&mut state, rng, Policy::Classic)?;
        }
        self.reseal_due(&mut state, rng)?;
        let persist = self.ingest_established(&mut state, rng, channel, tag, body, now)?;
        Ok(MutateOk {
            state,
            persist,
            pings: Vec::new(),
        })
    }

    /// Tell the peer this device is here, once, after the process comes online.
    fn probe_presence(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        cid: ConversationId,
        route: &LiveRoute,
        chain: &SendChain,
        now: UnixSeconds,
    ) -> Result<(), EngineError> {
        let chains = state.established(cid).expect("row");
        let live = chains.live_until.is_some_and(|until| now < until);
        if live || chains.presence_sent {
            return Ok(());
        }
        let packet = presence_plain(
            self.shows_online(state, cid),
            route.actor.as_bytes(),
            chain.packet_seq.as_u64(),
            cid,
            now.as_u64(),
        );
        let sealed = seal_packet(&self.suite, rng, &eph_mk(self.suite.hmac(), chain), &packet)?;
        self.push_eph(state, route, now, sealed);
        state.established_mut(cid).expect("row").presence_sent = true;
        Ok(())
    }

    /// Post a typing or presence packet on every ephemeral channel.
    /// `composing` `None` is presence.
    pub(super) fn post_signal(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        cid: ConversationId,
        secret: &Secret,
        composing: Option<bool>,
    ) -> Result<(), EngineError> {
        let route = self.live_route(state, cid).expect("route");
        let now = state.ticked.expect("ticked");
        let chain = self.sending_chain(state, cid, secret, &route)?;
        let actor = route.actor.as_bytes().to_vec();
        let seq = chain.packet_seq.as_u64();
        let packet = match (composing, self.shows_online(state, cid)) {
            (Some(composing), true) => PacketPlain::TypingActive(PacketTypingActive {
                actor_id: actor,
                packet_seq: seq,
                conversation_id: cid,
                last_active: now.as_u64(),
                composing,
            }),
            (Some(composing), false) => PacketPlain::Typing(PacketTyping {
                actor_id: actor,
                packet_seq: seq,
                conversation_id: cid,
                composing,
            }),
            (None, true) => PacketPlain::PresenceActive(PacketPresenceActive {
                actor_id: actor,
                packet_seq: seq,
                conversation_id: cid,
                last_active: now.as_u64(),
            }),
            (None, false) => PacketPlain::Presence(PacketPresence {
                actor_id: actor,
                packet_seq: seq,
                conversation_id: cid,
            }),
        };
        #[rustfmt::skip]
        let sealed = seal_packet(&self.suite, rng, &eph_mk(self.suite.hmac(), &chain), &packet)?;
        self.push_eph(state, &route, now, sealed);
        Ok(())
    }

    /// Chain position the next packet should use. A packet still waiting for a live acknowledgement stays ahead of the stored chain.
    pub(super) fn sending_chain(
        &self,
        state: &EngineState,
        cid: ConversationId,
        secret: &Secret,
        route: &LiveRoute,
    ) -> Result<SendChain, EngineError> {
        #[rustfmt::skip]
        let stored = if let Some(existing) = state.established(cid).and_then(|chains| chains.send.get(&route.actor).cloned()) {
            existing
        } else {
            join(self.suite.hmac(), secret, route.sort, route.actor.as_bytes())?
        };
        let Some(pending) = state.established(cid).and_then(|chains| {
            chains
                .live_pending
                .iter()
                .rev()
                .find(|pending| pending.actor == route.actor)
                .map(|pending| pending.sealed_to.clone())
        }) else {
            return Ok(stored);
        };
        if chain_ahead(&pending, &stored) {
            Ok(pending)
        } else {
            Ok(stored)
        }
    }

    /// Queue one ephemeral write on every ephemeral channel this conversation uses.
    fn push_eph(
        &self,
        state: &mut EngineState,
        route: &LiveRoute,
        now: UnixSeconds,
        body: Vec<u8>,
    ) {
        let tag = bin_tag(
            self.suite.hmac(),
            route.eph_send_tag_key,
            route.sort.eph_label().expect("label"),
            time_bin(now),
        );
        for channel in &route.ephemerals {
            state.eph_writes.push(EphemeralWrite {
                channel: channel.clone(),
                tag,
                body: body.clone(),
            });
        }
    }

    /// Queue one durable write on every durable channel this conversation uses.
    fn push_durable(
        &self,
        state: &mut EngineState,
        route: &LiveRoute,
        now: UnixSeconds,
        body: Vec<u8>,
    ) {
        let tag = bin_tag(
            self.suite.hmac(),
            route.send_tag_key,
            route.sort.persist_label().expect("label"),
            time_bin(now),
        );
        for channel in &route.persistents {
            state.writes.push(DurableWrite {
                channel: channel.clone(),
                tag,
                body: body.clone(),
            });
        }
    }

    /// Channels, actor, and tag key for sending on this established conversation.
    pub(super) fn live_route(&self, state: &EngineState, cid: ConversationId) -> Option<LiveRoute> {
        if let Some(route) = self.group_route(state, cid) {
            return Some(route);
        }
        let parent = state.established_parent(cid)?;
        let notice = notice_for(state, parent)?;
        let (actor, signing) = local_material(self, state, cid)?;
        let (send_tag_key, eph_send_tag_key) = intro_tag_keys(state, parent, &signing)?;
        let sort = if state.is_sync(cid) {
            ConversationSort::Synchronization
        } else {
            ConversationSort::DirectMessage
        };
        Some(LiveRoute {
            sort,
            persistents: notice.persistents.clone(),
            ephemerals: notice.ephemerals.clone(),
            send_tag_key,
            eph_send_tag_key,
            actor,
        })
    }

    /// Open one body addressed to an established conversation and merge it when it decrypts.
    fn ingest_established(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        channel: LiveChannel<'_>,
        tag: &Tag,
        body: &[u8],
        now: UnixSeconds,
    ) -> Result<Vec<Vec<u8>>, EngineError> {
        let persistent = matches!(channel, LiveChannel::Durable(_));
        let Some((cid, secret, sort)) = self.established_match(state, &channel, tag, now) else {
            return Err(EngineError::UnknownTag);
        };
        self.absorb_peer_wraps(state, cid);
        if let Some(persist) =
            self.open_established(state, rng, cid, &secret, sort, body, persistent, now, None)?
        {
            return Ok(persist);
        }
        if sort == ConversationSort::Group
            && let Some(live) = super::group::group_live(state, cid)
        {
            let priors = live.prior_secrets.clone();
            let prior_recv = live.chains.prior_recv.clone();
            let empty = std::collections::BTreeMap::new();
            for (i, prior) in priors.into_iter().enumerate() {
                let recv = prior_recv.get(i).unwrap_or(&empty);
                #[rustfmt::skip]
                let opened = self.open_established(state, rng, cid, &prior, sort, body, persistent, now, Some(recv))?;
                if let Some(persist) = opened {
                    return Ok(persist);
                }
            }
        }
        Err(EngineError::UnknownTag)
    }

    /// Sending route for a live group. Group packets stay on the durable channels.
    fn group_route(&self, state: &EngineState, cid: ConversationId) -> Option<LiveRoute> {
        let live = super::group::group_live(state, cid)?;
        let (actor, signing) = local_material(self, state, cid)?;
        let member = live
            .members
            .iter()
            .find(|member| member.signing_pk.as_bytes() == signing.as_slice())?;
        Some(LiveRoute {
            sort: ConversationSort::Group,
            persistents: live.persistents.clone(),
            ephemerals: live.ephemerals.clone(),
            send_tag_key: member.send_tag_key,
            eph_send_tag_key: member.eph_send_tag_key,
            actor,
        })
    }

    /// Whether this tag is one this device is listening for on an established direct message or sync.
    fn established_match(
        &self,
        state: &EngineState,
        channel: &LiveChannel<'_>,
        tag: &Tag,
        now: UnixSeconds,
    ) -> Option<(ConversationId, Secret, ConversationSort)> {
        for cid in established_cids(state) {
            let parent = state.established_parent(cid)?;
            let notice = notice_for(state, parent)?;
            let matches_ch = match channel {
                LiveChannel::Durable(channel) => notice.persistents.iter().any(|ch| ch == *channel),
                LiveChannel::Eph(channel) => notice.ephemerals.iter().any(|ch| ch == *channel),
            };
            let sort = if state.is_sync(cid) {
                ConversationSort::Synchronization
            } else {
                ConversationSort::DirectMessage
            };
            let persistent = matches!(channel, LiveChannel::Durable(_));
            if matches_ch && self.tag_hits(state, parent, sort, persistent, tag, now) {
                return Some((cid, state.established_secret(cid)?, sort));
            }
        }
        self.group_match(state, channel, tag, now)
    }

    pub(super) fn complete_empty_established_list(
        &self,
        state: &mut EngineState,
        channel: &DurableChannel,
        tag: &Tag,
        now: UnixSeconds,
    ) -> bool {
        let Some((cid, _, _)) = self
            .established_match(state, &LiveChannel::Durable(channel), tag, now)
            .or_else(|| self.group_match(state, &LiveChannel::Durable(channel), tag, now))
        else {
            return false;
        };
        let Some(parent) = state.established_parent(cid) else {
            return self.complete_empty_group_list(state, channel, tag, now, cid);
        };
        let Some((_, signing)) = local_material(self, state, cid) else {
            return false;
        };
        let peer_send = if let Some(intro) = inviter_intro_for(state, parent)
            && intro.signing_pk.as_bytes() != signing.as_slice()
        {
            intro.send_tag_key
        } else if let Some(intro) = invitee_intro_for(state, parent)
            && intro.signing_pk.as_bytes() != signing.as_slice()
        {
            intro.send_tag_key
        } else {
            return false;
        };
        let w = time_bin(now);
        let list_from = state.list_from(parent).unwrap_or(w);
        let mut matched = None;
        let sort = if state.is_sync(cid) {
            ConversationSort::Synchronization
        } else {
            ConversationSort::DirectMessage
        };
        let mut bins = Vec::new();
        for n in list_from.as_u64()..=w.saturating_add(1).as_u64() {
            bins.push(TimeBin::from_u64(n));
        }
        for bin in listen_bins(w) {
            if !bins.contains(&bin) {
                bins.push(bin);
            }
        }
        for bin in bins {
            if let Some(label) = sort.persist_label()
                && bin_tag(self.suite.hmac(), peer_send, label, bin) == *tag
            {
                matched = Some(bin);
                break;
            }
        }
        let Some(bin) = matched else {
            return false;
        };
        let key = progress_key(channel, &peer_send);
        let progress = state
            .bin_progress
            .entry(key)
            .or_insert_with(|| BinProgress {
                channel: channel.clone(),
                tag_key: peer_send,
                watermark: None,
                completed: BTreeSet::new(),
            });
        progress.completed.insert(bin);
        advance_progress(progress, list_from);
        true
    }

    #[rustfmt::skip]
    pub(super) fn complete_empty_group_list(
        &self,
        state: &mut EngineState,
        channel: &DurableChannel,
        tag: &Tag,
        now: UnixSeconds,
        cid: ConversationId,
    ) -> bool {
        let Some(live) = super::group::group_live(state, cid) else {
            return false;
        };
        let keys: Vec<_> = live
            .members
            .iter()
            .chain(live.prior_members.iter())
            .map(|m| m.send_tag_key)
            .collect();
        let list_from = live.list_from;
        let label = ConversationSort::Group.persist_label().expect("label");
        let w = time_bin(now);
        let mut bins = Vec::new();
        for n in list_from.as_u64()..=w.saturating_add(1).as_u64() {
            bins.push(TimeBin::from_u64(n));
        }
        for bin in listen_bins(w) {
            if !bins.contains(&bin) {
                bins.push(bin);
            }
        }
        for send_tag_key in keys {
            for bin in &bins {
                if bin_tag(self.suite.hmac(), send_tag_key, label, *bin) == *tag {
                    let key = progress_key(channel, &send_tag_key);
                    let progress = state
                        .bin_progress
                        .entry(key)
                        .or_insert_with(|| BinProgress {
                            channel: channel.clone(),
                            tag_key: send_tag_key,
                            watermark: None,
                            completed: BTreeSet::new(),
                        });
                    progress.completed.insert(*bin);
                    advance_progress(progress, list_from);
                    return true;
                }
            }
        }
        false
    }

    /// Whether this tag is one this device is listening for on a live group.
    fn group_match(
        &self,
        state: &EngineState,
        channel: &LiveChannel<'_>,
        tag: &Tag,
        now: UnixSeconds,
    ) -> Option<(ConversationId, Secret, ConversationSort)> {
        for user in state.users.values() {
            for ident in user.identities.values() {
                for (cid, node) in &ident.conversations {
                    let live = match &node.kind {
                        super::party::IdentityConversation::Group(
                            super::party::GroupPhase::Live(live),
                        ) => live,
                        _ => continue,
                    };
                    let (label, matches_ch) = match channel {
                        LiveChannel::Durable(durable) => (
                            ConversationSort::Group.persist_label()?,
                            live.persistents.iter().any(|item| item == *durable),
                        ),
                        LiveChannel::Eph(eph) => (
                            ConversationSort::Group.eph_label()?,
                            live.ephemerals.iter().any(|item| item == *eph),
                        ),
                    };
                    if !matches_ch {
                        continue;
                    }
                    let owner_listed = live
                        .members
                        .iter()
                        .any(|member| member.signing_pk == live.owner_signing_pk);
                    if !owner_listed {
                        return Some((*cid, live.secret, ConversationSort::Group));
                    }
                    let w = time_bin(now);
                    let mut catch_up = Vec::new();
                    for n in live.list_from.as_u64()..=w.saturating_add(1).as_u64() {
                        catch_up.push(TimeBin::from_u64(n));
                    }
                    for bin in listen_bins(w) {
                        if !catch_up.contains(&bin) {
                            catch_up.push(bin);
                        }
                    }
                    for member in live.members.iter().chain(live.prior_members.iter()) {
                        let key = match channel {
                            LiveChannel::Durable(_) => member.send_tag_key,
                            LiveChannel::Eph(_) => member.eph_send_tag_key,
                        };
                        for bin in &catch_up {
                            if bin_tag(self.suite.hmac(), key, label, *bin) == *tag {
                                return Some((*cid, live.secret, ConversationSort::Group));
                            }
                        }
                    }
                }
            }
        }
        None
    }

    /// A tag matches when it is the listen tag for one of the recent hour bins.
    fn tag_hits(
        &self,
        state: &EngineState,
        parent: ConversationId,
        sort: ConversationSort,
        persistent: bool,
        tag: &Tag,
        now: UnixSeconds,
    ) -> bool {
        let label = if persistent {
            sort.persist_label()
        } else {
            sort.eph_label()
        }
        .expect("label");
        let mut keys = Vec::new();
        keys.extend(inviter_intro_for(state, parent).map(|intro| {
            if persistent {
                intro.send_tag_key
            } else {
                intro.eph_send_tag_key
            }
        }));
        keys.extend(invitee_intro_for(state, parent).map(|intro| {
            if persistent {
                intro.send_tag_key
            } else {
                intro.eph_send_tag_key
            }
        }));
        let w = time_bin(now);
        let list_from = state.list_from(parent).unwrap_or(w);
        let mut bins = Vec::new();
        for n in list_from.as_u64()..=w.saturating_add(1).as_u64() {
            bins.push(TimeBin::from_u64(n));
        }
        for bin in listen_bins(w) {
            if !bins.contains(&bin) {
                bins.push(bin);
            }
        }
        for key in keys {
            for bin in &bins {
                if bin_tag(self.suite.hmac(), key, label, *bin) == *tag {
                    return true;
                }
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    /// Try each actor who might have sent this body. The first key that opens it wins.
    #[rustfmt::skip]
    fn open_established(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        cid: ConversationId,
        secret: &Secret,
        sort: ConversationSort,
        body: &[u8],
        persistent: bool,
        now: UnixSeconds,
        prior_recv: Option<&std::collections::BTreeMap<Actor, SendChain>>,
    ) -> Result<Option<Vec<Vec<u8>>>, EngineError> {
        let prior = prior_recv.is_some();
        let actors = if sort == ConversationSort::Group {
            group_member_actors(state, cid)
        } else if sort == ConversationSort::Synchronization {
            sync_open_actors(state, cid)
        } else {
            let parent = state.established_parent(cid).expect("parent");
            open_actors(state, parent, sort)
        };
        for actor_bytes in actors {
            let actor = super::helpers::actor_for(sort, &actor_bytes).expect("actor");
            #[rustfmt::skip]
            let joined = join(self.suite.hmac(), secret, sort, &actor_bytes)?;
            let start = if let Some(recv) = prior_recv {
                recv.get(&actor).cloned().unwrap_or(joined)
            } else {
                state
                    .established(cid)
                    .and_then(|chains| chains.recv.get(&actor).cloned())
                    .unwrap_or(joined)
            };
            if !persistent {
                let durable_start = start.clone();
                let eph_start = state
                    .established(cid)
                    .and_then(|chains| chains.eph_recv.get(&actor).cloned())
                    .unwrap_or_else(|| durable_start.clone());
                let mut starts = vec![eph_start];
                if starts[0].packet_seq != durable_start.packet_seq
                    || starts[0].epoch != durable_start.epoch
                {
                    starts.push(durable_start);
                }
                for start in starts {
                    if let Some(mixed) = self.mixed_chain(state, cid, sort, &start, false) {
                        let mut cursor = mixed.clone();
                        for _ in 0..=super::super::chain::SKIP_AHEAD {
                            let key = eph_mk(self.suite.hmac(), &cursor);
                            if let Ok(packet) = open_plain(&self.suite, &key, body) {
                                #[rustfmt::skip]
                                let persist = self.on_established(state, rng, cid, now, &packet, false, actor.as_bytes())?;
                                self.drop_mixed_shared(state, cid, false, start.epoch.as_u64());
                                if matches!(packet, PacketPlain::TxFragMore(_) | PacketPlain::TxFragLast(_))
                                    && let Some(chains) = state.established_mut(cid)
                                {
                                    let next = step(self.suite.hmac(), &cursor);
                                    chains.eph_recv.insert(actor.clone(), next);
                                }
                                return Ok(Some(persist)); }
                            cursor = step(self.suite.hmac(), &cursor);
                        }
                    }
                    let mut cursor = start.clone();
                    for _ in 0..=super::super::chain::SKIP_AHEAD {
                        let key = eph_mk(self.suite.hmac(), &cursor);
                        if let Ok(packet) = open_plain(&self.suite, &key, body) {
                            #[rustfmt::skip]
                            let persist = self.on_established(state, rng, cid, now, &packet, false, actor.as_bytes())?;
                            if let PacketPlain::TxFragLast(last) = &packet {
                                let mut next = cursor.clone();
                                while next.packet_seq.as_u64() <= last.packet_seq {
                                    next = step(self.suite.hmac(), &next);
                                }
                                let ahead = state
                                    .established(cid)
                                    .and_then(|chains| chains.eph_recv.get(&actor))
                                    .is_none_or(|stored| chain_ahead(&next, stored));
                                if ahead && let Some(chains) = state.established_mut(cid) {
                                    chains.eph_recv.insert(actor.clone(), next);
                                }
                            }
                            return Ok(Some(persist));
                        }
                        cursor = step(self.suite.hmac(), &cursor);
                    }
                }
            } else {
                let mut cached = if prior {
                    Vec::new()
                } else {
                    state
                        .established(cid)
                        .and_then(|chains| chains.skipped_mks.get(&actor).cloned())
                        .unwrap_or_default()
                };
                cached.retain(|e| e.expires_at > now);
                let mixed = if prior {
                    None
                } else {
                    self.mixed_chain(state, cid, sort, &start, false)
                };
                if let Ok(opened) = open_at(
                    &self.suite,
                    &start,
                    mixed.as_ref(),
                    &cached,
                    now.as_u64(),
                    body,
                ) {
                    if mixed
                        .as_ref()
                        .is_some_and(|mixed| opened.chain.epoch == mixed.epoch)
                    {
                        self.drop_mixed_shared(state, cid, false, start.epoch.as_u64());
                    }
                    cached.extend(opened.skipped.clone());
                    cached.retain(|e| e.expires_at > now);
                    if !prior {
                        let chains = state.established_mut(cid).expect("row");
                        if cached.is_empty() {
                            chains.skipped_mks.remove(&actor);
                        } else {
                            chains.skipped_mks.insert(actor.clone(), cached);
                        }
                        if !opened.from_cache {
                            chains.recv.insert(actor.clone(), opened.chain);
                        }
                    }
                    let packet_tx = match &opened.packet {
                        PacketPlain::TxFragMore(p) => Some(p.tx_id),
                        PacketPlain::TxFragLast(p) => Some(p.tx_id),
                        _ => None,
                    };
                    if opened.from_cache
                        && let Some(tx_id) = packet_tx
                    {
                        annotate_cached_mk(state, cid, &actor, &opened.mk, tx_id);
                    }
                    let persist = self.on_established(
                        state,
                        rng,
                        cid,
                        now,
                        &opened.packet,
                        true,
                        actor.as_bytes(),
                    )?;
                    prune_cached_mks(state);
                    return Ok(Some(persist));
                }
            }
        }
        Ok(None)
    }

    /// Record a packet that opened, and advance the receive chain to the position after it.
    #[allow(clippy::too_many_arguments)]
    fn on_established(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        cid: ConversationId,
        now: UnixSeconds,
        packet: &PacketPlain,
        persistent: bool,
        actor: &[u8],
    ) -> Result<Vec<Vec<u8>>, EngineError> {
        if packet_actor_id(packet) != actor {
            return Err(EngineError::UnknownTag);
        }
        if !persistent {
            self.observe_ephemeral(state, rng, cid, now, packet)?;
        } else if let PacketPlain::XorAck(ack) = packet {
            store_durable_last_ack(state, cid, actor, ack.set_xor);
            self.note_set_xor(state, rng, cid, ack.set_xor)?;
            self.wrap_watermarked_group(state, rng, cid)?;
            return Ok(Vec::new());
        } else if matches!(
            packet,
            PacketPlain::HealHalfXor(_) | PacketPlain::HealWant(_) | PacketPlain::HealHave(_)
        ) {
            self.on_heal_packet(state, rng, cid, packet)?;
            return Ok(Vec::new());
        }
        self.note_packet_signal(state, cid, now, packet);
        self.accept_fragment(state, rng, cid, packet, persistent, actor)
    }

    /// Store one fragment. When the last fragment arrives, reassemble the transaction and apply it.
    #[allow(clippy::too_many_arguments)]
    fn accept_fragment(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        cid: ConversationId,
        packet: &PacketPlain,
        persistent: bool,
        actor: &[u8],
    ) -> Result<Vec<Vec<u8>>, EngineError> {
        let Some(part) = frag_parts(packet) else {
            return Ok(Vec::new());
        };
        if !state.frags.contains_key(&part.tx_id) {
            let n = state
                .frags
                .values()
                .filter(|set| set.conversation_id == cid)
                .count();
            if n >= super::super::limits::FRAG_SETS_PER_CONVERSATION {
                return Ok(Vec::new());
            }
        }
        let set = state
            .frags
            .entry(part.tx_id)
            .or_insert_with(|| super::state::FragSet {
                conversation_id: cid,
                parts: std::collections::BTreeMap::new(),
                last_i: None,
            });
        if let Some(existing) = set.parts.get(&part.frag_i)
            && existing != &part.frag
        {
            return Err(EngineError::Equivocation);
        }
        if let Some(prev_last) = set.last_i
            && let Some(new_last) = part.last_i
            && prev_last != new_last
        {
            return Err(EngineError::Equivocation);
        }
        set.parts.insert(part.frag_i, part.frag);
        if let Some(last) = part.last_i {
            set.last_i = Some(last);
        }
        let mut out = Vec::new();
        let last = state.frags.get(&part.tx_id).and_then(|set| set.last_i);
        if let Some(last) = last {
            let ready = (0..=last.as_u64()).all(|n| {
                state
                    .frags
                    .get(&part.tx_id)
                    .and_then(|set| set.parts.get(&FragIndex::from_u64(n)))
                    .is_some()
            });
            if !ready {
                return Ok(out);
            }
            let parts: Vec<Vec<u8>> = (0..=last.as_u64())
                .map(|n| {
                    state
                        .frags
                        .get(&part.tx_id)
                        .and_then(|set| set.parts.get(&FragIndex::from_u64(n)))
                        .expect("frag")
                        .clone()
                })
                .collect();
            state.frags.remove(&part.tx_id);
            let mut packed = Vec::new();
            for frag in &parts {
                packed.extend_from_slice(frag);
            }
            #[rustfmt::skip]
        let canonical = self.suite.compress().decompress(&packed, PACKET_MAX_UNCOMPRESSED).map_err(|_| EngineError::MalformedPayload)?;
            #[rustfmt::skip]
        let json = self.suite.canonical_json().decode(&canonical).map_err(|_| EngineError::MalformedPayload)?;
            #[rustfmt::skip]
        let durable = durable_body_from_json(self.suite.b64u(), &json).map_err(|_| EngineError::MalformedPayload)?;
            let engine_payload = matches!(
                durable.payload,
                TxPayload::EngineInit
                    | TxPayload::EngineSetDefaults { .. }
                    | TxPayload::EngineCreateUser { .. }
                    | TxPayload::EngineCreateIdentity { .. }
                    | TxPayload::EngineDeleteUser { .. }
                    | TxPayload::EngineDeleteIdentity { .. }
                    | TxPayload::EngineSetDisplayName { .. }
                    | TxPayload::EngineUnsetDisplayName { .. }
                    | TxPayload::EngineSetProfilePic { .. }
                    | TxPayload::EngineSetDeviceName { .. }
                    | TxPayload::EngineKickDevice { .. }
            );
            if !engine_payload && durable.conversation_id != cid {
                return Err(EngineError::MalformedPayload);
            }
            let secret = if engine_payload {
                self.engine_secret()?
            } else {
                self.conv_secret(state, &cid)?
            };
            if let Some(existing) = state.body(&part.tx_id) {
                if existing.payload == durable.payload {
                    if persistent && let PacketPlain::TxFragLast(last) = packet {
                        store_durable_last_ack(state, cid, actor, last.set_xor);
                        self.note_set_xor(state, rng, cid, last.set_xor)?;
                        self.wrap_watermarked_group(state, rng, cid)?;
                    }
                    return Ok(Vec::new());
                }
                return Err(EngineError::Equivocation);
            }
            if self.tx_id(&secret, &durable.payload) != part.tx_id
                && !super::group::group_live(state, cid).is_some_and(|live| {
                    live.prior_secrets
                        .iter()
                        .any(|prior| self.tx_id(prior, &durable.payload) == part.tx_id)
                })
            {
                return Err(EngineError::MalformedPayload);
            }
            self.gate_roster_sig(state, cid, &durable.payload)?;
            #[rustfmt::skip]
        let _gate = self.handshake_ingest_gate(state, cid, &durable.payload)?;
            let seq = state.next_seq;
            #[rustfmt::skip]
        let rec = self.persist_record_from(state, seq, &durable, actor)?;
            state.persist_log.insert(seq, part.tx_id);
            state.next_seq = state.next_seq.saturating_add(1);
            state.insert_body(part.tx_id, durable.clone())?;
            state.observe_hlc(durable.hlc);
            self.apply_engine_payload(state, &durable.payload);
            self.absorb_peer_wraps(state, cid);
            let sender = state
                .sort_of(cid)
                .and_then(|sort| super::helpers::actor_for(sort, actor))
                .unwrap_or_else(Actor::handshake);
            if let Some(chains) = state.established_mut(cid) {
                chains.chat_senders.insert(part.tx_id, sender.clone());
            }
            self.on_group_payload(state, rng, cid, &durable.payload, Some(sender.as_bytes()))?;
            if persistent && let PacketPlain::TxFragLast(last) = packet {
                store_durable_last_ack(state, cid, actor, last.set_xor);
                self.note_set_xor(state, rng, cid, last.set_xor)?;
                self.wrap_watermarked_group(state, rng, cid)?;
            }
            if matches!(packet, PacketPlain::TxFragLast(_))
                && let Some(route) = self.live_route(state, cid)
            {
                let mut chain =
                    self.sending_chain(state, cid, &self.conv_secret(state, &cid)?, &route)?;
                if let Some(mixed) = self.mixed_chain(state, cid, route.sort, &chain, true) {
                    let epoch = chain.epoch.as_u64();
                    chain = mixed;
                    self.drop_mixed_shared(state, cid, true, epoch);
                }
                let ack = PacketPlain::XorAck(super::super::payload::PacketXorAck {
                    actor_id: route.actor.as_bytes().to_vec(),
                    packet_seq: chain.packet_seq.as_u64(),
                    set_xor: set_xor_on(state, cid),
                });
                if !route.ephemerals.is_empty() {
                    let sealed =
                        seal_packet(&self.suite, rng, &eph_mk(self.suite.hmac(), &chain), &ack)?;
                    self.push_eph(state, &route, state.ticked.expect("ticked"), sealed);
                }
                #[rustfmt::skip]
                let sealed = seal_packet(&self.suite, rng, &super::super::chain::mk(self.suite.hmac(), &chain), &ack)?;
                self.push_durable(state, &route, state.ticked.expect("ticked"), sealed);
                let next = step(self.suite.hmac(), &chain);
                if let Some(chains) = state.established_mut(cid) {
                    chains.send.insert(route.actor.clone(), next);
                }
                self.note_sent_packet(state, cid);
            }
            self.note_sync_peer(state, cid, actor);
            if let TxPayload::EngineKickDevice { device_id } = &durable.payload {
                #[rustfmt::skip]
                self.note_device_kick(state, *device_id)?;
            }
            out.push(rec);
        }
        Ok(out)
    }
}

/// Whether `left` is a later chain position than `right`.
fn chain_ahead(left: &SendChain, right: &SendChain) -> bool {
    left.epoch.as_u64() > right.epoch.as_u64()
        || (left.epoch == right.epoch && left.packet_seq.as_u64() > right.packet_seq.as_u64())
}

pub(super) fn local_material(
    engine: &Engine,
    state: &EngineState,
    cid: ConversationId,
) -> Option<(Actor, Vec<u8>)> {
    if state.is_sync(cid) {
        let keys = state.device.keys.as_ref()?;
        let id = keys.id;
        return Some((Actor::device(id), keys.sign.public_bytes().to_vec()));
    }
    let (user, identity) = state.owner(cid)?;
    let (_, _, signing) = engine.identity_keys(state, &user, &identity)?;
    Some((Actor::signing(signing.clone()), signing))
}

fn packet_actor_id(packet: &PacketPlain) -> &[u8] {
    match packet {
        PacketPlain::TxFragMore(p) => p.actor_id.as_slice(),
        PacketPlain::TxFragLast(p) => p.actor_id.as_slice(),
        PacketPlain::XorAck(p) => p.actor_id.as_slice(),
        PacketPlain::HealHalfXor(p) => p.actor_id.as_slice(),
        PacketPlain::HealWant(p) => p.actor_id.as_slice(),
        PacketPlain::HealHave(p) => p.actor_id.as_slice(),
        PacketPlain::Typing(p) => p.actor_id.as_slice(),
        PacketPlain::TypingActive(p) => p.actor_id.as_slice(),
        PacketPlain::Presence(p) => p.actor_id.as_slice(),
        PacketPlain::PresenceActive(p) => p.actor_id.as_slice(),
    }
}

/// Tag keys the peer published in the handshake intro. Listen tags are derived from these.
pub(super) fn intro_tag_keys(
    state: &EngineState,
    parent: ConversationId,
    signing: &[u8],
) -> Option<(TagKey, TagKey)> {
    if let Some(intro) = inviter_intro_for(state, parent)
        && intro.signing_pk == crate::protocol::v1::SigningPublicKey::from_bytes(signing)
    {
        return Some((intro.send_tag_key, intro.eph_send_tag_key));
    }
    let intro = invitee_intro_for(state, parent)?;
    (intro.signing_pk.as_bytes() == signing).then_some((intro.send_tag_key, intro.eph_send_tag_key))
}

/// Signing keys of the members a group packet might have come from.
#[rustfmt::skip]
fn group_member_actors(state: &EngineState, cid: ConversationId) -> Vec<Vec<u8>> {
    super::group::group_live(state, cid)
        .map(|live| {
            let mut actors: Vec<Vec<u8>> = live
                .members
                .iter()
                .chain(live.prior_members.iter())
                .map(|member| member.signing_pk.as_bytes().to_vec())
                .collect();
            let owner = live.owner_signing_pk.as_bytes().to_vec();
            if !actors.iter().any(|actor| actor == &owner) {
                actors.push(owner);
            }
            if let Some(chains) = state.established(cid) {
                for actor in chains.chat_senders.values() {
                    let bytes = actor.as_bytes().to_vec();
                    if !actors.iter().any(|seen| seen == &bytes) {
                        actors.push(bytes);
                    }
                }
                let _ = owner; }
            actors
        })
        .unwrap_or_default()
}

/// This device's id and the peer's id. A sync packet is sealed to one of those actors.
fn sync_open_actors(state: &EngineState, cid: ConversationId) -> Vec<Vec<u8>> {
    let mut actors = Vec::new();
    if let Some(id) = state.device.keys.as_ref().map(|keys| keys.id) {
        actors.push(id.as_bytes().to_vec());
    }
    if let Some(node) = state.device.conversations.get(&cid)
        && let DeviceConversation::Synchronization { peer, .. } = &node.kind
    {
        actors.push(peer.as_bytes().to_vec());
    }
    actors
}

/// Signing keys that might have sent a direct-message packet: ours and the peer's.
fn open_actors(
    state: &EngineState,
    parent: ConversationId,
    sort: ConversationSort,
) -> Vec<Vec<u8>> {
    let mut actors = Vec::new();
    if let Some(intro) = invitee_intro_for(state, parent) {
        actors.push(intro.signing_pk.as_bytes().to_vec());
    }
    if let Some(intro) = inviter_intro_for(state, parent) {
        actors.push(intro.signing_pk.as_bytes().to_vec());
    }
    let _ = sort;
    actors
}

#[cfg(test)]
mod tests {
    use super::super::super::payload::{ConversationSort, PacketPlain, TxPayload};
    use super::super::super::{ConversationId, Tag};
    use super::live_persistent_only;
    use super::presence_plain;

    #[test]
    fn persistent_payloads_and_presence() {
        assert!(live_persistent_only(
            ConversationSort::Group,
            &TxPayload::Confirm
        ));
        assert!(live_persistent_only(
            ConversationSort::DirectMessage,
            &TxPayload::Advertise {
                encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![])
            }
        ));
        assert!(live_persistent_only(
            ConversationSort::Synchronization,
            &TxPayload::Wrap {
                advertise_tx: Tag::from_bytes([0; 32]),
                kem_ct: vec![]
            }
        ));
        assert!(live_persistent_only(
            ConversationSort::DirectMessage,
            &TxPayload::Ack {
                ratchet_ack: Tag::from_bytes([1; 32])
            }
        ));
        assert!(!live_persistent_only(
            ConversationSort::DirectMessage,
            &TxPayload::Confirm
        ));
        let cid = ConversationId::from_bytes([2; 32]);
        assert!(matches!(
            presence_plain(true, &[3], 1, cid, 9),
            PacketPlain::PresenceActive(_)
        ));
        assert!(matches!(
            presence_plain(false, &[3], 1, cid, 9),
            PacketPlain::Presence(_)
        ));
        for sort in [
            ConversationSort::HandshakeDm,
            ConversationSort::HandshakeSync,
            ConversationSort::DirectMessage,
            ConversationSort::Group,
            ConversationSort::Synchronization,
            ConversationSort::Engine,
        ] {
            let _ = sort.persist_label();
            let _ = sort.eph_label();
        }
        let more = PacketPlain::TxFragMore(super::super::super::payload::PacketTxFragMore {
            actor_id: vec![1],
            packet_seq: 0,
            tx_id: Tag::from_bytes([1; 32]),
            frag_i: 0,
            frag: vec![2],
        });
        assert_eq!(more_actor(&more), vec![1]);
        let last = PacketPlain::TxFragLast(super::super::super::payload::PacketTxFragLast {
            actor_id: vec![3],
            packet_seq: 1,
            tx_id: Tag::from_bytes([1; 32]),
            frag_i: 1,
            frag: vec![4],
            set_xor: Tag::from_bytes([2; 32]),
        });
        assert_eq!(more_actor(&last), vec![3]);
        let ack = PacketPlain::XorAck(super::super::super::payload::PacketXorAck {
            actor_id: vec![5],
            packet_seq: 0,
            set_xor: Tag::from_bytes([2; 32]),
        });
        assert!(more_actor(&ack).is_empty());
    }

    fn more_actor(packet: &PacketPlain) -> Vec<u8> {
        match packet {
            PacketPlain::TxFragMore(packet) => packet.actor_id.clone(),
            PacketPlain::TxFragLast(packet) => packet.actor_id.clone(),
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod packet_actor_id_tests {
    use super::packet_actor_id;
    use crate::protocol::v1::Tag;
    use crate::protocol::v1::payload::{PacketHealHave, PacketHealWant, PacketPlain};

    #[test]
    fn heal_want_and_have_expose_actor_id() {
        let want = PacketPlain::HealWant(PacketHealWant {
            actor_id: vec![1, 2],
            packet_seq: 0,
            lo: Tag::from_bytes([0; 32]),
            hi: Tag::from_bytes([0xff; 32]),
            ids: Vec::new(),
        });
        let have = PacketPlain::HealHave(PacketHealHave {
            actor_id: vec![3, 4],
            packet_seq: 0,
            lo: Tag::from_bytes([0; 32]),
            hi: Tag::from_bytes([0xff; 32]),
            ids: Vec::new(),
        });
        assert_eq!(packet_actor_id(&want), &[1, 2]);
        assert_eq!(packet_actor_id(&have), &[3, 4]);
    }
}
