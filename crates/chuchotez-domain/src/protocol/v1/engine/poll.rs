//! Tick and mapper poll.

use super::super::payload::{TxPayload, time_bin};
use super::super::{ConversationId, EngineError, IdentityId, Tag, TimeBin, UnixSeconds, UserId};
use super::helpers::*;
use super::party::HandshakeFailure;
use super::query::*;
use super::{Engine, EngineState};
use std::collections::BTreeSet;
impl Engine {
    /// Advance the clock. Stores `InviteExpired` when `now` is past `expires`
    /// pre-confirm.
    pub fn tick(&self, mut state: EngineState, now: u64) -> Result<MutateOk, EngineError> {
        let now = UnixSeconds::from_u64(now);
        let _ = self.require_dek()?;
        if let Some(prev) = state.ticked
            && now < prev
        {
            return Err(EngineError::ClockWentBackwards);
        }
        state.ticked = Some(now);
        state.each_chains_mut(|chains| {
            for entries in chains.skipped_mks.values_mut() {
                entries.retain(|e| e.expires_at > now);
            }
            chains.skipped_mks.retain(|_, e| !e.is_empty());
        });
        for cid in super::live::established_listen_cids(&state) {
            if let Some(chains) = state.established_mut(cid)
                && chains.live_until.is_none_or(|until| now >= until)
            {
                chains.presence_sent = false;
            }
        }
        let mut expired = Vec::new();
        for (cid, ticket, _) in handshake_rows(&state) {
            if state.failed(cid).is_some() || now <= ticket.expires {
                continue;
            }
            if state.child_of(cid).is_none() {
                expired.push((cid, ticket.expires));
            }
        }
        for (cid, expires) in expired {
            state.fail(cid, HandshakeFailure::InviteExpired { expires });
        }
        self.flush_heal(&mut state);
        self.flush_live(&mut state);
        self.retarget_handshake_writes(&mut state, now);
        Ok(MutateOk {
            state,
            persist: Vec::new(),
            pings: Vec::new(),
        })
    }

    /// Mapper query for the ticked now.
    pub fn poll(&self, state: &EngineState) -> Result<Poll, EngineError> {
        let now = Self::require_tick(state)?;
        let w = time_bin(now);
        let mut list = Vec::new();
        let mut listen_durable = Vec::new();
        for row in state.handshake_entries() {
            let cid = row.cid;
            let watermarked = row.party.failure().is_none() && intro_watermarked(state, cid);
            let secret = row.party.ticket().secret.as_bytes();
            let tag_key = handshake_tag_key(self.suite.hmac(), secret);
            let list_from = row.party.list_from();
            for ch in &row.party.ticket().persistents {
                if !watermarked {
                    let progress = state.bin_progress.get(&progress_key(ch, &tag_key));
                    let start = catch_up_start(progress, list_from);
                    let mut bins = BTreeSet::new();
                    for n in start.as_u64()..=w.saturating_add(1).as_u64() {
                        let bin = TimeBin::from_u64(n);
                        if !bin_complete(progress, bin) {
                            bins.insert(bin);
                        }
                    }
                    for bin in listen_bins(w) {
                        bins.insert(bin);
                    }
                    for bin in bins {
                        list.push(DurableLocator {
                            channel: ch.clone(),
                            tag: invite_tag(self.suite.hmac(), secret, bin),
                        });
                    }
                    for bin in listen_bins(w) {
                        listen_durable.push(DurableLocator {
                            channel: ch.clone(),
                            tag: invite_tag(self.suite.hmac(), secret, bin),
                        });
                    }
                }
                let label = row.sort.persist_label().expect("handshake persist");
                let mut persist_keys = Vec::new();
                if let Some(intro) = inviter_intro_for(state, cid) {
                    persist_keys.push(intro.send_tag_key);
                }
                if let Some(intro) = invitee_intro_for(state, cid) {
                    persist_keys.push(intro.send_tag_key);
                }
                for send_tag_key in persist_keys {
                    let progress_tag =
                        handshake_persist_progress_key(self.suite.hmac(), send_tag_key, label);
                    let progress = state.bin_progress.get(&progress_key(ch, &progress_tag));
                    let start = catch_up_start(progress, list_from);
                    let mut bins = BTreeSet::new();
                    for n in start.as_u64()..=w.saturating_add(1).as_u64() {
                        let bin = TimeBin::from_u64(n);
                        if !bin_complete(progress, bin) {
                            bins.insert(bin);
                        }
                    }
                    for bin in listen_bins(w) {
                        bins.insert(bin);
                    }
                    for bin in bins {
                        list.push(DurableLocator {
                            channel: ch.clone(),
                            tag: super::live::bin_tag(self.suite.hmac(), send_tag_key, label, bin),
                        });
                    }
                    for bin in listen_bins(w) {
                        listen_durable.push(DurableLocator {
                            channel: ch.clone(),
                            tag: super::live::bin_tag(self.suite.hmac(), send_tag_key, label, bin),
                        });
                    }
                }
            }
        }
        self.append_established_list(state, w, &mut list);
        self.append_group_list(state, w, &mut list);
        sort_durable_locators(&mut list);
        list.dedup();
        sort_durable_locators(&mut listen_durable);
        listen_durable.dedup();
        self.append_group_listen(state, w, &mut listen_durable);
        let mut listen_ephemeral = Vec::new();
        self.append_established_listen(state, w, &mut listen_durable, &mut listen_ephemeral);
        let mut write_durable = state.writes.clone();
        write_durable.retain(|write| {
            !state
                .stopped_notice
                .values()
                .any(|bodies| bodies.contains(&write.body))
        });
        sort_durable_writes(&mut write_durable);
        let mut write_ephemeral = state.eph_writes.clone();
        sort_ephemeral_writes(&mut write_ephemeral);
        let mut blocked = Vec::new();
        for tx in state.bodies().iter() {
            if let TxPayload::EngineCreateIdentity {
                user_id,
                identity_id,
                ..
            } = &tx.payload
                && state.display_name(*identity_id).is_none()
                && state
                    .identity(*user_id, *identity_id)
                    .is_some_and(|row| !row.deleted)
            {
                blocked.push(BlockedIdentity {
                    user_id: *user_id,
                    identity_id: *identity_id,
                    missing: BlockedMissing::DisplayName,
                });
            }
        }
        if state.device.name.is_none()
            && state
                .bodies()
                .iter()
                .all(|t| !matches!(t.payload, TxPayload::EngineCreateUser { .. }))
            && state.has_sync_handshake()
        {
            blocked.push(BlockedIdentity {
                user_id: UserId::from_bytes([0; 32]),
                identity_id: IdentityId::from_bytes([0; 32]),
                missing: BlockedMissing::DisplayName,
            });
        }
        Ok(Poll {
            list,
            listen_durable,
            listen_ephemeral,
            write_durable,
            write_ephemeral,
            blob_put: state.blob_puts.clone(),
            blob_get: blob_gets(self, state),
            blocked,
        })
    }

    fn retarget_handshake_writes(&self, state: &mut EngineState, now: UnixSeconds) {
        let bin = time_bin(now);
        let rows = handshake_rows(state);
        for (cid, ticket, sort) in rows {
            if state.failed(cid).is_some() {
                state
                    .handshake_holds
                    .retain(|hold| hold.conversation_id != cid);
                continue;
            }
            let invite = invite_tag(self.suite.hmac(), ticket.secret.as_bytes(), bin);
            let persist_key = super::vault::local_handshake_send_tag_key(state, cid);
            let persist = persist_key.and_then(|key| {
                sort.persist_label()
                    .map(|label| super::live::bin_tag(self.suite.hmac(), key, label, bin))
            });
            let both_intros =
                inviter_intro_for(state, cid).is_some() && invitee_intro_for(state, cid).is_some();
            let tag = if both_intros {
                persist.unwrap_or(invite)
            } else {
                invite
            };
            let start = state.list_from(cid).unwrap_or(bin);
            let handshake_tag = |write_tag: Tag| {
                write_tag == invite
                    || persist == Some(write_tag)
                    || (start.as_u64()..=bin.as_u64()).any(|n| {
                        let hour = TimeBin::from_u64(n);
                        invite_tag(self.suite.hmac(), ticket.secret.as_bytes(), hour) == write_tag
                            || persist_key.is_some_and(|key| {
                                sort.persist_label().is_some_and(|label| {
                                    super::live::bin_tag(self.suite.hmac(), key, label, hour)
                                        == write_tag
                                })
                            })
                    })
            };
            for write in state
                .writes
                .iter_mut()
                .chain(state.pending_intro_writes.iter_mut())
            {
                if ticket.persistents.iter().any(|ch| ch == &write.channel)
                    && handshake_tag(write.tag)
                {
                    write.tag = tag;
                }
            }
            if state.child_of(cid).is_some() {
                state
                    .handshake_holds
                    .retain(|hold| hold.conversation_id != cid);
                continue;
            }
            for hold in &mut state.handshake_holds {
                if hold.conversation_id == cid {
                    hold.write.tag = tag;
                }
            }
            let held: Vec<_> = state
                .handshake_holds
                .iter()
                .filter(|hold| hold.conversation_id == cid)
                .map(|hold| hold.write.clone())
                .collect();
            for hold in held {
                if state
                    .stopped_notice
                    .get(&cid)
                    .is_some_and(|bodies| bodies.contains(&hold.body))
                {
                    continue;
                }
                if !state.writes.iter().any(|write| {
                    write.channel == hold.channel
                        && write.tag == hold.tag
                        && write.body == hold.body
                }) && !state.pending_intro_writes.iter().any(|write| {
                    write.channel == hold.channel
                        && write.tag == hold.tag
                        && write.body == hold.body
                }) {
                    state.writes.push(hold);
                }
            }
        }
    }

    fn append_group_listen(
        &self,
        state: &EngineState,
        now: TimeBin,
        listen: &mut Vec<DurableLocator>,
    ) {
        let label = super::super::payload::ConversationSort::Group
            .persist_label()
            .expect("group label");
        for user in state.users.values() {
            for ident in user.identities.values() {
                for node in ident.conversations.values() {
                    let super::party::IdentityConversation::Group(super::party::GroupPhase::Live(
                        live,
                    )) = &node.kind
                    else {
                        continue;
                    };
                    for member in live.members.iter().chain(live.prior_members.iter()) {
                        for channel in &live.persistents {
                            for bin in listen_bins(now) {
                                listen.push(DurableLocator {
                                    channel: channel.clone(),
                                    tag: super::live::bin_tag(
                                        self.suite.hmac(),
                                        member.send_tag_key,
                                        label,
                                        bin,
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }
        sort_durable_locators(listen);
        listen.dedup();
    }

    fn append_group_list(&self, state: &EngineState, now: TimeBin, list: &mut Vec<DurableLocator>) {
        let label = super::super::payload::ConversationSort::Group
            .persist_label()
            .expect("group label");
        for user in state.users.values() {
            for ident in user.identities.values() {
                for node in ident.conversations.values() {
                    let super::party::IdentityConversation::Group(super::party::GroupPhase::Live(
                        live,
                    )) = &node.kind
                    else {
                        continue;
                    };
                    for member in live.members.iter().chain(live.prior_members.iter()) {
                        for channel in &live.persistents {
                            let progress = state
                                .bin_progress
                                .get(&progress_key(channel, &member.send_tag_key));
                            let start = catch_up_start(progress, live.list_from);
                            let mut bins = BTreeSet::new();
                            for n in start.as_u64()..=now.saturating_add(1).as_u64() {
                                let bin = TimeBin::from_u64(n);
                                if !bin_complete(progress, bin) {
                                    bins.insert(bin);
                                }
                            }
                            for bin in listen_bins(now) {
                                bins.insert(bin);
                            }
                            for bin in bins {
                                list.push(DurableLocator {
                                    channel: channel.clone(),
                                    tag: super::live::bin_tag(
                                        self.suite.hmac(),
                                        member.send_tag_key,
                                        label,
                                        bin,
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    fn append_established_list(
        &self,
        state: &EngineState,
        now: TimeBin,
        list: &mut Vec<DurableLocator>,
    ) {
        for cid in super::live::established_listen_cids(state) {
            let parent = state.established_parent(cid).expect("parent");
            let Some(notice) = notice_for(state, parent) else {
                continue;
            };
            let Some((_, signing)) = super::live::local_material(self, state, cid) else {
                continue;
            };
            let Some((peer_send, _)) = peer_tag_keys(state, parent, &signing) else {
                continue;
            };
            let sort = if state.is_sync(cid) {
                super::super::payload::ConversationSort::Synchronization
            } else {
                super::super::payload::ConversationSort::DirectMessage
            };
            let label = sort.persist_label().expect("persist");
            let list_from = state.list_from(parent).unwrap_or(now);
            for channel in &notice.persistents {
                let progress = state.bin_progress.get(&progress_key(channel, &peer_send));
                let start = catch_up_start(progress, list_from);
                let mut bins = BTreeSet::new();
                for n in start.as_u64()..=now.saturating_add(1).as_u64() {
                    let bin = TimeBin::from_u64(n);
                    if !bin_complete(progress, bin) {
                        bins.insert(bin);
                    }
                }
                for bin in listen_bins(now) {
                    bins.insert(bin);
                }
                for bin in bins {
                    list.push(DurableLocator {
                        channel: channel.clone(),
                        tag: super::live::bin_tag(self.suite.hmac(), peer_send, label, bin),
                    });
                }
            }
        }
    }

    fn append_established_listen(
        &self,
        state: &EngineState,
        now: TimeBin,
        listen_durable: &mut Vec<DurableLocator>,
        listen_ephemeral: &mut Vec<EphemeralLocator>,
    ) {
        for cid in super::live::established_listen_cids(state) {
            let parent = state.established_parent(cid).expect("parent");
            let Some(notice) = notice_for(state, parent) else {
                continue;
            };
            let Some((_, signing)) = super::live::local_material(self, state, cid) else {
                continue;
            };
            let Some((peer_send, peer_eph)) = peer_tag_keys(state, parent, &signing) else {
                continue;
            };
            let sort = if state.is_sync(cid) {
                super::super::payload::ConversationSort::Synchronization
            } else {
                super::super::payload::ConversationSort::DirectMessage
            };
            let persist = sort.persist_label().expect("persist");
            for channel in &notice.persistents {
                for bin in listen_bins(now) {
                    listen_durable.push(DurableLocator {
                        channel: channel.clone(),
                        tag: super::live::bin_tag(self.suite.hmac(), peer_send, persist, bin),
                    });
                }
            }
            let eph = sort.eph_label().expect("eph");
            for channel in &notice.ephemerals {
                for bin in listen_bins(now) {
                    listen_ephemeral.push(EphemeralLocator {
                        channel: channel.clone(),
                        tag: super::live::bin_tag(self.suite.hmac(), peer_eph, eph, bin),
                    });
                }
            }
        }
        for user in state.users.values() {
            for ident in user.identities.values() {
                for node in ident.conversations.values() {
                    let super::party::IdentityConversation::Group(super::party::GroupPhase::Live(
                        live,
                    )) = &node.kind
                    else {
                        continue;
                    };
                    let label = super::super::payload::ConversationSort::Group
                        .eph_label()
                        .expect("group eph");
                    for member in live.members.iter().chain(live.prior_members.iter()) {
                        for channel in &live.ephemerals {
                            for bin in listen_bins(now) {
                                listen_ephemeral.push(EphemeralLocator {
                                    channel: channel.clone(),
                                    tag: super::live::bin_tag(
                                        self.suite.hmac(),
                                        member.eph_send_tag_key,
                                        label,
                                        bin,
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }
        sort_durable_locators(listen_durable);
        listen_durable.dedup();
        listen_ephemeral.sort_by(|a, b| {
            a.channel
                .kind()
                .as_str()
                .cmp(b.channel.kind().as_str())
                .then_with(|| {
                    a.channel
                        .address()
                        .as_str()
                        .cmp(b.channel.address().as_str())
                })
                .then_with(|| a.tag.as_bytes().cmp(b.tag.as_bytes()))
        });
        listen_ephemeral.dedup();
    }
}

fn peer_tag_keys(
    state: &EngineState,
    parent: ConversationId,
    local_signing: &[u8],
) -> Option<(super::super::TagKey, super::super::TagKey)> {
    if let Some(intro) = inviter_intro_for(state, parent)
        && intro.signing_pk.as_bytes() != local_signing
    {
        return Some((intro.send_tag_key, intro.eph_send_tag_key));
    }
    let intro = invitee_intro_for(state, parent)?;
    (intro.signing_pk.as_bytes() != local_signing)
        .then_some((intro.send_tag_key, intro.eph_send_tag_key))
}

fn blob_gets(engine: &Engine, state: &EngineState) -> Vec<BlobGet> {
    let mut out = Vec::new();
    for (id, tx) in state.body_pairs() {
        let TxPayload::Media(media) = &tx.payload else {
            continue;
        };
        let pending = state.blob_puts.iter().any(|put| {
            put.kind == media.kind && put.address == media.address && put.tag == media.tag
        });
        if pending {
            continue;
        }
        if let Some((actor, _)) = super::live::local_material(engine, state, tx.conversation_id)
            && state
                .established(tx.conversation_id)
                .and_then(|chains| chains.chat_senders.get(&id))
                == Some(&actor)
        {
            continue;
        }
        out.push(BlobGet {
            kind: media.kind.clone(),
            address: media.address.clone(),
            tag: media.tag,
        });
    }
    out
}
