//! Folded engine CRDT and local identity directory.

#[cfg(test)]
use super::super::Actor;
use super::super::kem::KeyPair;
use super::super::payload::{ConversationSort, DurableBody, Hlc, Ticket};
use super::super::sign::SigningKeyPair;
use super::super::{
    ConversationId, DeviceId, DisplayName, DurableChannel, FragIndex, IdentityId, PersistSeq,
    ProfilePic, Secret, Tag, TagKey, TimeBin, UnixSeconds, UserId,
};
use super::party::{
    DeviceConversation, DmParty, GroupPhase, HandshakeFailure, IdentityConversation, InviteePhase,
    InviterPhase, PartyMut, PartyRef, SyncParty,
};
use super::query::{BlobPut, DurableWrite, EphemeralWrite, FailedReason};
use std::collections::{BTreeMap, BTreeSet};

/// List-bin progress keyed by durable channel and invite tag-key.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct BinKey {
    pub(super) channel: DurableChannel,
    pub(super) tag_key: TagKey,
}

/// Handshake packet kept so an hour roll can post it at the new tag.
#[derive(Clone, Debug)]
pub(super) struct HandshakeHold {
    pub(super) conversation_id: ConversationId,
    pub(super) write: DurableWrite,
}

/// Watermark and completed TimeBins for one invite-tag list.
#[derive(Clone, Debug)]
pub(super) struct BinProgress {
    pub(super) channel: DurableChannel,
    pub(super) tag_key: TagKey,
    pub(super) watermark: Option<TimeBin>,
    pub(super) completed: BTreeSet<TimeBin>,
}

/// Partial fragments of one `tx_id` until Last arrives.
#[derive(Clone, Debug)]
pub(super) struct FragSet {
    pub(super) conversation_id: ConversationId,
    pub(super) parts: BTreeMap<FragIndex, Vec<u8>>,
    pub(super) last_i: Option<FragIndex>,
}

/// A handshake ticket whose InviteTag matches an ingested packet.
pub(super) struct HandshakeHit {
    pub(super) cid: ConversationId,
    pub(super) secret: Secret,
    pub(super) sort: ConversationSort,
    pub(super) bin: TimeBin,
    pub(super) tag_key: TagKey,
}

pub(super) use super::chains::{
    EstablishedChains, Heal, HealProbe, KnownShared, LivePending, PacketChains, Ratchet,
    TypingNote, UnusedSk,
};

/// DM conversation row.
#[derive(Clone, Debug)]
pub(super) struct IdentityNode {
    pub(super) kind: IdentityConversation,
}

/// Sync conversation row.
#[derive(Clone, Debug)]
pub(super) struct DeviceNode {
    pub(super) kind: DeviceConversation,
}

impl IdentityNode {
    pub(super) fn handshake(party: DmParty) -> Self {
        Self {
            kind: IdentityConversation::DmHandshake {
                party,
                log: BTreeMap::new(),
                chains: PacketChains::default(),
            },
        }
    }

    pub(super) fn direct(secret: Secret, parent: ConversationId) -> Self {
        Self {
            kind: IdentityConversation::DirectMessage {
                secret,
                parent,
                log: BTreeMap::new(),
                chains: EstablishedChains::default(),
            },
        }
    }
}

impl DeviceNode {
    pub(super) fn handshake(party: SyncParty) -> Self {
        Self {
            kind: DeviceConversation::SyncHandshake {
                party,
                log: BTreeMap::new(),
                chains: PacketChains::default(),
            },
        }
    }

    pub(super) fn sync(
        secret: Secret,
        parent: ConversationId,
        peer: super::super::DeviceId,
    ) -> Self {
        Self {
            kind: DeviceConversation::Synchronization {
                secret,
                parent,
                peer,
                log: BTreeMap::new(),
                chains: EstablishedChains::default(),
            },
        }
    }
}

/// One identity: display name, picture, and that identity's conversations.
#[derive(Clone, Debug, Default)]
pub(super) struct Identity {
    pub(super) name: Option<DisplayName>,
    pub(super) pic: Option<ProfilePic>,
    pub(super) conversations: BTreeMap<ConversationId, IdentityNode>,
    pub(super) deleted: bool,
}

/// One user: identities keyed by `IdentityId`.
#[derive(Clone, Debug, Default)]
pub(super) struct User {
    pub(super) identities: BTreeMap<IdentityId, Identity>,
}

/// This device: Sync conversations, device keys, and device name.
#[derive(Clone, Debug, Default)]
pub(super) struct Device {
    pub(super) name: Option<DisplayName>,
    pub(super) keys: Option<DeviceKeys>,
    pub(super) conversations: BTreeMap<ConversationId, DeviceNode>,
    /// DEK sealed to the invitee device encryption key at sync confirm.
    pub(super) dek_ct: Option<Vec<u8>>,
    /// Device ids already removed from sync membership.
    pub(super) kicked: Vec<DeviceId>,
}

/// Encryption and signing keys for this device.
#[derive(Clone, Debug)]
pub(in crate::protocol::v1) struct DeviceKeys {
    pub(super) id: DeviceId,
    pub(super) enc: KeyPair,
    pub(super) sign: SigningKeyPair,
}

/// Peer stored when a handshake confirms.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SpawnPeer {
    /// Direct-message child. The identity row has no device peer.
    Direct,
    /// Sync child. The device id is the other device.
    Sync(super::super::DeviceId),
}

/// Where a conversation row lives.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ConversationScope {
    Identity { user: UserId, identity: IdentityId },
    Device,
}

/// Where one `tx_id` is stored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TxPlace {
    Engine,
    Identity {
        user: UserId,
        identity: IdentityId,
        cid: ConversationId,
    },
    Device {
        cid: ConversationId,
    },
}

/// Host-owned CRDT plus the local identity directory.
///
/// Each conversation row stores the transactions legal for its phase. Vault
/// transactions live on `engine_log`. `tx_id` is unique across those logs.
/// Packet chains and last Persistent acks live on that row. Invite-tag
/// `BinProgress` stays keyed by channel and tag-key so ingest can match
/// InviteTag before a packet names an identity.
///
/// `users` and `device` are the local directory. An identity owns its DM
/// conversations. Sync conversations live on this device and appear on every
/// identity in `listConversations`. Each conversation value is either a
/// handshake (ticket, role, and open secrets or a failure) or an established
/// child (spawn secret and parent handshake id).
#[derive(Clone, Debug, Default)]
pub struct EngineState {
    /// Vault transactions keyed by `tx_id`.
    pub(super) engine_log: super::row_log::TxLog<super::row_log::EngineTx>,
    /// Where each `tx_id` is stored.
    tx_place: BTreeMap<Tag, TxPlace>,
    /// Next persist-record sequence number.
    pub(super) next_seq: PersistSeq,
    /// Next fold nonce counter. Survives `applyFolded` so a reloaded Engine
    /// does not reuse an `FD01` nonce.
    pub(super) fold_seq: u64,
    /// Last `tick` Unix seconds.
    pub(super) ticked: Option<UnixSeconds>,
    /// Local hybrid logical clock for mint and ingest.
    pub(super) hlc: Hlc,
    /// Outstanding durable 512-byte writes.
    pub(super) writes: Vec<DurableWrite>,
    /// Inviter intro writes held until the notice packet set is acked.
    pub(super) pending_intro_writes: Vec<DurableWrite>,
    /// Last handshake packets, kept so an hour roll can post them again.
    pub(super) handshake_holds: Vec<HandshakeHold>,
    /// Notice packet bodies whose writes stop after the invitee intro.
    pub(super) stopped_notice: BTreeMap<ConversationId, BTreeSet<Vec<u8>>>,
    /// Outstanding ephemeral 512-byte writes.
    pub(super) eph_writes: Vec<EphemeralWrite>,
    /// Outstanding blob puts.
    pub(super) blob_puts: Vec<BlobPut>,
    /// In-flight packet fragments keyed by `tx_id`.
    pub(super) frags: BTreeMap<Tag, FragSet>,
    /// Invite-tag list-bin watermarks.
    pub(super) bin_progress: BTreeMap<BinKey, BinProgress>,
    /// Persist seq to `tx_id` for fold watermark checks.
    pub(super) persist_log: BTreeMap<PersistSeq, Tag>,
    /// Users, identities, and DM conversations.
    pub(super) users: BTreeMap<UserId, User>,
    /// This device and its Sync conversations.
    pub(super) device: Device,
}

fn packet_of_identity(kind: &IdentityConversation) -> Option<&PacketChains> {
    match kind {
        IdentityConversation::DmHandshake { chains, .. } => Some(chains),
        IdentityConversation::DirectMessage { chains, .. } => Some(&chains.packet),
        IdentityConversation::Group(GroupPhase::Live(live)) => Some(&live.chains.packet),
        IdentityConversation::Group(_) => None,
    }
}

fn packet_mut_of_identity(kind: &mut IdentityConversation) -> Option<&mut PacketChains> {
    match kind {
        IdentityConversation::DmHandshake { chains, .. } => Some(chains),
        IdentityConversation::DirectMessage { chains, .. } => Some(&mut chains.packet),
        IdentityConversation::Group(GroupPhase::Live(live)) => Some(&mut live.chains.packet),
        IdentityConversation::Group(_) => None,
    }
}

fn established_of_identity(kind: &IdentityConversation) -> Option<&EstablishedChains> {
    match kind {
        IdentityConversation::DirectMessage { chains, .. } => Some(chains),
        IdentityConversation::Group(GroupPhase::Live(live)) => Some(&live.chains),
        IdentityConversation::DmHandshake { .. } | IdentityConversation::Group(_) => None,
    }
}

fn established_mut_of_identity(kind: &mut IdentityConversation) -> Option<&mut EstablishedChains> {
    match kind {
        IdentityConversation::DirectMessage { chains, .. } => Some(chains),
        IdentityConversation::Group(GroupPhase::Live(live)) => Some(&mut live.chains),
        IdentityConversation::DmHandshake { .. } | IdentityConversation::Group(_) => None,
    }
}

fn packet_of_device(kind: &DeviceConversation) -> Option<&PacketChains> {
    match kind {
        DeviceConversation::SyncHandshake { chains, .. } => Some(chains),
        DeviceConversation::Synchronization { chains, .. } => Some(&chains.packet),
    }
}

fn packet_mut_of_device(kind: &mut DeviceConversation) -> Option<&mut PacketChains> {
    match kind {
        DeviceConversation::SyncHandshake { chains, .. } => Some(chains),
        DeviceConversation::Synchronization { chains, .. } => Some(&mut chains.packet),
    }
}

fn established_of_device(kind: &DeviceConversation) -> Option<&EstablishedChains> {
    match kind {
        DeviceConversation::Synchronization { chains, .. } => Some(chains),
        DeviceConversation::SyncHandshake { .. } => None,
    }
}

fn established_mut_of_device(kind: &mut DeviceConversation) -> Option<&mut EstablishedChains> {
    match kind {
        DeviceConversation::Synchronization { chains, .. } => Some(chains),
        DeviceConversation::SyncHandshake { .. } => None,
    }
}

impl EngineState {
    /// Empty CRDT.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of durable txs.
    #[must_use]
    pub fn tx_count(&self) -> usize {
        self.body_pairs().len()
    }

    /// Next mint timestamp. Same wall increments `counter`.
    pub(super) fn mint_hlc(&mut self, now: UnixSeconds) -> Hlc {
        let wall = now
            .as_u64()
            .saturating_mul(super::super::limits::WALL_MS_PER_SEC);
        let hlc = if wall > self.hlc.wall_ms {
            Hlc {
                wall_ms: wall,
                counter: 0,
            }
        } else {
            Hlc {
                wall_ms: self.hlc.wall_ms,
                counter: self.hlc.counter.saturating_add(1),
            }
        };
        self.hlc = hlc;
        hlc
    }

    /// Fold a peer timestamp into the local clock.
    pub(super) fn observe_hlc(&mut self, peer: Hlc) {
        if peer.wall_ms > self.hlc.wall_ms
            || (peer.wall_ms == self.hlc.wall_ms && peer.counter > self.hlc.counter)
        {
            self.hlc = peer;
        } else if peer.wall_ms == self.hlc.wall_ms && peer.counter == self.hlc.counter {
            self.hlc.counter = self.hlc.counter.saturating_add(1);
        }
    }

    /// Rebuild the local clock from stored bodies after `applyFolded`.
    pub(super) fn restore_hlc(&mut self) {
        self.hlc = Hlc::default();
        for body in self.bodies() {
            if body.hlc.wall_ms > self.hlc.wall_ms
                || (body.hlc.wall_ms == self.hlc.wall_ms && body.hlc.counter > self.hlc.counter)
            {
                self.hlc = body.hlc;
            }
        }
    }

    pub(super) fn ensure_user(&mut self, user: UserId) -> &mut User {
        self.users.entry(user).or_default()
    }

    pub(super) fn ensure_identity(&mut self, user: UserId, identity: IdentityId) -> &mut Identity {
        self.ensure_user(user)
            .identities
            .entry(identity)
            .or_default()
    }

    pub(super) fn identity(&self, user: UserId, identity: IdentityId) -> Option<&Identity> {
        self.users.get(&user)?.identities.get(&identity)
    }

    pub(super) fn identity_mut(
        &mut self,
        user: UserId,
        identity: IdentityId,
    ) -> Option<&mut Identity> {
        self.users.get_mut(&user)?.identities.get_mut(&identity)
    }

    pub(super) fn display_name(&self, identity: IdentityId) -> Option<&DisplayName> {
        self.users.values().find_map(|user| {
            user.identities
                .get(&identity)
                .and_then(|row| row.name.as_ref())
        })
    }

    pub(super) fn profile_pic(&self, identity: IdentityId) -> Option<ProfilePic> {
        self.users.values().find_map(|user| {
            user.identities
                .get(&identity)
                .and_then(|row| row.pic.clone())
        })
    }

    pub(super) fn put_dm(
        &mut self,
        user: UserId,
        identity: IdentityId,
        cid: ConversationId,
        node: IdentityNode,
    ) {
        self.ensure_identity(user, identity)
            .conversations
            .insert(cid, node);
    }

    pub(super) fn put_sync(&mut self, cid: ConversationId, node: DeviceNode) {
        self.device.conversations.insert(cid, node);
    }

    pub(super) fn put_dm_inviter(
        &mut self,
        user: UserId,
        identity: IdentityId,
        cid: ConversationId,
        phase: InviterPhase,
    ) {
        self.put_dm(
            user,
            identity,
            cid,
            IdentityNode::handshake(DmParty::inviter(phase)),
        );
    }

    pub(super) fn put_dm_invitee(
        &mut self,
        user: UserId,
        identity: IdentityId,
        cid: ConversationId,
        phase: InviteePhase,
    ) {
        self.put_dm(
            user,
            identity,
            cid,
            IdentityNode::handshake(DmParty::invitee(phase)),
        );
    }

    pub(super) fn put_sync_inviter(&mut self, cid: ConversationId, phase: InviterPhase) {
        self.put_sync(cid, DeviceNode::handshake(SyncParty::inviter(phase)));
    }

    pub(super) fn put_sync_invitee(&mut self, cid: ConversationId, phase: InviteePhase) {
        self.put_sync(cid, DeviceNode::handshake(SyncParty::invitee(phase)));
    }

    pub(super) fn scope_of(&self, cid: ConversationId) -> Option<ConversationScope> {
        for (user_id, user) in &self.users {
            for (identity_id, ident) in &user.identities {
                if ident.conversations.contains_key(&cid) {
                    return Some(ConversationScope::Identity {
                        user: *user_id,
                        identity: *identity_id,
                    });
                }
            }
        }
        if self.device.conversations.contains_key(&cid) {
            Some(ConversationScope::Device)
        } else {
            None
        }
    }

    pub(super) fn party(&self, cid: ConversationId) -> Option<PartyRef<'_>> {
        for user in self.users.values() {
            for ident in user.identities.values() {
                if let Some(IdentityConversation::DmHandshake { party, .. }) =
                    ident.conversations.get(&cid).map(|n| &n.kind)
                {
                    return Some(PartyRef::Dm(party));
                }
            }
        }
        match self.device.conversations.get(&cid).map(|n| &n.kind) {
            Some(DeviceConversation::SyncHandshake { party, .. }) => Some(PartyRef::Sync(party)),
            _ => None,
        }
    }

    pub(super) fn party_mut(&mut self, cid: ConversationId) -> Option<PartyMut<'_>> {
        if let Some(party) = self.users.values_mut().find_map(|user| {
            user.identities.values_mut().find_map(|ident| {
                ident
                    .conversations
                    .get_mut(&cid)
                    .and_then(|node| match &mut node.kind {
                        IdentityConversation::DmHandshake { party, .. } => Some(party),
                        IdentityConversation::DirectMessage { .. }
                        | IdentityConversation::Group(_) => None,
                    })
            })
        }) {
            return Some(PartyMut::Dm(party));
        }
        self.device
            .conversations
            .get_mut(&cid)
            .and_then(|node| match &mut node.kind {
                DeviceConversation::SyncHandshake { party, .. } => Some(PartyMut::Sync(party)),
                DeviceConversation::Synchronization { .. } => None,
            })
    }

    /// Send and receive chains for a handshake or an established row.
    pub(super) fn chains(&self, cid: ConversationId) -> Option<&PacketChains> {
        self.packet_of(cid)
    }

    /// Send and receive chains for a handshake or an established row.
    pub(super) fn chains_mut(&mut self, cid: ConversationId) -> Option<&mut PacketChains> {
        self.packet_mut_of(cid)
    }

    /// Ratchet, heal, live path, and chat notes. Handshake, offer, and failed rows have none.
    pub(super) fn established(&self, cid: ConversationId) -> Option<&EstablishedChains> {
        self.established_of(cid)
    }

    /// Ratchet, heal, live path, and chat notes. Handshake, offer, and failed rows have none.
    pub(super) fn established_mut(
        &mut self,
        cid: ConversationId,
    ) -> Option<&mut EstablishedChains> {
        self.established_mut_of(cid)
    }

    fn packet_of(&self, cid: ConversationId) -> Option<&PacketChains> {
        for user in self.users.values() {
            for ident in user.identities.values() {
                if let Some(node) = ident.conversations.get(&cid) {
                    return packet_of_identity(&node.kind);
                }
            }
        }
        self.device
            .conversations
            .get(&cid)
            .and_then(|n| packet_of_device(&n.kind))
    }

    fn packet_mut_of(&mut self, cid: ConversationId) -> Option<&mut PacketChains> {
        if let Some(chains) = self.users.values_mut().find_map(|user| {
            user.identities.values_mut().find_map(|ident| {
                ident
                    .conversations
                    .get_mut(&cid)
                    .and_then(|n| packet_mut_of_identity(&mut n.kind))
            })
        }) {
            return Some(chains);
        }
        self.device
            .conversations
            .get_mut(&cid)
            .and_then(|n| packet_mut_of_device(&mut n.kind))
    }

    fn established_of(&self, cid: ConversationId) -> Option<&EstablishedChains> {
        for user in self.users.values() {
            for ident in user.identities.values() {
                if let Some(node) = ident.conversations.get(&cid) {
                    return established_of_identity(&node.kind);
                }
            }
        }
        self.device
            .conversations
            .get(&cid)
            .and_then(|n| established_of_device(&n.kind))
    }

    fn established_mut_of(&mut self, cid: ConversationId) -> Option<&mut EstablishedChains> {
        if let Some(chains) = self.users.values_mut().find_map(|user| {
            user.identities.values_mut().find_map(|ident| {
                ident
                    .conversations
                    .get_mut(&cid)
                    .and_then(|n| established_mut_of_identity(&mut n.kind))
            })
        }) {
            return Some(chains);
        }
        self.device
            .conversations
            .get_mut(&cid)
            .and_then(|n| established_mut_of_device(&mut n.kind))
    }

    pub(super) fn for_each_chains<F: FnMut(ConversationId, &PacketChains)>(&self, mut f: F) {
        for user in self.users.values() {
            for ident in user.identities.values() {
                for (cid, node) in &ident.conversations {
                    if let Some(chains) = packet_of_identity(&node.kind) {
                        f(*cid, chains);
                    }
                }
            }
        }
        for (cid, node) in &self.device.conversations {
            if let Some(chains) = packet_of_device(&node.kind) {
                f(*cid, chains);
            }
        }
    }

    pub(super) fn each_chains_mut<F: FnMut(&mut PacketChains)>(&mut self, mut f: F) {
        for user in self.users.values_mut() {
            for ident in user.identities.values_mut() {
                for node in ident.conversations.values_mut() {
                    if let Some(chains) = packet_mut_of_identity(&mut node.kind) {
                        f(chains);
                    }
                }
            }
        }
        for node in self.device.conversations.values_mut() {
            if let Some(chains) = packet_mut_of_device(&mut node.kind) {
                f(chains);
            }
        }
    }

    pub(super) fn ticket(&self, cid: ConversationId) -> Option<&Ticket> {
        if let Some(party) = self.dm_party(cid) {
            return Some(party.ticket());
        }
        self.sync_party(cid).map(|p| p.ticket())
    }

    fn dm_party(&self, cid: ConversationId) -> Option<&DmParty> {
        for user in self.users.values() {
            for ident in user.identities.values() {
                if let Some(IdentityConversation::DmHandshake { party, .. }) =
                    ident.conversations.get(&cid).map(|n| &n.kind)
                {
                    return Some(party);
                }
            }
        }
        None
    }

    fn sync_party(&self, cid: ConversationId) -> Option<&SyncParty> {
        match self.device.conversations.get(&cid).map(|n| &n.kind) {
            Some(DeviceConversation::SyncHandshake { party, .. }) => Some(party),
            _ => None,
        }
    }

    pub(super) fn intake_secret(&self, cid: ConversationId) -> Option<Vec<u8>> {
        let copy = |party: PartyRef<'_>| party.intake().map(|k| k.secret_bytes().to_vec());
        self.party(cid).and_then(copy)
    }

    pub(super) fn list_from(&self, cid: ConversationId) -> Option<TimeBin> {
        self.party(cid).map(|p| p.list_from())
    }

    pub(super) fn is_sync(&self, cid: ConversationId) -> bool {
        self.device.conversations.contains_key(&cid)
    }

    pub(super) fn sort_of(&self, cid: ConversationId) -> Option<ConversationSort> {
        if let Some(node) = self.device.conversations.get(&cid) {
            return Some(match &node.kind {
                DeviceConversation::SyncHandshake { .. } => ConversationSort::HandshakeSync,
                DeviceConversation::Synchronization { .. } => ConversationSort::Synchronization,
            });
        }
        for user in self.users.values() {
            for ident in user.identities.values() {
                if let Some(node) = ident.conversations.get(&cid) {
                    return Some(match &node.kind {
                        IdentityConversation::DmHandshake { .. } => ConversationSort::HandshakeDm,
                        IdentityConversation::DirectMessage { .. } => {
                            ConversationSort::DirectMessage
                        }
                        IdentityConversation::Group(_) => ConversationSort::Group,
                    });
                }
            }
        }
        None
    }

    #[cfg(test)]
    pub(super) fn is_sync_established(&self, cid: ConversationId) -> bool {
        matches!(
            self.device.conversations.get(&cid).map(|n| &n.kind),
            Some(DeviceConversation::Synchronization { .. })
        )
    }

    pub(super) fn has_sync_handshake(&self) -> bool {
        self.device
            .conversations
            .values()
            .any(|n| matches!(n.kind, DeviceConversation::SyncHandshake { .. }))
    }

    pub(super) fn is_inviter(&self, cid: ConversationId) -> bool {
        self.party(cid).is_some_and(|p| p.is_inviter())
    }

    pub(super) fn established_secret(&self, cid: ConversationId) -> Option<Secret> {
        for user in self.users.values() {
            for ident in user.identities.values() {
                match ident.conversations.get(&cid).map(|n| &n.kind) {
                    Some(IdentityConversation::DirectMessage { secret, .. }) => {
                        return Some(*secret);
                    }
                    Some(IdentityConversation::Group(super::party::GroupPhase::Live(live))) => {
                        return Some(live.secret);
                    }
                    _ => {}
                }
            }
        }
        match self.device.conversations.get(&cid).map(|n| &n.kind) {
            Some(DeviceConversation::Synchronization { secret, .. }) => Some(*secret),
            _ => None,
        }
    }

    pub(super) fn child_of(&self, handshake: ConversationId) -> Option<ConversationId> {
        for user in self.users.values() {
            for ident in user.identities.values() {
                for (cid, node) in &ident.conversations {
                    if let IdentityConversation::DirectMessage { parent, .. } = &node.kind
                        && *parent == handshake
                    {
                        return Some(*cid);
                    }
                }
            }
        }
        for (cid, node) in &self.device.conversations {
            if let DeviceConversation::Synchronization { parent, .. } = &node.kind
                && *parent == handshake
            {
                return Some(*cid);
            }
        }
        None
    }

    pub(super) fn established_parent(&self, cid: ConversationId) -> Option<ConversationId> {
        for user in self.users.values() {
            for ident in user.identities.values() {
                if let Some(IdentityConversation::DirectMessage { parent, .. }) =
                    ident.conversations.get(&cid).map(|n| &n.kind)
                {
                    return Some(*parent);
                }
            }
        }
        match self.device.conversations.get(&cid).map(|n| &n.kind) {
            Some(DeviceConversation::Synchronization { parent, .. }) => Some(*parent),
            _ => None,
        }
    }

    pub(super) fn owner(&self, cid: ConversationId) -> Option<(UserId, IdentityId)> {
        match self.scope_of(cid)? {
            ConversationScope::Identity { user, identity } => Some((user, identity)),
            ConversationScope::Device => None,
        }
    }

    pub(super) fn failed(&self, cid: ConversationId) -> Option<FailedReason> {
        self.party(cid).and_then(|p| p.failure()).map(Into::into)
    }

    pub(super) fn fail(&mut self, cid: ConversationId, reason: HandshakeFailure) {
        if let Some(mut party) = self.party_mut(cid) {
            party.fail(reason);
        }
    }

    pub(super) fn ack_posted(&mut self, cid: ConversationId) {
        if let Some(mut party) = self.party_mut(cid) {
            party.ack_posted();
        }
    }

    pub(super) fn spawn_established(
        &mut self,
        handshake: ConversationId,
        child: ConversationId,
        secret: Secret,
        peer: SpawnPeer,
    ) {
        if self.child_of(handshake).is_some() {
            return;
        }
        match (self.scope_of(handshake), peer) {
            (Some(ConversationScope::Identity { user, identity }), SpawnPeer::Direct) => {
                self.put_dm(
                    user,
                    identity,
                    child,
                    IdentityNode::direct(secret, handshake),
                );
            }
            (Some(ConversationScope::Device), SpawnPeer::Sync(peer)) => {
                self.put_sync(child, DeviceNode::sync(secret, handshake, peer));
            }
            _ => {}
        }
    }

    /// Ticket, list origin, sort, and whether the row is still a handshake.
    pub(super) fn handshake_entries(&self) -> Vec<HandshakeEntry<'_>> {
        let mut rows = Vec::new();
        for user in self.users.values() {
            for ident in user.identities.values() {
                for (cid, node) in &ident.conversations {
                    if let IdentityConversation::DmHandshake { party, .. } = &node.kind {
                        rows.push(HandshakeEntry {
                            cid: *cid,
                            party: PartyRef::Dm(party),
                            sort: ConversationSort::HandshakeDm,
                        });
                    }
                }
            }
        }
        for (cid, node) in &self.device.conversations {
            if let DeviceConversation::SyncHandshake { party, .. } = &node.kind {
                rows.push(HandshakeEntry {
                    cid: *cid,
                    party: PartyRef::Sync(party),
                    sort: ConversationSort::HandshakeSync,
                });
            }
        }
        rows
    }

    pub(super) fn conversation_ids_for(
        &self,
        user: UserId,
        identity: IdentityId,
    ) -> Vec<ConversationId> {
        let mut ids = Vec::new();
        if let Some(ident) = self.identity(user, identity) {
            ids.extend(ident.conversations.keys().copied());
        }
        ids.extend(self.device.conversations.keys().copied());
        ids
    }

    pub(super) fn rekey_row(&mut self, from: ConversationId, to: ConversationId) {
        for user in self.users.values_mut() {
            for ident in user.identities.values_mut() {
                rekey_map(&mut ident.conversations, from, to);
                for node in ident.conversations.values_mut() {
                    if let IdentityConversation::DirectMessage { parent, .. } = &mut node.kind
                        && *parent == from
                    {
                        *parent = to;
                    }
                }
            }
        }
        rekey_map(&mut self.device.conversations, from, to);
        for node in self.device.conversations.values_mut() {
            if let DeviceConversation::Synchronization { parent, .. } = &mut node.kind
                && *parent == from
            {
                *parent = to;
            }
        }
    }

    pub(super) fn drop_conversation(&mut self, cid: ConversationId) -> bool {
        let identity = self.users.iter_mut().any(|(_, user)| {
            user.identities
                .iter_mut()
                .any(|(_, ident)| ident.conversations.remove(&cid).is_some())
        });
        let device = self.device.conversations.remove(&cid).is_some();
        identity || device
    }

    #[cfg(test)]
    pub(crate) fn set_next_seq(&mut self, seq: u64) {
        self.next_seq = PersistSeq::from_u64(seq);
    }

    #[cfg(test)]
    pub(crate) fn send_chain_seq(&self, conversation_id: &ConversationId) -> Option<u64> {
        self.chains(*conversation_id)
            .and_then(|c| c.send.get(&Actor::handshake()))
            .map(|c| c.packet_seq.as_u64())
    }

    #[cfg(test)]
    pub(crate) fn recv_chain_seq(&self, conversation_id: &ConversationId) -> Option<u64> {
        self.chains(*conversation_id)
            .and_then(|c| c.recv.get(&Actor::handshake()))
            .map(|c| c.packet_seq.as_u64())
    }

    #[cfg(test)]
    pub(crate) fn has_last_acks(&self) -> bool {
        self.users.values().any(|user| {
            user.identities.values().any(|ident| {
                ident
                    .conversations
                    .values()
                    .any(|n| packet_of_identity(&n.kind).is_some_and(|c| !c.last_acks.is_empty()))
            })
        }) || self
            .device
            .conversations
            .values()
            .any(|n| packet_of_device(&n.kind).is_some_and(|c| !c.last_acks.is_empty()))
    }

    #[cfg(test)]
    pub(crate) fn put_skipped(
        &mut self,
        cid: ConversationId,
        actor: super::super::Actor,
        entry: super::super::chain::CachedMk,
    ) {
        if let Some(chains) = self.chains_mut(cid) {
            chains.skipped_mks.entry(actor).or_default().push(entry);
        }
    }

    #[cfg(test)]
    pub(crate) fn put_send_chain(
        &mut self,
        cid: ConversationId,
        actor: super::super::Actor,
        chain: super::super::chain::SendChain,
    ) {
        if let Some(chains) = self.chains_mut(cid) {
            chains.send.insert(actor, chain);
        }
    }

    #[cfg(test)]
    pub(crate) fn put_recv_chain(
        &mut self,
        cid: ConversationId,
        actor: super::super::Actor,
        chain: super::super::chain::SendChain,
    ) {
        if let Some(chains) = self.chains_mut(cid) {
            chains.recv.insert(actor, chain);
        }
    }

    #[cfg(test)]
    pub(crate) fn put_last_ack(&mut self, cid: ConversationId, actor: Actor, ids: BTreeSet<Tag>) {
        if let Some(chains) = self.chains_mut(cid) {
            chains.last_acks.insert(actor, ids);
        }
    }

    #[cfg(test)]
    pub(crate) fn copy_chains_from(&mut self, src: &EngineState, cid: ConversationId) {
        if let Some(from) = src.chains(cid)
            && let Some(to) = self.chains_mut(cid)
        {
            *to = from.clone();
        }
    }

    #[cfg(test)]
    pub(crate) fn last_acks_snapshot(
        &self,
    ) -> BTreeMap<ConversationId, BTreeMap<Actor, BTreeSet<Tag>>> {
        let mut out = BTreeMap::new();
        for user in self.users.values() {
            for ident in user.identities.values() {
                for (id, node) in &ident.conversations {
                    if let Some(chains) = packet_of_identity(&node.kind) {
                        out.insert(*id, chains.last_acks.clone());
                    }
                }
            }
        }
        for (id, node) in &self.device.conversations {
            if let Some(chains) = packet_of_device(&node.kind) {
                out.insert(*id, chains.last_acks.clone());
            }
        }
        out
    }

    #[cfg(test)]
    pub(crate) fn cover_last_acks(&mut self) {
        let mut by_cid: BTreeMap<ConversationId, BTreeSet<Tag>> = BTreeMap::new();
        let engine_ids: BTreeSet<Tag> = self
            .body_pairs()
            .into_iter()
            .filter(|(_, body)| super::helpers::is_engine_payload(&body.payload))
            .map(|(id, _)| id)
            .collect();
        for (id, body) in self.body_pairs() {
            by_cid.entry(body.conversation_id).or_default().insert(id);
        }
        for (cid, node) in &self.device.conversations {
            if matches!(
                node.kind,
                super::party::DeviceConversation::Synchronization { .. }
            ) {
                by_cid
                    .entry(*cid)
                    .or_default()
                    .extend(engine_ids.iter().copied());
            }
        }
        let apply = |cid: ConversationId, chains: &mut PacketChains| {
            if let Some(ids) = by_cid.get(&cid) {
                if chains.last_acks.is_empty() {
                    chains.last_acks.insert(Actor::handshake(), ids.clone());
                } else {
                    for set in chains.last_acks.values_mut() {
                        *set = ids.clone();
                    }
                }
            }
        };
        for user in self.users.values_mut() {
            for ident in user.identities.values_mut() {
                for (cid, node) in ident.conversations.iter_mut() {
                    if let Some(chains) = packet_mut_of_identity(&mut node.kind) {
                        apply(*cid, chains);
                    }
                }
            }
        }
        for (cid, node) in self.device.conversations.iter_mut() {
            if let Some(chains) = packet_mut_of_device(&mut node.kind) {
                apply(*cid, chains);
            }
        }
    }
}

/// One open or failed handshake row.
pub(super) struct HandshakeEntry<'a> {
    pub(super) cid: ConversationId,
    pub(super) party: PartyRef<'a>,
    pub(super) sort: ConversationSort,
}

impl EngineState {
    pub(super) fn body(&self, id: &Tag) -> Option<DurableBody> {
        let place = *self.tx_place.get(id)?;
        self.body_at(id, place)
    }

    #[cfg(test)]
    pub(super) fn contains_body(&self, id: &Tag) -> bool {
        self.body(id).is_some()
    }

    pub(super) fn bodies(&self) -> Vec<DurableBody> {
        self.body_pairs()
            .into_iter()
            .map(|(_, body)| body)
            .collect()
    }

    pub(super) fn body_pairs(&self) -> Vec<(Tag, DurableBody)> {
        let mut out = BTreeMap::new();
        for (id, row) in &self.engine_log {
            out.insert(
                *id,
                super::row_log::durable(row.conversation_id, row.hlc, row.payload.to_payload()),
            );
        }
        for user in self.users.values() {
            for ident in user.identities.values() {
                for node in ident.conversations.values() {
                    push_identity(&mut out, &node.kind);
                }
            }
        }
        for node in self.device.conversations.values() {
            push_device(&mut out, &node.kind);
        }
        out.into_iter().collect()
    }

    pub(super) fn insert_body(
        &mut self,
        id: Tag,
        body: DurableBody,
    ) -> Result<(), super::super::EngineError> {
        if self.tx_place.contains_key(&id) {
            self.remove_body(&id);
        }
        let conversation_id = body.conversation_id;
        let hlc = body.hlc;
        let payload = body.payload;
        match self.place_of(conversation_id) {
            Some(TxPlace::Identity {
                user,
                identity,
                cid,
            }) => {
                let node = self
                    .identity_mut(user, identity)
                    .and_then(|ident| ident.conversations.get_mut(&cid))
                    .ok_or(super::super::EngineError::WrongPhase)?;
                match &mut node.kind {
                    IdentityConversation::DmHandshake { log, .. } => {
                        let tx = super::row_log::DmHandshakeTx::from_payload(payload)
                            .ok_or(super::super::EngineError::WrongPhase)?;
                        log.insert(id, row(conversation_id, hlc, tx));
                    }
                    IdentityConversation::DirectMessage { log, .. } => {
                        let tx = super::row_log::DmTx::from_payload(payload)
                            .ok_or(super::super::EngineError::WrongPhase)?;
                        log.insert(id, row(conversation_id, hlc, tx));
                    }
                    IdentityConversation::Group(super::party::GroupPhase::Live(live)) => {
                        let tx = super::row_log::LiveGroupTx::from_payload(payload)
                            .ok_or(super::super::EngineError::WrongPhase)?;
                        live.log.insert(id, row(conversation_id, hlc, tx));
                    }
                    IdentityConversation::Group(_) => {
                        return Err(super::super::EngineError::WrongPhase);
                    }
                }
                self.tx_place.insert(
                    id,
                    TxPlace::Identity {
                        user,
                        identity,
                        cid,
                    },
                );
            }
            Some(TxPlace::Device { cid }) => {
                let node = self
                    .device
                    .conversations
                    .get_mut(&cid)
                    .ok_or(super::super::EngineError::WrongPhase)?;
                match &mut node.kind {
                    DeviceConversation::SyncHandshake { log, .. } => {
                        let tx = super::row_log::SyncHandshakeTx::from_payload(payload)
                            .ok_or(super::super::EngineError::WrongPhase)?;
                        log.insert(id, row(conversation_id, hlc, tx));
                    }
                    DeviceConversation::Synchronization { log, .. } => {
                        let tx = super::row_log::SyncTx::from_payload(payload)
                            .ok_or(super::super::EngineError::WrongPhase)?;
                        log.insert(id, row(conversation_id, hlc, tx));
                    }
                }
                self.tx_place.insert(id, TxPlace::Device { cid });
            }
            Some(TxPlace::Engine) | None => {
                let tx = super::row_log::EngineTx::from_payload(payload)
                    .ok_or(super::super::EngineError::WrongPhase)?;
                self.engine_log.insert(id, row(conversation_id, hlc, tx));
                self.tx_place.insert(id, TxPlace::Engine);
            }
        }
        Ok(())
    }

    pub(super) fn remove_body(&mut self, id: &Tag) {
        let Some(place) = self.tx_place.remove(id) else {
            return;
        };
        match place {
            TxPlace::Engine => {
                self.engine_log.remove(id);
            }
            TxPlace::Identity {
                user,
                identity,
                cid,
            } => {
                let Some(node) = self
                    .identity_mut(user, identity)
                    .and_then(|ident| ident.conversations.get_mut(&cid))
                else {
                    return;
                };
                match &mut node.kind {
                    IdentityConversation::DmHandshake { log, .. } => {
                        log.remove(id);
                    }
                    IdentityConversation::DirectMessage { log, .. } => {
                        log.remove(id);
                    }
                    IdentityConversation::Group(super::party::GroupPhase::Live(live)) => {
                        live.log.remove(id);
                    }
                    IdentityConversation::Group(_) => {}
                }
            }
            TxPlace::Device { cid } => {
                let Some(node) = self.device.conversations.get_mut(&cid) else {
                    return;
                };
                match &mut node.kind {
                    DeviceConversation::SyncHandshake { log, .. } => {
                        log.remove(id);
                    }
                    DeviceConversation::Synchronization { log, .. } => {
                        log.remove(id);
                    }
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn retain_bodies(&mut self, mut keep: impl FnMut(&Tag, &DurableBody) -> bool) {
        let kept: Vec<_> = self
            .body_pairs()
            .into_iter()
            .filter(|(id, body)| keep(id, body))
            .collect();
        self.clear_logs();
        for (id, body) in kept {
            self.insert_body(id, body).expect("kept tx");
        }
    }

    #[cfg(test)]
    pub(super) fn edit_bodies(&mut self, edit: impl FnOnce(&mut BTreeMap<Tag, DurableBody>)) {
        let mut map: BTreeMap<_, _> = self.body_pairs().into_iter().collect();
        self.clear_logs();
        edit(&mut map);
        for (id, body) in map {
            self.insert_body(id, body).expect("edited tx");
        }
    }

    fn place_of(&self, cid: ConversationId) -> Option<TxPlace> {
        for (user, row) in &self.users {
            for (identity, ident) in &row.identities {
                if ident.conversations.contains_key(&cid) {
                    return Some(TxPlace::Identity {
                        user: *user,
                        identity: *identity,
                        cid,
                    });
                }
            }
        }
        self.device
            .conversations
            .contains_key(&cid)
            .then_some(TxPlace::Device { cid })
    }

    fn body_at(&self, id: &Tag, place: TxPlace) -> Option<DurableBody> {
        match place {
            TxPlace::Engine => {
                let row = self.engine_log.get(id)?;
                Some(super::row_log::durable(
                    row.conversation_id,
                    row.hlc,
                    row.payload.to_payload(),
                ))
            }
            TxPlace::Identity {
                user,
                identity,
                cid,
            } => {
                let node = self.identity(user, identity)?.conversations.get(&cid)?;
                identity_body(&node.kind, id)
            }
            TxPlace::Device { cid } => {
                let node = self.device.conversations.get(&cid)?;
                device_body(&node.kind, id)
            }
        }
    }

    #[cfg(test)]
    fn clear_logs(&mut self) {
        self.engine_log.clear();
        self.tx_place.clear();
        for user in self.users.values_mut() {
            for ident in user.identities.values_mut() {
                for node in ident.conversations.values_mut() {
                    clear_identity(&mut node.kind);
                }
            }
        }
        for node in self.device.conversations.values_mut() {
            clear_device(&mut node.kind);
        }
    }
}

fn row<T>(
    conversation_id: ConversationId,
    hlc: super::super::Hlc,
    payload: T,
) -> super::row_log::TxRow<T> {
    super::row_log::TxRow {
        conversation_id,
        hlc,
        payload,
    }
}

fn push_identity(out: &mut BTreeMap<Tag, DurableBody>, kind: &IdentityConversation) {
    match kind {
        IdentityConversation::DmHandshake { log, .. } => push_log(out, log, |tx| tx.to_payload()),
        IdentityConversation::DirectMessage { log, .. } => push_log(out, log, |tx| tx.to_payload()),
        IdentityConversation::Group(super::party::GroupPhase::Live(live)) => {
            push_log(out, &live.log, |tx| tx.to_payload());
        }
        IdentityConversation::Group(_) => {}
    }
}

fn push_device(out: &mut BTreeMap<Tag, DurableBody>, kind: &DeviceConversation) {
    match kind {
        DeviceConversation::SyncHandshake { log, .. } => push_log(out, log, |tx| tx.to_payload()),
        DeviceConversation::Synchronization { log, .. } => push_log(out, log, |tx| tx.to_payload()),
    }
}

fn push_log<T>(
    out: &mut BTreeMap<Tag, DurableBody>,
    log: &super::row_log::TxLog<T>,
    to_payload: impl Fn(&T) -> super::super::payload::TxPayload,
) {
    for (id, row) in log {
        out.insert(
            *id,
            super::row_log::durable(row.conversation_id, row.hlc, to_payload(&row.payload)),
        );
    }
}

fn identity_body(kind: &IdentityConversation, id: &Tag) -> Option<DurableBody> {
    match kind {
        IdentityConversation::DmHandshake { log, .. } => log.get(id).map(|row| {
            super::row_log::durable(row.conversation_id, row.hlc, row.payload.to_payload())
        }),
        IdentityConversation::DirectMessage { log, .. } => log.get(id).map(|row| {
            super::row_log::durable(row.conversation_id, row.hlc, row.payload.to_payload())
        }),
        IdentityConversation::Group(super::party::GroupPhase::Live(live)) => {
            live.log.get(id).map(|row| {
                super::row_log::durable(row.conversation_id, row.hlc, row.payload.to_payload())
            })
        }
        IdentityConversation::Group(_) => None,
    }
}

fn device_body(kind: &DeviceConversation, id: &Tag) -> Option<DurableBody> {
    match kind {
        DeviceConversation::SyncHandshake { log, .. } => log.get(id).map(|row| {
            super::row_log::durable(row.conversation_id, row.hlc, row.payload.to_payload())
        }),
        DeviceConversation::Synchronization { log, .. } => log.get(id).map(|row| {
            super::row_log::durable(row.conversation_id, row.hlc, row.payload.to_payload())
        }),
    }
}

#[cfg(test)]
fn clear_identity(kind: &mut IdentityConversation) {
    match kind {
        IdentityConversation::DmHandshake { log, .. } => log.clear(),
        IdentityConversation::DirectMessage { log, .. } => log.clear(),
        IdentityConversation::Group(super::party::GroupPhase::Live(live)) => live.log.clear(),
        IdentityConversation::Group(_) => {}
    }
}

#[cfg(test)]
fn clear_device(kind: &mut DeviceConversation) {
    match kind {
        DeviceConversation::SyncHandshake { log, .. } => log.clear(),
        DeviceConversation::Synchronization { log, .. } => log.clear(),
    }
}

fn rekey_map<V>(map: &mut BTreeMap<ConversationId, V>, from: ConversationId, to: ConversationId) {
    if let Some(v) = map.remove(&from) {
        map.insert(to, v);
    }
}
