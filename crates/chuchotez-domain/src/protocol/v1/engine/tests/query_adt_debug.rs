use crate::protocol::v1::{Policy, UnixSeconds};

#[test]
fn query_adt_debug() {
    use super::super::{
        BlockedIdentity, BlockedMissing, Conversation, FailedReason, GroupEnd, GroupQuery,
        Handshake, HandshakeInvitee, HandshakeInviter, PingTarget,
    };
    let expires = UnixSeconds::from_u64(1);
    let digest = String::new();
    let policy = Policy::Classic;
    for inviter in [
        HandshakeInviter::InviteCreated { expires },
        HandshakeInviter::NoticePinned { expires },
        HandshakeInviter::IntroductionMinted { expires },
        HandshakeInviter::Confirming {
            expires,
            confirmation_digest: digest.clone(),
        },
    ] {
        let _ = format!("{inviter:?}");
    }
    for invitee in [
        HandshakeInvitee::TicketReceived,
        HandshakeInvitee::InviteReceived { policy, expires },
        HandshakeInvitee::IntroductionMinted { policy, expires },
        HandshakeInvitee::IntroductionSent { policy, expires },
        HandshakeInvitee::Confirming {
            policy,
            expires,
            confirmation_digest: digest,
        },
    ] {
        let _ = format!("{invitee:?}");
    }
    for reason in [
        FailedReason::PolicyNotAccepted {
            policy: Policy::Hybrid,
        },
        FailedReason::InviteExpired { expires },
        FailedReason::NoticeUnlockFailed,
        FailedReason::NoticeConflict,
        FailedReason::IntroUnlockFailed,
        FailedReason::IntroVerifyFailed,
        FailedReason::DuplicateIntro,
        FailedReason::ConfirmationRejected,
        FailedReason::Equivocation,
    ] {
        let _ = format!("{reason:?}");
    }
    for end in [GroupEnd::OfferRejected, GroupEnd::Kicked, GroupEnd::Left] {
        let _ = format!("{end:?}");
    }
    let _ = format!(
        "{:?}",
        Handshake::Inviter(HandshakeInviter::InviteCreated { expires })
    );
    let _ = format!("{:?}", Handshake::Invitee(HandshakeInvitee::TicketReceived));
    let _ = format!("{:?}", Handshake::Failed(FailedReason::Equivocation));
    let _ = format!(
        "{:?}",
        super::super::DmEstablished {
            name: crate::protocol::v1::DisplayName::try_from("G").expect("n"),
            profile_pic: None,
            encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![]),
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![]),
            persistents: vec![],
            ephemerals: vec![],
            confirmation_digest: String::new(),
            last_active: None,
            typing: None,
            presence: None,
            read_up_to: None,
            delivered_up_to: None,
            local_prefs: super::super::QueryLocalPrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: None,
                wake_endpoint: None,
                vapid_pk: None,
                notification_privacy: crate::protocol::v1::NotificationPrivacy::Name,
            },
            peer_prefs: super::super::QueryPeerPrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: None,
                wake_endpoint: None,
                vapid_pk: None,
            },
            messages: vec![],
        }
    );
    let _ = format!(
        "{:?}",
        GroupQuery::GroupOffer(super::super::GroupOfferView {
            name: crate::protocol::v1::DisplayName::try_from("G").expect("n"),
            photo: None,
            owner_signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![]),
            from_conversation_id: crate::protocol::v1::ConversationId::from_bytes([1; 32]),
        })
    );
    let _ = format!(
        "{:?}",
        GroupQuery::GroupEstablished(super::super::GroupEstablishedView {
            name: crate::protocol::v1::DisplayName::try_from("G").expect("n"),
            photo: None,
            owner_signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![]),
            members: vec![],
            pending: vec![],
            persistents: vec![],
            ephemerals: vec![],
            last_active: None,
            local_prefs: super::super::QueryLocalPrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: None,
                wake_endpoint: None,
                vapid_pk: None,
                notification_privacy: crate::protocol::v1::NotificationPrivacy::Name,
            },
            messages: vec![],
        })
    );
    let _ = format!("{:?}", GroupQuery::GroupFailed(GroupEnd::Kicked));
    let _ = format!(
        "{:?}",
        PingTarget {
            endpoint: "https://push.example".into(),
            p256dh: [1; 65],
            auth: [2; 16],
            vapid_pk: None,
        }
    );
    let sync_established = super::super::SyncEstablishedView {
        device_name: crate::protocol::v1::DisplayName::try_from("G").expect("n"),
        members: vec![super::super::SyncMemberView {
            device_id: crate::protocol::v1::DeviceId::from_bytes([2; 32]),
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![1]),
            encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![2]),
            name: crate::protocol::v1::DisplayName::try_from("G").expect("n"),
            last_active: None,
        }],
        persistents: vec![],
        ephemerals: vec![],
        last_active: None,
    };
    let _ = format!("{sync_established:?}");
    let _ = format!(
        "{:?}",
        Conversation::HandshakeDm(Handshake::Inviter(HandshakeInviter::InviteCreated {
            expires
        }))
    );
    let _ = format!(
        "{:?}",
        Conversation::HandshakeSync(Handshake::Inviter(HandshakeInviter::InviteCreated {
            expires
        }))
    );
    let _ = format!(
        "{:?}",
        Conversation::Group(GroupQuery::GroupOffer(super::super::GroupOfferView {
            name: crate::protocol::v1::DisplayName::try_from("G").expect("n"),
            photo: None,
            owner_signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![]),
            from_conversation_id: crate::protocol::v1::ConversationId::from_bytes([1; 32]),
        }))
    );
    let _ = format!("{:?}", Conversation::Synchronization(sync_established));
    let _ = format!(
        "{:?}",
        BlockedIdentity {
            user_id: crate::protocol::v1::UserId::from_bytes([1; 32]),
            identity_id: crate::protocol::v1::IdentityId::from_bytes([2; 32]),
            missing: BlockedMissing::DisplayName,
        }
    );
}
