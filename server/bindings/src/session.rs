use kanidm_proto::internal::UiHint;
use std::collections::BTreeSet;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct AuthenticatedSessionMetadata {
    pub session_id: Uuid,
    // #[serde(with = "time::serde::timestamp")]
    // pub issued_at: time::OffsetDateTime,
    // /// If none, there is no expiry, and this is always valid. If there is
    // /// an expiry, check that the current time < expiry.
    // #[serde(with = "time::serde::timestamp::option")]
    // pub expiry: Option<time::OffsetDateTime>,
    // pub purpose: UatPurpose,
    pub uuid: Uuid,
    // pub displayname: String,
    pub spn: String,
    // pub mail_primary: Option<String>,
    pub ui_hints: BTreeSet<UiHint>,
    // pub limit_search_max_results: Option<u64>,
    // pub limit_search_max_filter_test: Option<u64>,
    pub privileges: PrivilegesActive,
}

#[derive(Debug, Clone, Copy)]
pub enum PrivilegesActive {
    /// This session has active read write privs.
    True,
    /// This session can become read-write, but requires reauth to proceed.
    ReauthRequired,
    /// This session has no privileges and is read only
    False,
}

impl AuthenticatedSessionMetadata {
    /// Test if the current session *could* have read-write permissions granted. This indicates
    /// the session is either read-write *now* or *could* become read-write after a re-authentication
    /// process.
    pub fn privileges_possible(&self) -> bool {
        match self.privileges {
            PrivilegesActive::True | PrivilegesActive::ReauthRequired => true,
            PrivilegesActive::False => false,
        }
    }

    /// Test if the current session has read-write permissions *now*. This does not inform you
    /// if the session *could* become read-write.
    pub fn privileges_active(&self) -> bool {
        match &self.privileges {
            PrivilegesActive::True => true,
            PrivilegesActive::ReauthRequired | PrivilegesActive::False => false,
        }
    }

    /// Determine the current state of privileges in the session, and if re-authentication would be
    /// required or not.
    pub fn privilege_decision(&self) -> PrivilegeDecision {
        match &self.privileges {
            PrivilegesActive::True => PrivilegeDecision::Proceed,
            PrivilegesActive::ReauthRequired => PrivilegeDecision::ReauthRequired,
            PrivilegesActive::False => PrivilegeDecision::ReadOnly,
        }
    }
}

#[must_use]
#[derive(Debug, Clone, Copy)]
pub enum PrivilegeDecision {
    Proceed,
    ReauthRequired,
    ReadOnly,
}
