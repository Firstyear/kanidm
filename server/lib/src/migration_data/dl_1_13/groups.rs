use crate::{entry::EntryInitNew, prelude::*, value::CredentialType};

use kanidm_proto::internal::{Filter, OperationError, UiHint};

#[derive(Clone, Debug, Default)]
/// Built-in group definitions
pub struct BuiltinGroup {
    pub name: &'static str,
    pub description: &'static str,
    pub uuid: uuid::Uuid,
    pub members: Vec<uuid::Uuid>,
    pub member_create_once: Vec<uuid::Uuid>,
    pub entry_managed_by: Option<uuid::Uuid>,
    pub dyngroup: bool,
    pub dyngroup_filter: Option<Filter>,
    pub extra_attributes: Vec<(Attribute, Value)>,
}

impl TryFrom<BuiltinGroup> for EntryInitNew {
    type Error = OperationError;

    fn try_from(val: BuiltinGroup) -> Result<Self, OperationError> {
        let mut entry = EntryInitNew::new();

        if val.uuid >= DYNAMIC_RANGE_MINIMUM_UUID {
            error!("Builtin ACP has invalid UUID! {:?}", val);
            return Err(OperationError::InvalidUuid);
        }

        entry.add_ava(Attribute::Name, Value::new_iname(val.name));
        entry.add_ava(Attribute::Description, Value::new_utf8s(val.description));
        // classes for groups
        entry.set_ava(
            Attribute::Class,
            vec![EntryClass::Group.into(), EntryClass::Object.into()],
        );
        if val.dyngroup {
            if !val.members.is_empty() || !val.member_create_once.is_empty() {
                return Err(OperationError::InvalidSchemaState(format!(
                    "Builtin dyngroup {} has members specified, this is not allowed",
                    val.name
                )));
            }
            entry.add_ava(Attribute::Class, EntryClass::DynGroup.to_value());
            match val.dyngroup_filter {
                Some(filter) => entry.add_ava(Attribute::DynGroupFilter, Value::JsonFilt(filter)),
                None => {
                    error!(
                        "No filter specified for dyngroup '{}' this is going to break things!",
                        val.name
                    );
                    return Err(OperationError::FilterGeneration);
                }
            };
        }

        if let Some(entry_manager) = val.entry_managed_by {
            entry.add_ava(Attribute::EntryManagedBy, Value::Refer(entry_manager));
        }

        entry.add_ava(Attribute::Uuid, Value::Uuid(val.uuid));
        entry.set_ava(
            Attribute::Member,
            val.members
                .into_iter()
                .map(Value::ReferN)
                .collect::<Vec<Value>>(),
        );
        entry.set_ava(
            Attribute::MemberCreateOnce,
            val.member_create_once
                .into_iter()
                .map(Value::ReferN)
                .collect::<Vec<Value>>(),
        );
        // add any extra attributes
        val.extra_attributes
            .into_iter()
            .for_each(|(attr, val)| entry.add_ava(attr, val));
        // all done!
        Ok(entry)
    }
}

// There are our built in "roles". They encapsulate some higher level collections
// of roles. The intent is to allow a pretty generic and correct by default set
// of these use cases.
pub static BUILTIN_GROUP_SYSTEM_ADMINS_V1: LazyLock<BuiltinGroup> =
    LazyLock::new(|| BuiltinGroup {
        name: NAME_SYSTEM_ADMINS,
        description: "Builtin System Administrators Group.",
        uuid: UUID_SYSTEM_ADMINS,
        entry_managed_by: Some(UUID_SYSTEM_ADMINS),
        members: vec![UUID_ADMIN],
        ..Default::default()
    });

pub static BUILTIN_GROUP_IDM_ADMINS_V1: LazyLock<BuiltinGroup> = LazyLock::new(|| BuiltinGroup {
    name: NAME_IDM_ADMINS,
    description: "Builtin IDM Administrators Group.",
    uuid: UUID_IDM_ADMINS,
    entry_managed_by: Some(UUID_IDM_ADMINS),
    members: vec![UUID_IDM_ADMIN],
    ..Default::default()
});

pub static BUILTIN_GROUP_SERVICE_DESK: LazyLock<BuiltinGroup> = LazyLock::new(|| BuiltinGroup {
    name: "idm_service_desk",
    description: "Builtin Service Desk Group.",
    uuid: UUID_IDM_SERVICE_DESK,
    entry_managed_by: Some(UUID_IDM_ADMINS),
    members: Vec::with_capacity(0),
    ..Default::default()
});

// These are the "finer" roles. They encapsulate different concepts in the system.
// The next section is the "system style" roles. These adjust the operation of
// Kanidm and relate to its internals and how it functions.
pub static BUILTIN_GROUP_RECYCLE_BIN_ADMINS: LazyLock<BuiltinGroup> =
    LazyLock::new(|| BuiltinGroup {
        name: "idm_recycle_bin_admins",
        description: "Builtin Recycle Bin Administrators Group.",
        uuid: UUID_IDM_RECYCLE_BIN_ADMINS,
        entry_managed_by: Some(UUID_SYSTEM_ADMINS),
        members: vec![UUID_SYSTEM_ADMINS],
        ..Default::default()
    });

/// Builtin IDM Group for granting local domain administration rights and trust administration rights
pub static BUILTIN_GROUP_DOMAIN_ADMINS: LazyLock<BuiltinGroup> = LazyLock::new(|| {
    BuiltinGroup {
        name: "domain_admins",
        description: "Builtin IDM Group for granting local domain administration rights and trust administration rights.",
        uuid: UUID_DOMAIN_ADMINS,
        entry_managed_by: Some(UUID_SYSTEM_ADMINS),
        members: vec![UUID_SYSTEM_ADMINS],
        ..Default::default()
}
});

pub static BUILTIN_GROUP_SCHEMA_ADMINS: LazyLock<BuiltinGroup> = LazyLock::new(|| BuiltinGroup {
    name: "idm_schema_admins",
    description: "Builtin Schema Administration Group.",
    uuid: UUID_IDM_SCHEMA_ADMINS,
    entry_managed_by: Some(UUID_SYSTEM_ADMINS),
    members: vec![UUID_SYSTEM_ADMINS],
    ..Default::default()
});

pub static BUILTIN_GROUP_ACCESS_CONTROL_ADMINS: LazyLock<BuiltinGroup> =
    LazyLock::new(|| BuiltinGroup {
        name: "idm_access_control_admins",
        description: "Builtin Access Control Administration Group.",
        entry_managed_by: Some(UUID_SYSTEM_ADMINS),
        uuid: UUID_IDM_ACCESS_CONTROL_ADMINS,
        members: vec![UUID_SYSTEM_ADMINS],
        ..Default::default()
    });

// These are the IDM roles. They concern application integration, user permissions
// and credential security management.

/// Builtin IDM Group for managing persons and their account details
pub static BUILTIN_GROUP_PEOPLE_ADMINS: LazyLock<BuiltinGroup> = LazyLock::new(|| BuiltinGroup {
    name: "idm_people_admins",
    description: "Builtin People Administration Group.",
    uuid: UUID_IDM_PEOPLE_ADMINS,
    entry_managed_by: Some(UUID_IDM_ADMINS),
    members: vec![UUID_IDM_ADMINS],
    ..Default::default()
});

pub static BUILTIN_GROUP_PEOPLE_ON_BOARDING: LazyLock<BuiltinGroup> =
    LazyLock::new(|| BuiltinGroup {
        name: "idm_people_on_boarding",
        description: "Builtin People On Boarding Group.",
        uuid: UUID_IDM_PEOPLE_ON_BOARDING,
        entry_managed_by: Some(UUID_IDM_ADMINS),
        members: vec![],
        ..Default::default()
    });

/// Builtin IDM Group for granting elevated people (personal data) read permissions.
pub static BUILTIN_GROUP_PEOPLE_PII_READ: LazyLock<BuiltinGroup> = LazyLock::new(|| BuiltinGroup {
    name: NAME_IDM_PEOPLE_PII_READ,
    description: "Builtin IDM Group for granting elevated people (personal data) read permissions.",
    uuid: UUID_IDM_PEOPLE_PII_READ,
    entry_managed_by: Some(UUID_IDM_ADMINS),
    members: vec![],
    ..Default::default()
});

/// Builtin IDM Group for granting people the ability to write to their own name attributes.
pub static BUILTIN_GROUP_PEOPLE_SELF_NAME_WRITE_DL7: LazyLock<BuiltinGroup> =
    LazyLock::new(|| BuiltinGroup {
        name: "idm_people_self_name_write",
        description: "Builtin IDM Group denoting users that can write to their own name attribute.",
        uuid: UUID_IDM_PEOPLE_SELF_NAME_WRITE,
        entry_managed_by: Some(UUID_IDM_ADMINS),
        members: vec![],
        // We only create this once, on migration we don't want to re-add this.
        member_create_once: vec![UUID_IDM_ALL_PERSONS],
        ..Default::default()
    });

/// Builtin IDM Group for granting people the ability to write to their own name attributes.
pub static BUILTIN_GROUP_PEOPLE_SELF_DISPLAY_NAME_WRITE: LazyLock<BuiltinGroup> = LazyLock::new(
    || {
        BuiltinGroup {
        name: "idm_people_self_display_name_write",
        description:
            "Builtin IDM Group denoting users that can write to their own display name and legal name attributes.",
        uuid: UUID_IDM_PEOPLE_SELF_DISPLAY_NAME_WRITE,
        entry_managed_by: Some(UUID_IDM_ADMINS),
        members: vec![],
        // We only create this once, on migration we don't want to re-add this.
        member_create_once: vec![UUID_IDM_PEOPLE_SELF_NAME_WRITE],
        ..Default::default()
    }
    },
);

pub static BUILTIN_GROUP_SERVICE_ACCOUNT_ADMINS: LazyLock<BuiltinGroup> =
    LazyLock::new(|| BuiltinGroup {
        name: "idm_service_account_admins",
        description: "Builtin Service Account Administration Group.",
        uuid: UUID_IDM_SERVICE_ACCOUNT_ADMINS,
        entry_managed_by: Some(UUID_IDM_ADMINS),
        members: vec![UUID_IDM_ADMINS],
        ..Default::default()
    });

/// Builtin IDM Group for managing oauth2 resource server integrations to this authentication domain.
pub static BUILTIN_GROUP_OAUTH2_ADMINS: LazyLock<BuiltinGroup> = LazyLock::new(|| BuiltinGroup {
    name: "idm_oauth2_admins",
    description: "Builtin Oauth2 Integration Administration Group.",
    uuid: UUID_IDM_OAUTH2_ADMINS,
    entry_managed_by: Some(UUID_IDM_ADMINS),
    members: vec![UUID_IDM_ADMINS],
    ..Default::default()
});

pub static BUILTIN_GROUP_RADIUS_SERVICE_ADMINS: LazyLock<BuiltinGroup> =
    LazyLock::new(|| BuiltinGroup {
        name: "idm_radius_service_admins",
        description: "Builtin Radius Administration Group.",
        uuid: UUID_IDM_RADIUS_ADMINS,
        entry_managed_by: Some(UUID_IDM_ADMINS),
        members: vec![UUID_IDM_ADMINS],
        ..Default::default()
    });

/// Builtin IDM Group for RADIUS server access delegation.
pub static BUILTIN_IDM_RADIUS_SERVERS_V1: LazyLock<BuiltinGroup> = LazyLock::new(|| BuiltinGroup {
    name: "idm_radius_servers",
    description: "Builtin IDM Group for RADIUS server access delegation.",
    uuid: UUID_IDM_RADIUS_SERVERS,
    entry_managed_by: Some(UUID_IDM_RADIUS_ADMINS),
    members: vec![],
    ..Default::default()
});

pub static BUILTIN_GROUP_MAIL_SERVICE_ADMINS_DL8: LazyLock<BuiltinGroup> =
    LazyLock::new(|| BuiltinGroup {
        name: "idm_mail_service_admins",
        description: "Builtin Mail Server Administration Group.",
        uuid: UUID_IDM_MAIL_ADMINS,
        entry_managed_by: Some(UUID_IDM_ADMINS),
        members: vec![UUID_IDM_ADMINS],
        ..Default::default()
    });

/// Builtin IDM Group for MAIL server Access delegation.
pub static BUILTIN_IDM_MAIL_SERVERS_DL8: LazyLock<BuiltinGroup> = LazyLock::new(|| BuiltinGroup {
    name: "idm_mail_servers",
    description: "Builtin IDM Group for MAIL server access delegation.",
    uuid: UUID_IDM_MAIL_SERVERS,
    entry_managed_by: Some(UUID_IDM_MAIL_ADMINS),
    members: vec![],
    ..Default::default()
});

pub static BUILTIN_GROUP_ACCOUNT_POLICY_ADMINS: LazyLock<BuiltinGroup> =
    LazyLock::new(|| BuiltinGroup {
        name: "idm_account_policy_admins",
        description: "Builtin Account Policy Administration Group.",
        uuid: UUID_IDM_ACCOUNT_POLICY_ADMINS,
        entry_managed_by: Some(UUID_IDM_ADMINS),
        members: vec![UUID_IDM_ADMINS],
        ..Default::default()
    });

/// Builtin IDM Group for managing posix/unix attributes on groups and users.
pub static BUILTIN_GROUP_UNIX_ADMINS: LazyLock<BuiltinGroup> = LazyLock::new(|| BuiltinGroup {
    name: "idm_unix_admins",
    description: "Builtin Unix Administration Group.",
    uuid: UUID_IDM_UNIX_ADMINS,
    entry_managed_by: Some(UUID_IDM_ADMINS),
    members: vec![UUID_IDM_ADMINS],
    ..Default::default()
});

pub static BUILTIN_GROUP_IDM_UNIX_AUTHENTICATION_READ_V1: LazyLock<BuiltinGroup> =
    LazyLock::new(|| BuiltinGroup {
        name: "idm_unix_authentication_read",
        description:
            "Builtin IDM group allowing service accounts to read and authenticate unix users.",
        uuid: UUID_IDM_UNIX_AUTHENTICATION_READ,
        entry_managed_by: Some(UUID_IDM_UNIX_ADMINS),
        members: vec![
            // This is to maintain compatibility right now, but will CHANGE in future.
            UUID_ANONYMOUS,
        ],
        ..Default::default()
    });

/// Builtin IDM Group for managing client authentication certificates.
pub static BUILTIN_GROUP_CLIENT_CERTIFICATE_ADMINS_DL7: LazyLock<BuiltinGroup> =
    LazyLock::new(|| BuiltinGroup {
        name: "idm_client_certificate_admins",
        description: "Builtin Client Certificate Administration Group.",
        uuid: UUID_IDM_CLIENT_CERTIFICATE_ADMINS,
        entry_managed_by: Some(UUID_IDM_ADMINS),
        members: vec![UUID_IDM_ADMINS],
        ..Default::default()
    });

/// Builtin IDM Group for granting elevated group write and lifecycle permissions.
pub static IDM_GROUP_ADMINS_V1: LazyLock<BuiltinGroup> = LazyLock::new(|| BuiltinGroup {
    name: "idm_group_admins",
    description: "Builtin IDM Group for granting elevated group write and lifecycle permissions.",
    uuid: UUID_IDM_GROUP_ADMINS,
    entry_managed_by: Some(UUID_IDM_ADMINS),
    members: vec![UUID_IDM_ADMINS],
    ..Default::default()
});

/// Self-write of mail
pub static IDM_PEOPLE_SELF_MAIL_WRITE_DL7: LazyLock<BuiltinGroup> =
    LazyLock::new(|| BuiltinGroup {
        name: "idm_people_self_mail_write",
        description: "Builtin IDM Group for people accounts to update their own mail.",
        uuid: UUID_IDM_PEOPLE_SELF_MAIL_WRITE,
        members: Vec::with_capacity(0),
        ..Default::default()
    });

pub static BUILTIN_GROUP_MESSAGE_ADMINS: LazyLock<BuiltinGroup> = LazyLock::new(|| BuiltinGroup {
    name: "idm_message_admins",
    description: "Builtin Message Administration Group.",
    uuid: UUID_IDM_MESSAGE_ADMINS,
    entry_managed_by: Some(UUID_IDM_ADMINS),
    members: vec![UUID_IDM_ADMINS],
    ..Default::default()
});

/// Builtin IDM Group for message senders to relay and process queued messages.
pub static BUILTIN_GROUP_MESSAGE_SENDERS: LazyLock<BuiltinGroup> = LazyLock::new(|| BuiltinGroup {
    name: "idm_message_senders",
    description: "Builtin IDM Group for message senders to read and process queued messages.",
    uuid: UUID_IDM_MESSAGE_SENDERS,
    entry_managed_by: Some(UUID_IDM_MESSAGE_ADMINS),
    members: Vec::with_capacity(0),
    ..Default::default()
});

pub static BUILTIN_GROUP_OAUTH2_CLIENT_ADMINS: LazyLock<BuiltinGroup> =
    LazyLock::new(|| BuiltinGroup {
        name: "idm_oauth2_client_admins",
        description: "Builtin Domain Trust Administration Group.",
        uuid: UUID_IDM_OAUTH2_CLIENT_ADMINS,
        entry_managed_by: Some(UUID_SYSTEM_ADMINS),
        members: vec![UUID_SYSTEM_ADMINS],
        ..Default::default()
    });

pub static BUILTIN_GROUP_OAUTH2_ACCOUNT_ADMINS: LazyLock<BuiltinGroup> =
    LazyLock::new(|| BuiltinGroup {
        name: "idm_oauth2_account_admins",
        description: "Builtin Domain Trust Administration Group.",
        uuid: UUID_IDM_OAUTH2_ACCOUNT_ADMINS,
        entry_managed_by: Some(UUID_IDM_ADMINS),
        members: vec![UUID_IDM_ADMINS],
        ..Default::default()
    });

pub static IDM_ALL_PERSONS: LazyLock<BuiltinGroup> = LazyLock::new(|| BuiltinGroup {
    name: "idm_all_persons",
    description: "Builtin IDM dynamic group containing all persons.",
    uuid: UUID_IDM_ALL_PERSONS,
    members: Vec::with_capacity(0),
    dyngroup: true,
    dyngroup_filter: Some(Filter::And(vec![
        Filter::Eq(Attribute::Class.to_string(), EntryClass::Person.to_string()),
        Filter::Eq(
            Attribute::Class.to_string(),
            EntryClass::Account.to_string(),
        ),
    ])),
    extra_attributes: vec![
        // Enable account policy by default
        (Attribute::Class, EntryClass::AccountPolicy.to_value()),
        // Enforce this is a system protected object
        (Attribute::Class, EntryClass::System.to_value()),
        // MFA By Default
        (Attribute::CredentialTypeMinimum, CredentialType::Mfa.into()),
    ],
    ..Default::default()
});

pub static IDM_ALL_ACCOUNTS: LazyLock<BuiltinGroup> = LazyLock::new(|| BuiltinGroup {
    name: NAME_IDM_ALL_ACCOUNTS,
    description: "Builtin IDM dynamic group containing all entries that can authenticate.",
    uuid: UUID_IDM_ALL_ACCOUNTS,
    members: Vec::with_capacity(0),
    dyngroup: true,
    dyngroup_filter: Some(Filter::Eq(
        Attribute::Class.to_string(),
        EntryClass::Account.to_string(),
    )),
    extra_attributes: vec![
        // Enable account policy by default
        (Attribute::Class, EntryClass::AccountPolicy.to_value()),
        // Enforce this is a system protected object
        (Attribute::Class, EntryClass::System.to_value()),
    ],
    ..Default::default()
});

pub static IDM_UI_ENABLE_EXPERIMENTAL_FEATURES: LazyLock<BuiltinGroup> =
    LazyLock::new(|| BuiltinGroup {
        name: "idm_ui_enable_experimental_features",
        description: "Members of this group will have access to experimental web UI features.",
        uuid: UUID_IDM_UI_ENABLE_EXPERIMENTAL_FEATURES,
        entry_managed_by: Some(UUID_IDM_ADMINS),
        extra_attributes: vec![(
            Attribute::GrantUiHint,
            Value::UiHint(UiHint::ExperimentalFeatures),
        )],
        ..Default::default()
    });

/// Members of this group will have access to read the mail attribute of all persons and service accounts.
pub static IDM_ACCOUNT_MAIL_READ: LazyLock<BuiltinGroup> = LazyLock::new(|| {
    BuiltinGroup {
        name: "idm_account_mail_read",
        description: "Members of this group will have access to read the mail attribute of all persons and service accounts.",
        entry_managed_by: Some(UUID_IDM_ACCESS_CONTROL_ADMINS),
        uuid: UUID_IDM_ACCOUNT_MAIL_READ,
        ..Default::default()
}
});

pub static BUILTIN_GROUP_IDM_MTA_ADMINS: LazyLock<BuiltinGroup> = LazyLock::new(|| {
    BuiltinGroup {
        name: "idm_mta_admins",
        description: "Members of this group will have access to read and write MTA related attributes on entries.",
        entry_managed_by: Some(UUID_IDM_ADMINS),
        uuid: UUID_IDM_MTA_ADMINS,
        ..Default::default()
}
});

pub static BUILTIN_GROUP_APPLICATION_ADMINS_DL8: LazyLock<BuiltinGroup> =
    LazyLock::new(|| BuiltinGroup {
        name: "idm_application_admins",
        uuid: UUID_IDM_APPLICATION_ADMINS,
        description: "Builtin Application Administration Group.",
        entry_managed_by: Some(UUID_IDM_ADMINS),
        members: vec![UUID_IDM_ADMINS],
        ..Default::default()
    });

/// This must be the last group to init to include the UUID of the other high priv groups.
pub static IDM_HIGH_PRIVILEGE_DL8: LazyLock<BuiltinGroup> = LazyLock::new(|| {
    BuiltinGroup {
        name: "idm_high_privilege",
        uuid: UUID_IDM_HIGH_PRIVILEGE,
        entry_managed_by: Some(UUID_IDM_ACCESS_CONTROL_ADMINS),
        description: "Builtin IDM provided groups with high levels of access that should be audited and limited in modification.",
        members: vec![
            UUID_SYSTEM_ADMINS,
            UUID_IDM_ADMINS,
            UUID_DOMAIN_ADMINS,
            UUID_IDM_SERVICE_DESK,
            UUID_IDM_RECYCLE_BIN_ADMINS,
            UUID_IDM_SCHEMA_ADMINS,
            UUID_IDM_ACCESS_CONTROL_ADMINS,
            UUID_IDM_OAUTH2_ADMINS,
            UUID_IDM_RADIUS_ADMINS,
            UUID_IDM_ACCOUNT_POLICY_ADMINS,
            UUID_IDM_RADIUS_SERVERS,
            UUID_IDM_GROUP_ADMINS,
            UUID_IDM_UNIX_ADMINS,
            UUID_IDM_PEOPLE_PII_READ,
            UUID_IDM_PEOPLE_ADMINS,
            UUID_IDM_PEOPLE_ON_BOARDING,
            UUID_IDM_SERVICE_ACCOUNT_ADMINS,
            UUID_IDM_CLIENT_CERTIFICATE_ADMINS,
            UUID_IDM_APPLICATION_ADMINS,
            UUID_IDM_MAIL_ADMINS,
            UUID_IDM_MESSAGE_ADMINS,
            UUID_IDM_MESSAGE_SENDERS,
            UUID_IDM_OAUTH2_CLIENT_ADMINS,
            UUID_IDM_OAUTH2_ACCOUNT_ADMINS,
            UUID_IDM_MTA_ADMINS,
            UUID_IDM_HIGH_PRIVILEGE,
        ],
        ..Default::default()
}
});
