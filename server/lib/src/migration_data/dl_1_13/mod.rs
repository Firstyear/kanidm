mod access;
pub(super) mod accounts;
mod groups;
mod key_providers;
pub(crate) mod schema;
mod system_config;

use self::{
    access::*, accounts::*, groups::*, key_providers::e_key_provider_internal_dl6, schema::*,
    system_config::*,
};
use crate::{constants::UUID_SCHEMA_ATTR_EC_KEY_PRIVATE, prelude::*};
use kanidm_proto::internal::OperationError;
use uuid::Uuid;

pub fn phase_1_schema_attrs() -> Vec<SchemaAttribute> {
    vec![
        SCHEMA_ATTR_SYNC_CREDENTIAL_PORTAL.clone(),
        SCHEMA_ATTR_SYNC_YIELD_AUTHORITY.clone(),
        SCHEMA_ATTR_ACCOUNT_EXPIRE.clone(),
        SCHEMA_ATTR_ACCOUNT_VALID_FROM.clone(),
        SCHEMA_ATTR_API_TOKEN_SESSION.clone(),
        SCHEMA_ATTR_AUTH_SESSION_EXPIRY.clone(),
        SCHEMA_ATTR_AUTH_PRIVILEGE_EXPIRY.clone(),
        SCHEMA_ATTR_AUTH_PASSWORD_MINIMUM_LENGTH.clone(),
        SCHEMA_ATTR_BADLIST_PASSWORD.clone(),
        SCHEMA_ATTR_CREDENTIAL_UPDATE_INTENT_TOKEN.clone(),
        SCHEMA_ATTR_ATTESTED_PASSKEYS.clone(),
        SCHEMA_ATTR_DOMAIN_DISPLAY_NAME.clone(),
        SCHEMA_ATTR_DOMAIN_LDAP_BASEDN.clone(),
        SCHEMA_ATTR_DOMAIN_NAME.clone(),
        SCHEMA_ATTR_LDAP_ALLOW_UNIX_PW_BIND.clone(),
        SCHEMA_ATTR_DOMAIN_SSID.clone(),
        SCHEMA_ATTR_DOMAIN_TOKEN_KEY.clone(),
        SCHEMA_ATTR_DOMAIN_UUID.clone(),
        SCHEMA_ATTR_DYNGROUP_FILTER.clone(),
        SCHEMA_ATTR_ES256_PRIVATE_KEY_DER.clone(),
        SCHEMA_ATTR_FERNET_PRIVATE_KEY_STR.clone(),
        SCHEMA_ATTR_GIDNUMBER.clone(),
        SCHEMA_ATTR_GRANT_UI_HINT.clone(),
        SCHEMA_ATTR_JWS_ES256_PRIVATE_KEY.clone(),
        SCHEMA_ATTR_LOGINSHELL.clone(),
        SCHEMA_ATTR_NAME_HISTORY.clone(),
        SCHEMA_ATTR_NSUNIQUEID.clone(),
        SCHEMA_ATTR_OAUTH2_ALLOW_INSECURE_CLIENT_DISABLE_PKCE.clone(),
        SCHEMA_ATTR_OAUTH2_CONSENT_SCOPE_MAP.clone(),
        SCHEMA_ATTR_OAUTH2_JWT_LEGACY_CRYPTO_ENABLE.clone(),
        SCHEMA_ATTR_OAUTH2_PREFER_SHORT_USERNAME.clone(),
        SCHEMA_ATTR_OAUTH2_RS_BASIC_SECRET.clone(),
        SCHEMA_ATTR_OAUTH2_RS_IMPLICIT_SCOPES.clone(),
        SCHEMA_ATTR_OAUTH2_RS_NAME.clone(),
        SCHEMA_ATTR_OAUTH2_RS_ORIGIN_LANDING.clone(),
        SCHEMA_ATTR_OAUTH2_RS_SCOPE_MAP.clone(),
        SCHEMA_ATTR_OAUTH2_RS_SUP_SCOPE_MAP.clone(),
        SCHEMA_ATTR_OAUTH2_RS_TOKEN_KEY.clone(),
        SCHEMA_ATTR_OAUTH2_SESSION.clone(),
        SCHEMA_ATTR_PASSKEYS.clone(),
        SCHEMA_ATTR_PRIMARY_CREDENTIAL.clone(),
        SCHEMA_ATTR_PRIVATE_COOKIE_KEY.clone(),
        SCHEMA_ATTR_RADIUS_SECRET.clone(),
        SCHEMA_ATTR_RS256_PRIVATE_KEY_DER.clone(),
        SCHEMA_ATTR_SSH_PUBLICKEY.clone(),
        SCHEMA_ATTR_SYNC_COOKIE.clone(),
        SCHEMA_ATTR_SYNC_TOKEN_SESSION.clone(),
        SCHEMA_ATTR_UNIX_PASSWORD.clone(),
        SCHEMA_ATTR_USER_AUTH_TOKEN_SESSION.clone(),
        SCHEMA_ATTR_CREDENTIAL_TYPE_MINIMUM.clone(),
        SCHEMA_ATTR_WEBAUTHN_ATTESTATION_CA_LIST.clone(),
        // DL4
        SCHEMA_ATTR_OAUTH2_RS_CLAIM_MAP_DL4.clone(),
        SCHEMA_ATTR_OAUTH2_ALLOW_LOCALHOST_REDIRECT_DL4.clone(),
        // DL5
        // DL6
        SCHEMA_ATTR_LIMIT_SEARCH_MAX_RESULTS_DL6.clone(),
        SCHEMA_ATTR_LIMIT_SEARCH_MAX_FILTER_TEST_DL6.clone(),
        SCHEMA_ATTR_KEY_INTERNAL_DATA_DL6.clone(),
        SCHEMA_ATTR_KEY_PROVIDER_DL6.clone(),
        SCHEMA_ATTR_KEY_ACTION_ROTATE_DL6.clone(),
        SCHEMA_ATTR_KEY_ACTION_REVOKE_DL6.clone(),
        SCHEMA_ATTR_KEY_ACTION_IMPORT_JWS_ES256_DL6.clone(),
        // DL7
        SCHEMA_ATTR_PATCH_LEVEL_DL7.clone(),
        SCHEMA_ATTR_DOMAIN_DEVELOPMENT_TAINT_DL7.clone(),
        SCHEMA_ATTR_CERTIFICATE_DL7.clone(),
        SCHEMA_ATTR_OAUTH2_RS_ORIGIN_DL7.clone(),
        SCHEMA_ATTR_OAUTH2_STRICT_REDIRECT_URI_DL7.clone(),
        SCHEMA_ATTR_MAIL_DL7.clone(),
        SCHEMA_ATTR_LEGALNAME_DL7.clone(),
        SCHEMA_ATTR_DISPLAYNAME_DL7.clone(),
        // DL8
        SCHEMA_ATTR_LINKED_GROUP_DL8.clone(),
        SCHEMA_ATTR_APPLICATION_PASSWORD_DL8.clone(),
        SCHEMA_ATTR_ALLOW_PRIMARY_CRED_FALLBACK_DL8.clone(),
        // DL9
        SCHEMA_ATTR_DOMAIN_ALLOW_EASTER_EGGS_DL9.clone(),
        // DL10
        SCHEMA_ATTR_DENIED_NAME_DL10.clone(),
        SCHEMA_ATTR_LDAP_MAXIMUM_QUERYABLE_ATTRIBUTES.clone(),
        SCHEMA_ATTR_KEY_ACTION_IMPORT_JWS_RS256_DL6.clone(),
        // DL11
        SCHEMA_ATTR_APPLICATION_URL.clone(),
        // DL12
        SCHEMA_ATTR_IMAGE.clone(),
        SCHEMA_ATTR_OAUTH2_DEVICE_FLOW_ENABLE.clone(),
        SCHEMA_ATTR_MESSAGE_TEMPLATE.clone(),
        SCHEMA_ATTR_SEND_AFTER.clone(),
        SCHEMA_ATTR_DELETE_AFTER.clone(),
        SCHEMA_ATTR_SENT_AT.clone(),
        SCHEMA_ATTR_MAIL_DESTINATION.clone(),
        SCHEMA_ATTR_OAUTH2_ACCOUNT_PROVIDER.clone(),
        SCHEMA_ATTR_OAUTH2_ACCOUNT_UNIQUE_USER_ID.clone(),
        SCHEMA_ATTR_OAUTH2_ACCOUNT_CREDENTIAL_UUID.clone(),
        SCHEMA_ATTR_OAUTH2_CLIENT_ID.clone(),
        SCHEMA_ATTR_OAUTH2_CLIENT_SECRET.clone(),
        SCHEMA_ATTR_OAUTH2_AUTHORISATION_ENDPOINT.clone(),
        SCHEMA_ATTR_OAUTH2_TOKEN_ENDPOINT.clone(),
        SCHEMA_ATTR_OAUTH2_REQUEST_SCOPES.clone(),
        SCHEMA_ATTR_HMAC_NAME_HISTORY.clone(),
        SCHEMA_ATTR_ENABLED.clone(),
        SCHEMA_ATTR_IN_MEMORIAM.clone(),
        // DL13
        SCHEMA_ATTR_OAUTH2_CONSENT_PROMPT_ENABLE.clone(),
        SCHEMA_ATTR_S256.clone(),
        SCHEMA_ATTR_ACCOUNT_SOFTLOCK_EXPIRE.clone(),
        // DL14
        SCHEMA_ATTR_PASSWORD_CHANGED_TIME.clone(),
        SCHEMA_ATTR_OAUTH2_REFRESH_TOKEN_EXPIRY.clone(),
        SCHEMA_ATTR_DOMAIN_ALLOW_ACCOUNT_RECOVERY.clone(),
        // DL15
        SCHEMA_ATTR_OAUTH2_ACCOUNT_UNIQUE_USER_SUB.clone(),
        SCHEMA_ATTR_OAUTH2_TOKEN_INTROSPECT_ENDPOINT.clone(),
        // DL_1_13
        SCHEMA_ATTR_OAUTH2_RFC9068_TOKENS.clone(),
        SCHEMA_ATTR_OAUTH2_ID_TOKEN_ALGORITHM.clone(),
        SCHEMA_ATTR_TAG.clone(),
        SCHEMA_ATTR_MAILBOX_ADDRESS.clone(),
        SCHEMA_ATTR_MAILBOX_ALIAS.clone(),
    ]
}

pub fn phase_2_schema_classes() -> Vec<SchemaClass> {
    vec![
        SCHEMA_CLASS_DYNGROUP.clone(),
        SCHEMA_CLASS_ORGPERSON.clone(),
        SCHEMA_CLASS_POSIXACCOUNT.clone(),
        SCHEMA_CLASS_POSIXGROUP.clone(),
        SCHEMA_CLASS_SYSTEM_CONFIG.clone(),
        // DL4
        SCHEMA_CLASS_OAUTH2_RS_PUBLIC_DL4.clone(),
        // DL5
        SCHEMA_CLASS_ACCOUNT_DL5.clone(),
        SCHEMA_CLASS_OAUTH2_RS_BASIC_DL5.clone(),
        // DL6
        SCHEMA_CLASS_GROUP_DL6.clone(),
        SCHEMA_CLASS_KEY_PROVIDER_DL6.clone(),
        SCHEMA_CLASS_KEY_PROVIDER_INTERNAL_DL6.clone(),
        SCHEMA_CLASS_KEY_OBJECT_DL6.clone(),
        SCHEMA_CLASS_KEY_OBJECT_JWT_ES256_DL6.clone(),
        SCHEMA_CLASS_KEY_OBJECT_JWE_A128GCM_DL6.clone(),
        SCHEMA_CLASS_KEY_OBJECT_INTERNAL_DL6.clone(),
        // DL7
        SCHEMA_CLASS_SERVICE_ACCOUNT_DL7.clone(),
        SCHEMA_CLASS_SYNC_ACCOUNT_DL7.clone(),
        SCHEMA_CLASS_CLIENT_CERTIFICATE_DL7.clone(),
        // DL8
        SCHEMA_CLASS_ACCOUNT_POLICY_DL8.clone(),
        SCHEMA_CLASS_PERSON_DL14.clone(),
        // DL9
        SCHEMA_CLASS_OAUTH2_RS_DL9.clone(),
        // DL10
        SCHEMA_CLASS_DOMAIN_INFO_DL10.clone(),
        SCHEMA_CLASS_KEY_OBJECT_JWT_RS256.clone(),
        // DL11
        SCHEMA_CLASS_APPLICATION.clone(),
        // DL12
        SCHEMA_CLASS_KEY_OBJECT_HKDF_S256.clone(),
        SCHEMA_CLASS_OUTBOUND_MESSAGE.clone(),
        SCHEMA_CLASS_OAUTH2_ACCOUNT.clone(),
        SCHEMA_CLASS_OAUTH2_CLIENT.clone(),
        SCHEMA_CLASS_FEATURE.clone(),
        SCHEMA_CLASS_MEMORIAL.clone(),
        // DL 13
        SCHEMA_CLASS_KEY_OBJECT_JWT_HS256_DL6.clone(),
        SCHEMA_CLASS_ASSERTION_NONCE.clone(),
        SCHEMA_CLASS_KEY_OBJECT_JWT_HS256_DL6.clone(),
        SCHEMA_CLASS_ASSERTION_NONCE.clone(),
        // DL_1_12
        SCHEMA_CLASS_ACCOUNT_SIGNUP_REQUEST.clone(),
        SCHEMA_CLASS_KEY_OBJECT_JWE_A256GCM.clone(),
    ]
}

pub fn phase_3_key_provider() -> Vec<EntryInitNew> {
    vec![e_key_provider_internal_dl6()]
}

pub fn phase_4_system_entries() -> Vec<EntryInitNew> {
    vec![
        e_system_info_v1(),
        e_domain_info_dl6(),
        e_system_config_v1(),
        e_uuid_domain_id_verification_key_v1(),
        e_hmac_name_history_feature(),
        e_account_signup_feature(),
    ]
}

pub fn phase_5_builtin_admin_entries() -> Result<Vec<EntryInitNew>, OperationError> {
    Ok(vec![
        BUILTIN_ACCOUNT_ADMIN.clone().into(),
        BUILTIN_ACCOUNT_IDM_ADMIN.clone().into(),
        BUILTIN_GROUP_SYSTEM_ADMINS_V1.clone().try_into()?,
        BUILTIN_GROUP_IDM_ADMINS_V1.clone().try_into()?,
        // We need to push anonymous *after* groups due to entry-managed-by
        BUILTIN_ACCOUNT_ANONYMOUS_DL6.clone().into(),
    ])
}

pub fn phase_6_builtin_non_admin_entries() -> Result<Vec<EntryInitNew>, OperationError> {
    Ok(vec![
        IDM_ALL_PERSONS.clone().try_into()?,
        IDM_ALL_ACCOUNTS.clone().try_into()?,
        BUILTIN_GROUP_DOMAIN_ADMINS.clone().try_into()?,
        BUILTIN_GROUP_SCHEMA_ADMINS.clone().try_into()?,
        BUILTIN_GROUP_ACCESS_CONTROL_ADMINS.clone().try_into()?,
        BUILTIN_GROUP_UNIX_ADMINS.clone().try_into()?,
        BUILTIN_GROUP_IDM_UNIX_AUTHENTICATION_READ_V1
            .clone()
            .try_into()?,
        BUILTIN_GROUP_RECYCLE_BIN_ADMINS.clone().try_into()?,
        BUILTIN_GROUP_SERVICE_DESK.clone().try_into()?,
        BUILTIN_GROUP_OAUTH2_ADMINS.clone().try_into()?,
        BUILTIN_GROUP_RADIUS_SERVICE_ADMINS.clone().try_into()?,
        BUILTIN_GROUP_ACCOUNT_POLICY_ADMINS.clone().try_into()?,
        BUILTIN_GROUP_PEOPLE_ADMINS.clone().try_into()?,
        BUILTIN_GROUP_PEOPLE_PII_READ.clone().try_into()?,
        BUILTIN_GROUP_PEOPLE_ON_BOARDING.clone().try_into()?,
        BUILTIN_GROUP_SERVICE_ACCOUNT_ADMINS.clone().try_into()?,
        BUILTIN_GROUP_MAIL_SERVICE_ADMINS_DL8.clone().try_into()?,
        IDM_GROUP_ADMINS_V1.clone().try_into()?,
        BUILTIN_IDM_RADIUS_SERVERS_V1.clone().try_into()?,
        BUILTIN_IDM_MAIL_SERVERS_DL8.clone().try_into()?,
        BUILTIN_GROUP_PEOPLE_SELF_NAME_WRITE_DL7
            .clone()
            .try_into()?,
        BUILTIN_GROUP_PEOPLE_SELF_DISPLAY_NAME_WRITE
            .clone()
            .try_into()?,
        IDM_PEOPLE_SELF_MAIL_WRITE_DL7.clone().try_into()?,
        BUILTIN_GROUP_CLIENT_CERTIFICATE_ADMINS_DL7
            .clone()
            .try_into()?,
        BUILTIN_GROUP_APPLICATION_ADMINS_DL8.clone().try_into()?,
        BUILTIN_GROUP_MESSAGE_ADMINS.clone().try_into()?,
        BUILTIN_GROUP_MESSAGE_SENDERS.clone().try_into()?,
        BUILTIN_GROUP_OAUTH2_CLIENT_ADMINS.clone().try_into()?,
        BUILTIN_GROUP_OAUTH2_ACCOUNT_ADMINS.clone().try_into()?,
        BUILTIN_GROUP_IDM_MTA_ADMINS.clone().try_into()?,
        // Write deps on read.clone().try_into()?, so write must be added first.
        // All members must exist before we write HP
        IDM_HIGH_PRIVILEGE_DL8.clone().try_into()?,
        // other things
        IDM_UI_ENABLE_EXPERIMENTAL_FEATURES.clone().try_into()?,
        IDM_ACCOUNT_MAIL_READ.clone().try_into()?,
    ])
}

pub fn phase_7_builtin_access_control_profiles() -> Vec<EntryInitNew> {
    vec![
        // Built in access controls.
        IDM_ACP_RECYCLE_BIN_SEARCH_V1.clone().into(),
        IDM_ACP_RECYCLE_BIN_REVIVE_V1.clone().into(),
        IDM_ACP_SCHEMA_WRITE_ATTRS_V1.clone().into(),
        IDM_ACP_SCHEMA_WRITE_CLASSES_V1.clone().into(),
        IDM_ACP_ACP_MANAGE_V1.clone().into(),
        IDM_ACP_GROUP_ENTRY_MANAGED_BY_MODIFY_V1.clone().into(),
        IDM_ACP_GROUP_ENTRY_MANAGER_V1.clone().into(),
        IDM_ACP_SYNC_ACCOUNT_MANAGE_V1.clone().into(),
        IDM_ACP_RADIUS_SERVERS_V1.clone().into(),
        IDM_ACP_RADIUS_SECRET_MANAGE_V1.clone().into(),
        IDM_ACP_PEOPLE_SELF_WRITE_MAIL_V1.clone().into(),
        IDM_ACP_ACCOUNT_SELF_WRITE_V1.clone().into(),
        IDM_ACP_ALL_ACCOUNTS_POSIX_READ_V1.clone().into(),
        IDM_ACP_SYSTEM_CONFIG_ACCOUNT_POLICY_MANAGE_V1
            .clone()
            .into(),
        IDM_ACP_GROUP_UNIX_MANAGE_V1.clone().into(),
        IDM_ACP_HP_GROUP_UNIX_MANAGE_V1.clone().into(),
        IDM_ACP_GROUP_READ_V1.clone().into(),
        IDM_ACP_ACCOUNT_UNIX_EXTEND_V1.clone().into(),
        IDM_ACP_PEOPLE_PII_READ_V1.clone().into(),
        IDM_ACP_PEOPLE_PII_MANAGE_V1.clone().into(),
        IDM_ACP_PEOPLE_READ_V1.clone().into(),
        IDM_ACP_PEOPLE_MANAGE_V1.clone().into(),
        IDM_ACP_PEOPLE_DELETE_V1.clone().into(),
        IDM_ACP_PEOPLE_CREDENTIAL_RESET_V1.clone().into(),
        IDM_ACP_HP_PEOPLE_CREDENTIAL_RESET_V1.clone().into(),
        IDM_ACP_SERVICE_ACCOUNT_CREATE_V1.clone().into(),
        IDM_ACP_SERVICE_ACCOUNT_DELETE_V1.clone().into(),
        IDM_ACP_SERVICE_ACCOUNT_ENTRY_MANAGER_V1.clone().into(),
        IDM_ACP_SERVICE_ACCOUNT_ENTRY_MANAGED_BY_MODIFY_V1
            .clone()
            .into(),
        IDM_ACP_HP_SERVICE_ACCOUNT_ENTRY_MANAGED_BY_MODIFY_V1
            .clone()
            .into(),
        IDM_ACP_SERVICE_ACCOUNT_MANAGE_V1.clone().into(),
        // DL4
        // DL5
        // DL6
        IDM_ACP_PEOPLE_CREATE_DL6.clone().into(),
        IDM_ACP_ACCOUNT_MAIL_READ_DL6.clone().into(),
        // DL7
        IDM_ACP_SELF_NAME_WRITE_DL7.clone().into(),
        IDM_ACP_HP_CLIENT_CERTIFICATE_MANAGER_DL7.clone().into(),
        // DL8
        IDM_ACP_SELF_READ_DL8.clone().into(),
        IDM_ACP_SELF_WRITE_DL8.clone().into(),
        IDM_ACP_APPLICATION_MANAGE_DL8.clone().into(),
        IDM_ACP_APPLICATION_ENTRY_MANAGER_DL8.clone().into(),
        IDM_ACP_MAIL_SERVERS_DL8.clone().into(),
        IDM_ACP_GROUP_ACCOUNT_POLICY_MANAGE_DL8.clone().into(),
        // DL9
        IDM_ACP_GROUP_MANAGE_DL9.clone().into(),
        IDM_ACP_DOMAIN_ADMIN_DL9.clone().into(),
        // DL10
        IDM_ACP_OAUTH2_MANAGE.clone().into(),
        // DL12
        IDM_ACP_MESSAGE_MANAGE.clone().into(),
        IDM_ACP_MESSAGE_SENDER.clone().into(),
        IDM_ACP_OAUTH2_CLIENT_ADMIN.clone().into(),
        IDM_ACP_OAUTH2_ACCOUNT_ENROL.clone().into(),
        // DL13
        IDM_ACP_OAUTH2_MANAGE_BASIC.clone().into(),
        // DL_1_12
        IDM_ACP_FEATURE_MANAGE.clone().into(),
        // DL_1_13
        IDM_ACP_MTA_ADMIN.clone().into(),
        IDM_ACP_SELF_DISPLAY_NAME_WRITE.clone().into(),
    ]
}

pub fn phase_8_delete_uuids() -> Vec<Uuid> {
    vec![UUID_SCHEMA_ATTR_EC_KEY_PRIVATE]
}
