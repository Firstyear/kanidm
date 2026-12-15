#[derive(Clone, Debug)]
pub enum SyncError {
    ClientConfig,
    TlsInvalidOptions,
    TlsInvalidCertificate,
    TlsInvalidCaStore,
    LdapConn,
    LdapAuth,
    LdapSyncrepl,
    LdapStateInvalid,
    SyncStatus,
    SyncUpdate,
    Preprocess,
}
