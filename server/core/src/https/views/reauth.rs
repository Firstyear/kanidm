#![allow(clippy::result_large_err)]

use crate::https::{
    middleware::KOpId,
    views::{
        errors::HtmxError,
        login::{LoginDisplayCtx, Reauth, ReauthPurpose},
        Urls,
    },
    ServerState,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use kanidmd_lib::{
    idm::{authentication::ReauthRequest, server::DomainInfoRead},
    prelude::ClientAuthInfo,
};
use kanidmd_lib_bindings::session::AuthenticatedSessionMetadata;
use uuid::Uuid;

pub(crate) async fn render_reauth(
    state: ServerState,
    jar: CookieJar,
    domain_info: DomainInfoRead,
    client_auth_info: ClientAuthInfo,
    kopid: KOpId,
    reauth_purpose: ReauthPurpose,
    return_to: Urls,
) -> axum::response::Result<Response> {
    let session_md = client_auth_info
        .pre_validated_session_metadata()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    let display_ctx = LoginDisplayCtx {
        domain_info: domain_info.clone(),
        oauth2: None,
        reauth: Some(Reauth {
            username: session_md.spn.clone(),
            purpose: reauth_purpose,
        }),
        error: None,
    };

    Ok(super::login::view_reauth_get(
        state,
        client_auth_info,
        kopid,
        jar,
        return_to.as_ref(),
        display_ctx,
        ReauthRequest::GrantReadWrite,
    )
    .await)
}

#[derive(Template, WebTemplate)]
#[template(path = "reauth_readonly.html")]
struct ReauthReadonlyView {
    domain_info: DomainInfoRead,
    spn: String,
    operation_id: Uuid,
}

pub(crate) async fn render_readonly(
    domain_info: DomainInfoRead,
    session_md: &AuthenticatedSessionMetadata,
    kopid: KOpId,
) -> axum::response::Result<Response> {
    Ok(ReauthReadonlyView {
        domain_info,
        spn: session_md.spn.clone(),
        operation_id: kopid.eventid,
    }
    .into_response())
}
