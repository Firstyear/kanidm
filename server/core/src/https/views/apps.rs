#![allow(clippy::result_large_err)]

use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{Query, State},
    response::{IntoResponse, Response},
    Extension,
};
use axum_htmx::{HxPushUrl, HxTarget};
use serde::Deserialize;

use kanidm_proto::internal::{AppLink, UserAuthToken};

use super::{constants::Urls, navbar::NavbarCtx};
use crate::https::{
    extractors::{DomainInfo, VerifiedClientInformation},
    middleware::KOpId,
    views::errors::HtmxError,
    ServerState,
};

#[derive(Template, WebTemplate)]
#[template(path = "apps.html")]
struct AppsView {
    navbar_ctx: NavbarCtx,
    apps_partial: AppsPartialView,
}

#[derive(Template, WebTemplate)]
#[template(path = "apps_partial.html")]
struct AppsPartialView {
    apps: Vec<AppLink>,
    has_linked_apps: bool,
}

impl AppsPartialView {
    fn filtered(mut apps: Vec<AppLink>, query: &str) -> Self {
        let has_linked_apps = !apps.is_empty();
        let query = query.trim().to_lowercase();
        if !query.is_empty() {
            apps.retain(|AppLink::Oauth2 { display_name, .. }| {
                display_name.to_lowercase().contains(&query)
            });
        }
        Self {
            apps,
            has_linked_apps,
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct AppsQuery {
    #[serde(default)]
    q: String,
}

pub(crate) async fn view_apps_get(
    State(state): State<ServerState>,
    Query(query): Query<AppsQuery>,
    HxTarget(target): HxTarget,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
) -> axum::response::Result<Response> {
    // Because this is the route where the login page can land, we need to actually alter
    // our response as a result. If the user comes here directly we need to render the full
    // page, otherwise we need to render the partial.
    let app_links = state
        .qe_r_ref
        .handle_list_applinks(client_auth_info.clone(), kopid.eventid)
        .await
        .map_err(|old| HtmxError::new(&kopid, old, domain_info.clone()))?;
    let uat: &UserAuthToken = client_auth_info
        .pre_validated_uat()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    let apps_partial = AppsPartialView::filtered(app_links, &query.q);
    if target.as_deref() == Some("app-results") {
        return Ok(apps_partial.into_response());
    }

    println!("{:?}", uat.ui_hints);
    Ok({
        let mut navbar_ctx = NavbarCtx::new(domain_info, &uat.ui_hints);
        navbar_ctx.app_search_query = apps_partial.has_linked_apps.then_some(query.q);
        let apps_view = AppsView {
            navbar_ctx,
            apps_partial,
        };
        (HxPushUrl(Urls::Apps.to_string()), apps_view).into_response()
    })
}
