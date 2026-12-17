#![allow(clippy::result_large_err)]

use crate::https::{
    errors::WebError,
    extractors::{DomainInfo, VerifiedClientInformation},
    middleware::KOpId,
    views::{errors::HtmxError, navbar::NavbarCtx, ErrorToastPartial, Urls},
    ServerState,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{Form, Path, State},
    response::{IntoResponse, Response},
    Extension,
};
use axum_htmx::{HxPushUrl, HxRequest};
use kanidm_proto::{
    attribute::Attribute,
    internal::{OperationError, SchemaError},
    scim_v1::{
        client::ScimEntryPostGeneric,
        server::{ScimEffectiveAccess, ScimEntryKanidm, ScimListResponse, ScimPerson},
        JsonValue, ScimEntryGetQuery, ScimFilter,
    },
};
use kanidmd_lib::{constants::EntryClass, idm::authentication::ClientAuthInfo};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

pub const PERSON_ATTRIBUTES: [Attribute; 9] = [
    Attribute::Uuid,
    Attribute::Description,
    Attribute::Name,
    Attribute::DisplayName,
    Attribute::Spn,
    Attribute::Mail,
    Attribute::Class,
    Attribute::EntryManagedBy,
    Attribute::DirectMemberOf,
];

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_panel_template.html")]
pub(crate) struct PersonsView {
    navbar_ctx: NavbarCtx,
    partial: PersonsPartialView,
    title: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_persons_partial.html")]
struct PersonsPartialView {
    persons: Vec<(ScimPerson, ScimEffectiveAccess)>,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_panel_template.html")]
struct PersonView {
    partial: PersonViewPartial,
    navbar_ctx: NavbarCtx,
    title: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_person_view_partial.html")]
struct PersonViewPartial {
    person: ScimPerson,
    scim_effective_access: ScimEffectiveAccess,
}

pub(crate) async fn view_person_view_get(
    State(state): State<ServerState>,
    HxRequest(is_htmx): HxRequest,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
    DomainInfo(domain_info): DomainInfo,
) -> axum::response::Result<Response> {
    let (person, scim_effective_access) =
        get_person_info(uuid, state, &kopid, client_auth_info.clone()).await?;
    let person_partial = PersonViewPartial {
        person: person.clone(),
        scim_effective_access,
    };
    let session_md = client_auth_info
        .pre_validated_session_metadata()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let push_url = HxPushUrl(format!("/ui/admin/person/{uuid}/view"));
    Ok(if is_htmx {
        (push_url, person_partial).into_response()
    } else {
        (
            push_url,
            PersonView {
                partial: person_partial,
                navbar_ctx: NavbarCtx::new(domain_info, &session_md.ui_hints),
                title: format!("Person - {}", person.spn),
            },
        )
            .into_response()
    })
}

// TODO: The following variant of PersonEntryResponse includes a toast. But for some reason it
// doesn't work yet.
//#[derive(Template, WebTemplate)]
//#[template(
//    ext = "html",
//    source = "\
//(% include \"admin/admin_person_entry_partial.html\" %)\
//(% include \"admin/saved_toast.html\" %)\
//"
//)]
//struct PersonEntryResponse {
//    person_uuid: Uuid,
//    person_name: String,
//}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_person_entry_partial.html")]
struct PersonEntryResponse {
    person_uuid: Uuid,
    person_name: String,
    person_dname: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct AddPersonForm {
    name: String,
    display_name: String,
}

pub(crate) async fn create_person(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Form(query): Form<AddPersonForm>,
) -> axum::response::Result<Response> {
    let name = query.name.to_string();
    let display_name = query.display_name.to_string();

    let entry = ScimEntryPostGeneric {
        attrs: BTreeMap::from([
            (Attribute::Name, JsonValue::String(name.clone())),
            (
                Attribute::DisplayName,
                JsonValue::String(display_name.clone()),
            ),
        ]),
    };

    let creation_result = state
        .qe_w_ref
        .scim_entry_create(
            client_auth_info.clone(),
            kopid.eventid,
            &[EntryClass::Person, EntryClass::Account],
            entry,
        )
        .await;

    info!("Attempting to create user '{name}'");

    match creation_result {
        Ok(scim_entry) => {
            info!("Creation of user '{name}' successful.");

            let uuid = scim_entry.header.id;

            Ok((PersonEntryResponse {
                person_uuid: uuid,
                person_name: name,
                person_dname: display_name,
            })
            .into_response())
        }

        Err(OperationError::AttributeUniqueness(attributes)) => {
            if attributes.contains(&Attribute::Name) {
                Ok((ErrorToastPartial {
                    err_code: OperationError::UI0005PersonAlreadyExists,
                    operation_id: kopid.eventid,
                })
                .into_response())
            } else if attributes.contains(&Attribute::Mail) {
                Ok((ErrorToastPartial {
                    err_code: OperationError::UI0007DuplicateEmail,
                    operation_id: kopid.eventid,
                })
                .into_response())
            } else {
                Err(HtmxError::new(
                    &kopid,
                    OperationError::AttributeUniqueness(attributes),
                    domain_info.clone(),
                )
                .into())
            }
        }
        Err(OperationError::SchemaViolation(schemaerror)) => {
            if let SchemaError::InvalidAttributeSyntax(ref details) = schemaerror {
                if details == "displayname" {
                    return Ok((ErrorToastPartial {
                        err_code: OperationError::UI0006MissingDisplayName,
                        operation_id: kopid.eventid,
                    })
                    .into_response());
                }
                if details == "name" {
                    return Ok((ErrorToastPartial {
                        err_code: OperationError::UI0008InvalidUserName,
                        operation_id: kopid.eventid,
                    })
                    .into_response());
                }
            }
            Err(HtmxError::new(
                &kopid,
                OperationError::SchemaViolation(schemaerror),
                domain_info.clone(),
            )
            .into())
        }
        Err(error) => Err(HtmxError::new(&kopid, error, domain_info.clone()).into()),
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/saved_toast.html")]
struct SavedToast {}

// TODO: Is rehook_string_list_removers from server/core/static/external/forms.js relevant?
pub(crate) async fn remove_person(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    Path(person_id): Path<String>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> axum::response::Result<Response> {
    let _operation_result = state
        .qe_w_ref
        .scim_entry_id_delete(
            client_auth_info.clone(),
            kopid.eventid,
            person_id,
            EntryClass::Person,
        )
        .await;
    Ok((SavedToast {}).into_response())
}

pub(crate) async fn view_persons_get(
    State(state): State<ServerState>,
    HxRequest(is_htmx): HxRequest,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> axum::response::Result<Response> {
    let persons = get_persons_info(state, &kopid, client_auth_info.clone()).await?;
    let persons_partial = PersonsPartialView { persons };
    let session_md = client_auth_info
        .pre_validated_session_metadata()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let push_url = HxPushUrl("/ui/admin/persons".to_string());
    Ok(if is_htmx {
        (push_url, persons_partial).into_response()
    } else {
        (
            push_url,
            PersonsView {
                navbar_ctx: NavbarCtx::new(domain_info, &session_md.ui_hints),
                partial: persons_partial,
                title: "Persons".to_string(),
            },
        )
            .into_response()
    })
}

pub async fn get_person_info(
    uuid: Uuid,
    state: ServerState,
    kopid: &KOpId,
    client_auth_info: ClientAuthInfo,
) -> Result<(ScimPerson, ScimEffectiveAccess), WebError> {
    let scim_entry: ScimEntryKanidm = state
        .qe_r_ref
        .scim_entry_id_get(
            client_auth_info.clone(),
            kopid.eventid,
            uuid.to_string(),
            EntryClass::Person,
            ScimEntryGetQuery {
                attributes: Some(Vec::from(PERSON_ATTRIBUTES)),
                ext_access_check: true,
                ..Default::default()
            },
        )
        .await?;

    if let Some(personinfo_info) = scimentry_into_personinfo(scim_entry) {
        Ok(personinfo_info)
    } else {
        Err(WebError::from(OperationError::InvalidState))
    }
}

async fn get_persons_info(
    state: ServerState,
    kopid: &KOpId,
    client_auth_info: ClientAuthInfo,
) -> Result<Vec<(ScimPerson, ScimEffectiveAccess)>, WebError> {
    let filter = ScimFilter::Equal(Attribute::Class.into(), EntryClass::Person.into());

    let base: ScimListResponse = state
        .qe_r_ref
        .scim_entry_search(
            client_auth_info.clone(),
            kopid.eventid,
            filter,
            ScimEntryGetQuery {
                attributes: Some(Vec::from(PERSON_ATTRIBUTES)),
                ext_access_check: true,
                sort_by: Some(Attribute::Name),
                ..Default::default()
            },
        )
        .await?;

    let persons: Vec<_> = base
        .resources
        .into_iter()
        // TODO: Filtering away unsuccessful entries may not be desired.
        .filter_map(scimentry_into_personinfo)
        .collect();

    Ok(persons)
}

fn scimentry_into_personinfo(
    scim_entry: ScimEntryKanidm,
) -> Option<(ScimPerson, ScimEffectiveAccess)> {
    let scim_effective_access = scim_entry.ext_access_check.clone()?; // TODO: This should be an error msg.
    let person = ScimPerson::try_from(scim_entry).ok()?;

    Some((person, scim_effective_access))
}
