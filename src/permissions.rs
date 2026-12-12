//! Granting and querying permissions (the most common cases).
//!
//! Typical uses:
//! * a company owner grants an employee or an accountant (person, by PESEL/NIP)
//!   the right to send or read invoices: [`KsefClient::grant_person_permissions`];
//! * a company grants an accounting office (entity, by NIP) invoice permissions:
//!   [`KsefClient::grant_entity_permissions`].
//!
//! Grants and revocations are asynchronous; check them with
//! [`KsefClient::wait_for_permission_operation`].

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::client::{KsefClient, PollingOptions, path_segment};
use crate::model::StatusInfo;
use crate::{Error, Result};

/// Permission that can be granted to a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum PersonPermission {
    CredentialsManage,
    CredentialsRead,
    InvoiceWrite,
    InvoiceRead,
    Introspection,
    SubunitManage,
    EnforcementOperations,
    CollectiveIdentifierManage,
    /// Value added to the API later.
    #[serde(other)]
    Unknown,
}

/// How a person is identified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value")]
#[non_exhaustive]
pub enum PersonIdentifier {
    /// NIP of a sole trader.
    Nip(String),
    /// PESEL.
    Pesel(String),
    /// SHA-256 fingerprint of the person's certificate.
    Fingerprint(String),
}

/// Personal data of the person receiving permissions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersonName {
    /// First name (max 30).
    pub first_name: String,
    /// Last name (max 81).
    pub last_name: String,
}

/// Request for [`KsefClient::grant_person_permissions`] (person identified by NIP or PESEL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonPermissionsGrant {
    /// The person.
    pub subject: PersonIdentifier,
    /// Their name.
    pub name: PersonName,
    /// Permissions to grant.
    pub permissions: Vec<PersonPermission>,
    /// Description (max 256).
    pub description: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PersonGrantBody<'a> {
    subject_identifier: &'a PersonIdentifier,
    permissions: &'a [PersonPermission],
    description: &'a str,
    subject_details: PersonSubjectDetails<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PersonSubjectDetails<'a> {
    subject_details_type: &'static str,
    person_by_id: &'a PersonName,
}

/// Permission that can be granted to an entity (e.g. an accounting office).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum EntityPermissionType {
    /// Send invoices.
    InvoiceWrite,
    /// Read invoices.
    InvoiceRead,
    /// Manage collective identifiers.
    CollectiveIdentifierManage,
}

/// One entity permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntityPermission {
    /// Permission.
    #[serde(rename = "type")]
    pub permission_type: EntityPermissionType,
    /// The entity may delegate it to its own employees.
    pub can_delegate: bool,
}

/// Request for [`KsefClient::grant_entity_permissions`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityPermissionsGrant {
    /// NIP of the entity.
    pub nip: String,
    /// Full name of the entity (max 90).
    pub full_name: String,
    /// Permissions.
    pub permissions: Vec<EntityPermission>,
    /// Description (max 256).
    pub description: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EntityGrantBody<'a> {
    subject_identifier: EntityId<'a>,
    permissions: &'a [EntityPermission],
    description: &'a str,
    subject_details: EntityDetails<'a>,
}

#[derive(Serialize)]
struct EntityId<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    value: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EntityDetails<'a> {
    full_name: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OperationResponse {
    reference_number: String,
}

#[derive(Deserialize)]
struct OperationStatus {
    status: StatusInfo,
}

/// Filters for [`KsefClient::query_personal_permissions`].
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PersonalPermissionsQuery {
    /// Only permissions in this context (`{"type":"Nip","value":"..."}`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_identifier: Option<serde_json::Value>,
    /// Only these permission types.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub permission_types: Vec<String>,
    /// `"Active"` or `"Inactive"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_state: Option<String>,
}

/// One of your own permissions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PersonalPermission {
    /// Permission id (use it to revoke).
    pub id: String,
    /// Context.
    #[serde(default)]
    pub context_identifier: Option<serde_json::Value>,
    /// Scope, e.g. `InvoiceWrite`.
    pub permission_scope: String,
    /// Description.
    pub description: String,
    /// `Active`/`Inactive`.
    pub permission_state: String,
    /// Since when.
    pub start_date: Timestamp,
    /// Can be delegated.
    pub can_delegate: bool,
}

/// Result of [`KsefClient::query_personal_permissions`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PersonalPermissionsPage {
    /// Permissions.
    pub permissions: Vec<PersonalPermission>,
    /// Owner scopes (from ZAW-FA or NIP/PESEL binding).
    #[serde(default)]
    pub owner_permissions: Vec<String>,
    /// More pages are available.
    pub has_more: bool,
}

impl KsefClient {
    /// `POST /permissions/persons/grants`: grants permissions to a person
    /// identified by NIP or PESEL. Returns the operation reference number.
    pub async fn grant_person_permissions(&self, grant: &PersonPermissionsGrant) -> Result<String> {
        if grant.permissions.is_empty() {
            return Err(Error::InvalidInput("at least one permission is required".into()));
        }
        if matches!(grant.subject, PersonIdentifier::Fingerprint(_)) {
            return Err(Error::InvalidInput(
                "grants by certificate fingerprint are not supported by this helper".into(),
            ));
        }
        let body = PersonGrantBody {
            subject_identifier: &grant.subject,
            permissions: &grant.permissions,
            description: &grant.description,
            subject_details: PersonSubjectDetails {
                subject_details_type: "PersonByIdentifier",
                person_by_id: &grant.name,
            },
        };
        let resp: OperationResponse = self.send_json(self.post("/permissions/persons/grants").json(&body)?).await?;
        Ok(resp.reference_number)
    }

    /// `POST /permissions/entities/grants`: grants invoice permissions to an
    /// entity (e.g. an accounting office) by NIP. Returns the operation reference.
    pub async fn grant_entity_permissions(&self, grant: &EntityPermissionsGrant) -> Result<String> {
        if grant.permissions.is_empty() {
            return Err(Error::InvalidInput("at least one permission is required".into()));
        }
        let body = EntityGrantBody {
            subject_identifier: EntityId { kind: "Nip", value: &grant.nip },
            permissions: &grant.permissions,
            description: &grant.description,
            subject_details: EntityDetails { full_name: &grant.full_name },
        };
        let resp: OperationResponse = self.send_json(self.post("/permissions/entities/grants").json(&body)?).await?;
        Ok(resp.reference_number)
    }

    /// `DELETE /permissions/common/grants/{permissionId}`: revokes a permission.
    /// Returns the operation reference number.
    pub async fn revoke_permission(&self, permission_id: &str) -> Result<String> {
        let path = format!("/permissions/common/grants/{}", path_segment(permission_id));
        let resp: OperationResponse = self.send_json(self.delete(&path)).await?;
        Ok(resp.reference_number)
    }

    /// `GET /permissions/operations/{referenceNumber}`: status of a grant/revoke operation.
    pub async fn permission_operation_status(&self, reference_number: &str) -> Result<StatusInfo> {
        let path = format!("/permissions/operations/{}", path_segment(reference_number));
        let resp: OperationStatus = self.send_json(self.get(&path)).await?;
        Ok(resp.status)
    }

    /// Waits until a grant/revoke operation completes.
    pub async fn wait_for_permission_operation(
        &self,
        reference_number: &str,
        options: Option<PollingOptions>,
    ) -> Result<StatusInfo> {
        self.poll_status("permission operation", options, || self.permission_operation_status(reference_number), |s| s)
            .await
    }

    /// `POST /permissions/query/personal/grants`: your own permissions.
    pub async fn query_personal_permissions(
        &self,
        query: &PersonalPermissionsQuery,
        page_offset: Option<u32>,
        page_size: Option<u32>,
    ) -> Result<PersonalPermissionsPage> {
        let req = self
            .post("/permissions/query/personal/grants")
            .query_opt("pageOffset", page_offset)
            .query_opt("pageSize", page_size)
            .json(query)?;
        self.send_json(req).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn person_grant_body() {
        let g = PersonPermissionsGrant {
            subject: PersonIdentifier::Pesel("90010112345".into()),
            name: PersonName { first_name: "Anna".into(), last_name: "Nowak".into() },
            permissions: vec![PersonPermission::InvoiceRead],
            description: "Księgowa".into(),
        };
        let body = PersonGrantBody {
            subject_identifier: &g.subject,
            permissions: &g.permissions,
            description: &g.description,
            subject_details: PersonSubjectDetails { subject_details_type: "PersonByIdentifier", person_by_id: &g.name },
        };
        assert_eq!(
            serde_json::to_value(&body).unwrap(),
            serde_json::json!({
                "subjectIdentifier": {"type":"Pesel","value":"90010112345"},
                "permissions": ["InvoiceRead"],
                "description": "Księgowa",
                "subjectDetails": {"subjectDetailsType":"PersonByIdentifier","personById":{"firstName":"Anna","lastName":"Nowak"}}
            })
        );
    }

    #[test]
    fn entity_grant_body() {
        let perms = [EntityPermission { permission_type: EntityPermissionType::InvoiceRead, can_delegate: true }];
        let body = EntityGrantBody {
            subject_identifier: EntityId { kind: "Nip", value: "5265877635" },
            permissions: &perms,
            description: "Biuro rachunkowe",
            subject_details: EntityDetails { full_name: "Biuro Sp. z o.o." },
        };
        assert_eq!(
            serde_json::to_value(&body).unwrap(),
            serde_json::json!({
                "subjectIdentifier": {"type":"Nip","value":"5265877635"},
                "permissions": [{"type":"InvoiceRead","canDelegate":true}],
                "description": "Biuro rachunkowe",
                "subjectDetails": {"fullName":"Biuro Sp. z o.o."}
            })
        );
    }
}
