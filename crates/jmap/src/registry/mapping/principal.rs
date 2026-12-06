/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::mapping::{ObjectResponse, ValidationResult};
use common::{
    Server,
    auth::{AccessToken, Permissions, PermissionsGroup, permissions::BuildPermissions},
};
use directory::core::secret::{hash_secret, is_password_hash};
use groupware::{cache::GroupwareCache, calendar::Calendar};
use jmap_proto::error::set::{SetError, SetErrorType};
use registry::{schema::structs::TaskStatus, types::datetime::UTCDateTime};
use registry::{
    schema::{
        enums::{AccountType, Permission},
        prelude::{MASKED_PASSWORD, ObjectType, Property},
        structs::{
            Account, Credential, GroupAccount, Permissions as AccountPermissions, Role, Roles,
            Task, TaskDestroyAccount, UserRoles,
        },
    },
    types::EnumImpl,
};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder, RegistryClass, ValueClass, now},
};
use trc::AddContext;
use types::{
    acl::{Acl, AclGrant},
    collection::Collection,
    id::Id,
};
use utils::map::bitmap::Bitmap;

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use registry::schema::{enums::TenantStorageQuota, prelude::ObjectInner};
// SPDX-SnippetEnd

#[derive(Clone, Copy)]
pub enum AccountUpdate<'x> {
    Update(&'x Account),
    Create(&'x str),
}

pub async fn validate_account(
    server: &Server,
    access_token: &AccessToken,
    mut account: &mut Account,
    old_account: AccountUpdate<'_>,
) -> ValidationResult {
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    if server.core.is_enterprise_edition()
        && matches!(old_account, AccountUpdate::Create(_))
        && !server.can_create_account().await?
    {
        return Ok(Err(SetError::forbidden().with_description(format!(
            "Enterprise licensed account limit reached: {} accounts licensed.",
            server.licensed_accounts()
        ))));
    }
    // SPDX-SnippetEnd

    let is_external_directory = if let Account::User(account) = account {
        server
            .domain_by_id(account.domain_id.document_id())
            .await?
            .and_then(|domain| server.get_directory_for_cached_domain(&domain))
            .is_some()
    } else {
        false
    };
    let recover_account_id = if server.registry().is_recovery_mode()
        && let AccountUpdate::Create(client_id) = old_account
        && let Some(account_id) = client_id
            .strip_prefix("restore-")
            .and_then(|id| id.parse::<u32>().ok())
    {
        Some(account_id)
    } else {
        None
    };

    // Switching a user's login off or back on (see `is_login_switch`) doesn't
    // require holding every permission of the account, neither before nor
    // after the change: it can only take the right to log in away or give
    // back the account's default permissions.
    let login_switch = matches!(old_account, AccountUpdate::Update(old_account) if is_login_switch(account, old_account));

    // Changing only group memberships or quotas doesn't require holding every
    // permission of the account being updated (see `is_directory_update`).
    if let AccountUpdate::Update(old_account) = old_account
        && !login_switch
        && !is_directory_update(account, old_account)
        && let Err(err) = validate_account_access(server, access_token, old_account).await?
    {
        return Ok(Err(err));
    }

    if let Account::Resource(resource) = account
        && resource.delegate_ids.len() > server.core.groupware.max_shares_per_item
    {
        return Ok(Err(SetError::invalid_properties()
            .with_property(Property::DelegateIds)
            .with_description(format!(
                "A resource can have at most {} delegates.",
                server.core.groupware.max_shares_per_item
            ))));
    }

    let validate_permissions = match (&mut account, old_account) {
        (Account::User(account), AccountUpdate::Update(Account::User(old_account))) => {
            // Validate credentials
            let has_password = account.credentials.values().any(|credential| {
                matches!(credential, Credential::Password(credential) if credential.credential_id.is_valid())
            });
            let mut max_credential_id = 0;
            let mut has_new_credentials = false;
            for credential in account.credentials.values_mut() {
                let credential_id = credential.credential_id();

                if credential_id.is_valid() && credential_id.id() > max_credential_id {
                    max_credential_id = credential_id.id();
                }

                if let Some(old_credential) = old_account
                    .credentials
                    .values()
                    .find(|c| c.credential_id() == credential_id)
                {
                    if credential != old_credential {
                        match (credential, old_credential) {
                            (
                                Credential::Password(credential),
                                Credential::Password(old_credential),
                            ) => {
                                if is_external_directory {
                                    return Ok(Err(SetError::forbidden().with_description(
                                        "Cannot change credentials for accounts in an external directory.",
                                    )));
                                }

                                // Reset the original password if the client accidentally sent the masked password
                                if credential.secret == MASKED_PASSWORD {
                                    credential.secret = old_credential.secret.clone();
                                }
                                if credential
                                    .otp_url
                                    .as_ref()
                                    .is_some_and(|otp_url| otp_url == MASKED_PASSWORD)
                                {
                                    credential.otp_url = old_credential.otp_url.clone();
                                }

                                if credential.secret != old_credential.secret {
                                    if credential.expires_at == old_credential.expires_at
                                        && credential
                                            .expires_at
                                            .is_some_and(|exp| exp.timestamp() <= now() as i64)
                                        && let Some(expires_at) =
                                            server.core.network.security.password_default_expiration
                                    {
                                        credential.expires_at = Some(UTCDateTime::from_timestamp(
                                            (now() + expires_at) as i64,
                                        ));
                                    }

                                    if !(matches!(
                                        credential.secret.as_bytes().first(),
                                        Some(&b'$' | &b'{')
                                    ) && is_password_hash(&credential.secret))
                                    {
                                        if let Err(err) =
                                            server.is_secure_password(&credential.secret, &[])
                                        {
                                            return Ok(Err(SetError::invalid_properties()
                                                .with_property(Property::Secret)
                                                .with_description(err)));
                                        }

                                        credential.secret = hash_secret(
                                            &server.inner.data.password_verifier,
                                            server.core.network.security.password_hash_algorithm,
                                            std::mem::take(&mut credential.secret).into_bytes(),
                                        )
                                        .await
                                        .caused_by(trc::location!())?;
                                    }
                                }
                            }
                            (
                                Credential::AppPassword(credential),
                                Credential::AppPassword(old_credential),
                            )
                            | (
                                Credential::ApiKey(credential),
                                Credential::ApiKey(old_credential),
                            ) => {
                                // Reset the original password if the client accidentally sent the masked password
                                if credential.secret == MASKED_PASSWORD {
                                    credential.secret = old_credential.secret.clone();
                                }

                                if credential.secret != old_credential.secret {
                                    return Ok(Err(SetError::forbidden().with_description(
                                        "Cannot change app password or API credentials through this method.",
                                    )));
                                }
                            }
                            (
                                Credential::Passkey(credential),
                                Credential::Passkey(old_credential),
                            ) => {
                                if credential.key_id != old_credential.key_id
                                    || credential.public_key != old_credential.public_key
                                    || credential.algorithm != old_credential.algorithm
                                    || credential.created_at != old_credential.created_at
                                {
                                    return Ok(Err(SetError::forbidden().with_description(
                                        "Only the name of a passkey can be changed.",
                                    )));
                                }
                            }
                            _ => {
                                return Ok(Err(SetError::invalid_properties()
                                    .with_property(Property::Credentials)
                                    .with_description("Credential type cannot be changed.")));
                            }
                        }
                    }
                } else if let Err(err) = validate_credential_creation(
                    server,
                    credential,
                    is_external_directory,
                    has_password,
                )
                .await?
                {
                    return Ok(Err(err));
                } else {
                    has_new_credentials = true;
                }
            }

            if has_new_credentials {
                for credential in account.credentials.values_mut() {
                    if !credential.credential_id().is_valid() {
                        max_credential_id += 1;
                        credential.set_credential_id(Id::from(max_credential_id));
                    }
                }
            }

            account.permissions != old_account.permissions || account.roles != old_account.roles
        }
        (Account::Group(account), AccountUpdate::Update(Account::Group(old_account))) => {
            account.permissions != old_account.permissions || account.roles != old_account.roles
        }
        (Account::Resource(account), AccountUpdate::Update(Account::Resource(old_account))) => {
            account.permissions != old_account.permissions || account.roles != old_account.roles
        }
        (Account::User(account), AccountUpdate::Create(_)) => {
            // Validate credentials
            for (index, credential) in account.credentials.values_mut().enumerate() {
                if let Err(err) = validate_credential_creation(
                    server,
                    credential,
                    is_external_directory,
                    index > 0,
                )
                .await?
                {
                    return Ok(Err(err));
                }
                credential.set_credential_id(Id::from(index as u64));
            }

            true
        }
        // A group created with the defaults (inherited permissions, default
        // roles, no aliases, no tenant or external ID) gets nothing that every
        // other such group doesn't have (see `is_plain_group`).
        (Account::Group(account), AccountUpdate::Create(_)) => !is_plain_group(account),
        (Account::Resource(_), AccountUpdate::Create(_)) => true,
        (_, AccountUpdate::Update(_)) => {
            return Ok(Err(SetError::invalid_properties()
                .with_property(Property::Type)
                .with_description(
                    "Cannot change the type of an existing account.",
                )));
        }
    };

    let mut result = if validate_permissions && !login_switch {
        Ok(server
            .can_set_permissions(access_token, account)
            .await?
            .map(|_| ObjectResponse::default())
            .map_err(build_set_error))
    } else {
        Ok(Ok(ObjectResponse::default()))
    };

    if let Some(account_id) = recover_account_id
        && let Ok(Ok(result)) = &mut result
    {
        restore_account_id(server, account_id).await?;
        result.id = Some(account_id.into());
    }

    result
}

pub async fn validate_account_access(
    server: &Server,
    access_token: &AccessToken,
    account: &Account,
) -> trc::Result<Result<(), SetError<Property>>> {
    server
        .can_set_permissions(access_token, account)
        .await
        .map(|result| result.map_err(build_set_error))
}

/// Whether an update changes nothing but the group memberships or quotas of a
/// user, or the quotas of a group. Such an update can't change the account's
/// permissions or roles: group IDs must name existing groups, and membership
/// gives access to the groups' data and to whatever is shared with the groups,
/// not to their permissions or roles. Any other change, to aliases (logins
/// through an external directory resolve addresses by alias), credentials,
/// roles, permissions, name, domain or anything else, still requires the caller
/// to hold every permission of the account.
pub fn is_directory_update(account: &Account, old_account: &Account) -> bool {
    match (account, old_account) {
        (Account::User(account), Account::User(old_account)) => {
            let mut account = account.clone();
            account.member_group_ids = old_account.member_group_ids.clone();
            account.quotas = old_account.quotas.clone();
            account == *old_account
        }
        (Account::Group(account), Account::Group(old_account)) => {
            let mut account = account.clone();
            account.quotas = old_account.quotas.clone();
            account == *old_account
        }
        _ => false,
    }
}

/// Whether an update of a user changes nothing but its permissions, and only
/// between the default ("Inherit") and exactly "Merge" with the one disabled
/// permission `authenticate` (no enabled permissions): switching the login off
/// (suspend) or back on (resume). Switching off only removes a right; switching
/// on can only restore the default permissions, never add any, so the caller
/// doesn't need to hold the account's permissions. Any other permissions (a
/// custom Merge or Replace), any other change in the same update, groups and
/// resources still require them.
pub fn is_login_switch(account: &Account, old_account: &Account) -> bool {
    let (Account::User(account), Account::User(old_account)) = (account, old_account) else {
        return false;
    };
    // Only plain users: suspending an administrator (or a custom role) still
    // needs the full check, so a narrow caller can't lock the admins out.
    if !matches!(old_account.roles, UserRoles::User) {
        return false;
    }
    let is_off = |p: &AccountPermissions| {
        matches!(p, AccountPermissions::Merge(list)
            if list.enabled_permissions.is_empty()
                && list.disabled_permissions.len() == 1
                && list.disabled_permissions.contains(&Permission::Authenticate))
    };
    let is_on = |p: &AccountPermissions| matches!(p, AccountPermissions::Inherit);
    let switch = (is_on(&old_account.permissions) && is_off(&account.permissions))
        || (is_off(&old_account.permissions) && is_on(&account.permissions));
    let mut rest = account.clone();
    rest.permissions = old_account.permissions.clone();
    switch && rest == *old_account
}

/// Whether a new group has the default permissions and roles, no aliases and,
/// in the enterprise edition, no tenant and no external ID. Creating such a
/// group doesn't require holding the permissions of the default group roles:
/// a group has no credentials and can't log in (a login through an external
/// directory that resolves to a group is refused), and membership gives the
/// group's data and whatever is shared with it, not its permissions or roles.
/// Its name, domain, description, quotas, locale and time zone are free.
pub fn is_plain_group(group: &GroupAccount) -> bool {
    #[cfg(feature = "enterprise")]
    if group.member_tenant_id.is_some() || group.external_id.is_some() {
        return false;
    }

    matches!(group.permissions, AccountPermissions::Inherit)
        && matches!(group.roles, Roles::Default)
        && group.aliases.is_empty()
}

async fn validate_credential_creation(
    server: &Server,
    credential: &mut Credential,
    is_external_directory: bool,
    has_password: bool,
) -> trc::Result<Result<(), SetError<Property>>> {
    match credential {
        Credential::Password(credential) => {
            if is_external_directory {
                return Ok(Err(SetError::forbidden().with_description(
                    "Cannot set credentials for accounts in an external directory.",
                )));
            } else if has_password {
                return Ok(Err(SetError::invalid_properties()
                    .with_property(Property::Credentials)
                    .with_description("Only one password credential is allowed.")));
            }

            if credential.expires_at.is_none()
                && let Some(expires_at) = server.core.network.security.password_default_expiration
            {
                credential.expires_at =
                    Some(UTCDateTime::from_timestamp((now() + expires_at) as i64));
            }

            if matches!(credential.secret.as_bytes().first(), Some(&b'$' | &b'{'))
                && is_password_hash(&credential.secret)
            {
                Ok(Ok(()))
            } else if let Err(err) = server.is_secure_password(&credential.secret, &[]) {
                Ok(Err(SetError::invalid_properties()
                    .with_property(Property::Secret)
                    .with_description(err)))
            } else {
                credential.secret = hash_secret(
                    &server.inner.data.password_verifier,
                    server.core.network.security.password_hash_algorithm,
                    std::mem::take(&mut credential.secret).into_bytes(),
                )
                .await
                .caused_by(trc::location!())?;
                Ok(Ok(()))
            }
        }
        Credential::AppPassword(_) | Credential::ApiKey(_) => {
            Ok(Err(SetError::invalid_properties()
                .with_property(Property::Credentials)
                .with_description(
                    "Secondary credentials cannot be set directly.",
                )))
        }
        Credential::Passkey(_) => Ok(Err(SetError::invalid_properties()
            .with_property(Property::Credentials)
            .with_description("Passkeys can only be registered by the account owner."))),
    }
}

#[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
pub(crate) async fn validate_role(
    server: &Server,
    access_token: &AccessToken,
    role: &mut Role,
    old_role: Option<&Role>,
) -> ValidationResult {
    if old_role.is_none_or(|old_role| {
        old_role.enabled_permissions != role.enabled_permissions
            || old_role.disabled_permissions != role.disabled_permissions
            || old_role.role_ids != role.role_ids
    }) {
        let permissions = match server
            .add_role_permissions(
                PermissionsGroup {
                    enabled: Permissions::from_permission(role.enabled_permissions.as_slice()),
                    disabled: Permissions::from_permission(role.disabled_permissions.as_slice()),
                    merge: false,
                },
                role.role_ids.iter().map(|id| id.document_id()),
            )
            .await
        {
            Ok(permissions) => permissions,
            Err(err) if err.matches(trc::EventType::Auth(trc::AuthEvent::Error)) => {
                return Ok(Err(
                    SetError::new(SetErrorType::InvalidForeignKey).with_property(Property::RoleIds)
                ));
            }
            Err(err) => return Err(err.caused_by(trc::location!())),
        };
        Ok(access_token
            .can_grant_permissions(permissions.finalize())
            .map(|_| ObjectResponse::default())
            .map_err(build_set_error))
    } else {
        Ok(Ok(ObjectResponse::default()))
    }
}

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
pub fn tenant_object_quota(object: &ObjectInner) -> Option<TenantStorageQuota> {
    match object {
        ObjectInner::Account(account) => Some(match account.as_ref() {
            Account::User(_) => TenantStorageQuota::MaxAccounts,
            Account::Group(_) => TenantStorageQuota::MaxGroups,
            Account::Resource(_) => TenantStorageQuota::MaxAccounts,
        }),
        ObjectInner::Domain(_) => Some(TenantStorageQuota::MaxDomains),
        ObjectInner::MailingList(_) => Some(TenantStorageQuota::MaxMailingLists),
        ObjectInner::Role(_) => Some(TenantStorageQuota::MaxRoles),
        ObjectInner::OAuthClient(_) => Some(TenantStorageQuota::MaxOauthClients),
        ObjectInner::DkimSignature(_) => Some(TenantStorageQuota::MaxDkimKeys),
        ObjectInner::DnsServer(_) => Some(TenantStorageQuota::MaxDnsServers),
        ObjectInner::Directory(_) => Some(TenantStorageQuota::MaxDirectories),
        ObjectInner::AcmeProvider(_) => Some(TenantStorageQuota::MaxAcmeProviders),
        _ => None,
    }
}

#[cfg(feature = "enterprise")]
pub async fn validate_tenant_quota(
    server: &Server,
    tenant_id: Option<u32>,
    quota: TenantStorageQuota,
) -> ValidationResult {
    if let Some(tenant_id) = tenant_id
        && let Some(reached) = server.tenant_quota_reached(tenant_id, quota).await?
    {
        return Ok(Err(SetError::over_quota().with_description(format!(
            "You have exceeded your quota of {} {}.",
            reached.limit, reached.objects
        ))));
    }

    Ok(Ok(ObjectResponse::default()))
}
// SPDX-SnippetEnd

pub async fn schedule_account_destruction(
    server: &Server,
    account_id: Id,
    account: &Account,
) -> trc::Result<()> {
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    let status = server
        .core
        .enterprise
        .as_ref()
        .and_then(|e| e.deleted_accounts_retention.as_ref())
        .map(|retention| TaskStatus::at(store::write::now() as i64 + retention.as_secs() as i64))
        .unwrap_or_else(TaskStatus::now);
    // SPDX-SnippetEnd

    #[cfg(not(feature = "enterprise"))]
    let status = TaskStatus::now();

    let (account_domain_id, account_name, account_type, member_group_ids) = match account {
        Account::User(account) => (
            account.domain_id,
            account.name.clone(),
            AccountType::User,
            account.member_group_ids.clone(),
        ),
        Account::Group(account) => (
            account.domain_id,
            account.name.clone(),
            AccountType::Group,
            Default::default(),
        ),
        Account::Resource(account) => (
            account.domain_id,
            account.name.clone(),
            AccountType::Resource,
            Default::default(),
        ),
    };

    let mut batch = BatchBuilder::new();
    batch.schedule_task(Task::DestroyAccount(TaskDestroyAccount {
        account_domain_id,
        account_id,
        account_name,
        account_type,
        member_group_ids,
        status,
    }));

    server.commit_batch(batch).await?;

    Ok(())
}

pub(crate) fn build_set_error(permissions: Vec<Permission>) -> SetError<Property> {
    let mut missing_permissions = String::with_capacity(16);
    let mut total_missing = permissions.len();
    for permission in permissions.into_iter().take(5) {
        if !missing_permissions.is_empty() {
            missing_permissions.push_str(", ");
        }
        missing_permissions.push_str(permission.as_str());
        total_missing -= 1;
    }
    if total_missing > 0 {
        missing_permissions.push_str(&format!(" and {} more", total_missing));
    }

    SetError::forbidden().with_description(format!(
        "You are not authorized to grant permissions: {}",
        missing_permissions
    ))
}

async fn restore_account_id(server: &Server, id: u32) -> trc::Result<()> {
    // Obtain current counter value
    let object_id = ObjectType::Account.to_id();
    let last_id = server
        .store()
        .get_counter(ValueClass::Registry(RegistryClass::IdCounter { object_id }))
        .await
        .caused_by(trc::location!())?
        .cast_unsigned() as u32;

    if last_id < id {
        let mut id_batch = BatchBuilder::new();
        id_batch.add_and_get(
            ValueClass::Registry(RegistryClass::IdCounter { object_id }),
            (id - last_id) as i64,
        );
        let last_id = server
            .store()
            .write_batch(&mut id_batch)
            .await?
            .last_counter_id();

        if last_id < id as i64 {
            return Err(trc::StoreEvent::UnexpectedError
                .into_err()
                .details("Failed to update id counter")
                .caused_by(trc::location!()));
        }
    }

    Ok(())
}

const RESOURCE_DELEGATE_RIGHTS: Bitmap<Acl> = Bitmap::from_bits(
    (1 << Acl::Read as u64)
        | (1 << Acl::ReadItems as u64)
        | (1 << Acl::AddItems as u64)
        | (1 << Acl::ModifyItems as u64)
        | (1 << Acl::RemoveItems as u64)
        | (1 << Acl::ModifyRSVP as u64)
        | (1 << Acl::SchedulingReadFreeBusy as u64)
        | (1 << Acl::SchedulingReply as u64),
);
const MAX_DELEGATE_WRITE_ATTEMPTS: usize = 3;

pub struct ResourceDelegates {
    resource_id: u32,
    delegates: Vec<u32>,
}

impl ResourceDelegates {
    pub fn reconcile(resource_id: Id, account: &Account) -> Option<Self> {
        let Account::Resource(account) = account else {
            return None;
        };
        Some(ResourceDelegates {
            resource_id: resource_id.document_id(),
            delegates: account.delegate_ids.iter().map(Id::document_id).collect(),
        })
    }

    pub fn resource_id(&self) -> u32 {
        self.resource_id
    }

    fn apply_to(&self, acls: &mut Vec<AclGrant>) {
        acls.retain_mut(|grant| {
            if self.delegates.contains(&grant.account_id) {
                grant.grants.union(&RESOURCE_DELEGATE_RIGHTS);
                true
            } else {
                grant.grants != RESOURCE_DELEGATE_RIGHTS
            }
        });
        for &account_id in &self.delegates {
            if !acls.iter().any(|grant| grant.account_id == account_id) {
                acls.push(AclGrant {
                    account_id,
                    grants: RESOURCE_DELEGATE_RIGHTS,
                });
            }
        }
    }
}

pub async fn apply_resource_delegates(
    server: &Server,
    access_token: &AccessToken,
    delegates: &ResourceDelegates,
) -> trc::Result<()> {
    let account_id = delegates.resource_id;
    let resource = server
        .account(account_id)
        .await
        .caused_by(trc::location!())?;
    let Some(calendar_id) = server
        .get_or_create_default_calendar(&resource, &resource)
        .await
        .caused_by(trc::location!())?
    else {
        return Ok(());
    };

    for attempt in 1..=MAX_DELEGATE_WRITE_ATTEMPTS {
        let Some(calendar_) = server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                Collection::Calendar,
                calendar_id,
            ))
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(());
        };
        let calendar = calendar_
            .to_unarchived::<Calendar>()
            .caused_by(trc::location!())?;
        let mut new_calendar = calendar
            .deserialize::<Calendar>()
            .caused_by(trc::location!())?;
        delegates.apply_to(&mut new_calendar.acls);
        if new_calendar.acls.len() == calendar.inner.acls.len()
            && calendar
                .inner
                .acls
                .iter()
                .zip(new_calendar.acls.iter())
                .all(|(current, new)| current == new)
        {
            return Ok(());
        }

        let mut batch = BatchBuilder::new();
        new_calendar
            .update(
                access_token.changed_by(),
                calendar,
                account_id,
                calendar_id,
                &mut batch,
            )
            .caused_by(trc::location!())?;
        match server.commit_batch(batch).await {
            Ok(_) => return Ok(()),
            Err(err) if err.is_assertion_failure() && attempt < MAX_DELEGATE_WRITE_ATTEMPTS => {}
            Err(err) => return Err(err.caused_by(trc::location!())),
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{is_directory_update, is_login_switch, is_plain_group};
    use registry::{
        schema::{
            enums::{Permission, StorageQuota},
            structs::{
                Account, Credential, CustomRoles, EmailAlias, GroupAccount, PasswordCredential,
                Permissions, PermissionsList, Roles, UserAccount, UserRoles,
            },
        },
        types::{list::List, map::Map},
    };
    use types::id::Id;

    fn user() -> UserAccount {
        let mut user = UserAccount {
            name: "jane".into(),
            domain_id: Id::from(1u64),
            credentials: List::from(vec![Credential::Password(PasswordCredential {
                credential_id: Id::from(0u64),
                secret: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".into(),
                ..Default::default()
            })]),
            member_group_ids: Map::new(vec![Id::from(10u64)]),
            aliases: List::from(vec![EmailAlias {
                enable: true,
                name: "j".into(),
                domain_id: Id::from(1u64),
                description: None,
            }]),
            roles: UserRoles::Admin,
            ..Default::default()
        };
        user.quotas.set(StorageQuota::MaxDiskQuota, 1 << 30);
        user
    }

    fn group() -> GroupAccount {
        let mut group = GroupAccount {
            name: "staff".into(),
            domain_id: Id::from(1u64),
            ..Default::default()
        };
        group.quotas.set(StorageQuota::MaxDiskQuota, 1 << 30);
        group
    }

    fn check_user(change: impl FnOnce(&mut UserAccount)) -> bool {
        let old = Account::User(user());
        let mut new = user();
        change(&mut new);
        is_directory_update(&Account::User(new), &old)
    }

    fn check_group(change: impl FnOnce(&mut GroupAccount)) -> bool {
        let old = Account::Group(group());
        let mut new = group();
        change(&mut new);
        is_directory_update(&Account::Group(new), &old)
    }

    fn permissions() -> Permissions {
        Permissions::Merge(PermissionsList {
            enabled_permissions: Map::new(vec![Permission::Impersonate]),
            disabled_permissions: Map::new(vec![]),
        })
    }

    #[test]
    fn directory_changes_of_a_user_are_exempt() {
        assert!(check_user(|_| {}));
        assert!(check_user(
            |u| u.member_group_ids = Map::new(vec![Id::from(10u64), Id::from(11u64)])
        ));
        assert!(check_user(|u| u.member_group_ids = Map::new(vec![])));
        assert!(check_user(|u| {
            u.quotas.set(StorageQuota::MaxDiskQuota, 0);
        }));
        assert!(check_user(|u| {
            u.member_group_ids = Map::new(vec![]);
            u.quotas.set(StorageQuota::MaxEmails, 5);
        }));
    }

    #[test]
    fn other_changes_of_a_user_need_the_full_check() {
        // Aliases
        assert!(!check_user(|u| {
            u.aliases.0.append(
                1u32,
                EmailAlias {
                    enable: true,
                    name: "jane.doe".into(),
                    domain_id: Id::from(1u64),
                    description: None,
                },
            )
        }));
        assert!(!check_user(|u| u.aliases = List::from(vec![])));
        // Credentials
        assert!(!check_user(|u| {
            if let Some(Credential::Password(p)) =
                u.credentials.0.inner.first_mut().map(|kv| &mut kv.value)
            {
                p.secret = "new password".into();
            }
        }));
        assert!(!check_user(|u| u.credentials = List::from(vec![])));
        // Roles and permissions
        assert!(!check_user(|u| u.roles = UserRoles::User));
        assert!(!check_user(|u| u.roles = UserRoles::Custom(CustomRoles {
            role_ids: Map::new(vec![Id::from(3u64)])
        })));
        assert!(!check_user(|u| u.permissions = permissions()));
        // Identity
        assert!(!check_user(|u| u.name = "john".into()));
        assert!(!check_user(|u| u.domain_id = Id::from(2u64)));
        assert!(!check_user(|u| u.description = Some("x".into())));
        // An allowed change together with another one
        assert!(!check_user(|u| {
            u.member_group_ids = Map::new(vec![]);
            u.roles = UserRoles::User;
        }));
    }

    #[test]
    fn only_quotas_of_a_group_are_exempt() {
        assert!(check_group(|_| {}));
        assert!(check_group(|g| {
            g.quotas.set(StorageQuota::MaxDiskQuota, 0);
        }));
        assert!(!check_group(|g| g.aliases = List::from(vec![EmailAlias {
            enable: true,
            name: "staff".into(),
            domain_id: Id::from(1u64),
            description: None,
        }])));
        assert!(!check_group(|g| g.permissions = permissions()));
        assert!(!check_group(|g| g.roles = Roles::Custom(CustomRoles {
            role_ids: Map::new(vec![Id::from(3u64)])
        })));
        assert!(!check_group(|g| g.name = "admins".into()));
    }

    #[test]
    fn the_account_type_cannot_change() {
        assert!(!is_directory_update(
            &Account::Group(group()),
            &Account::User(user())
        ));
        assert!(!is_directory_update(
            &Account::User(user()),
            &Account::Group(group())
        ));
    }

    #[test]
    fn plain_groups_can_be_created_without_the_group_roles() {
        let plain = || GroupAccount {
            name: "sales".into(),
            domain_id: Id::from(1u64),
            ..Default::default()
        };
        assert!(is_plain_group(&plain()));
        // Free: description, quotas, locale and time zone.
        let mut group = plain();
        group.description = Some("Sales team".into());
        group.quotas.set(StorageQuota::MaxDiskQuota, 1 << 30);
        assert!(is_plain_group(&group));

        // Anything else needs the full check.
        let mut group = plain();
        group.permissions = permissions();
        assert!(!is_plain_group(&group));
        let mut group = plain();
        group.permissions = Permissions::Replace(PermissionsList {
            enabled_permissions: Map::new(vec![]),
            disabled_permissions: Map::new(vec![]),
        });
        assert!(!is_plain_group(&group));
        let mut group = plain();
        group.roles = Roles::Custom(CustomRoles {
            role_ids: Map::new(vec![Id::from(3u64)]),
        });
        assert!(!is_plain_group(&group));
        let mut group = plain();
        group.aliases = List::from(vec![EmailAlias {
            enable: true,
            name: "team".into(),
            domain_id: Id::from(1u64),
            description: None,
        }]);
        assert!(!is_plain_group(&group));
        #[cfg(feature = "enterprise")]
        {
            let mut group = plain();
            group.member_tenant_id = Some(Id::from(2u64));
            assert!(!is_plain_group(&group));
            let mut group = plain();
            group.external_id = Some("ext".into());
            assert!(!is_plain_group(&group));
        }
    }

    fn off() -> Permissions {
        Permissions::Merge(PermissionsList {
            enabled_permissions: Map::new(vec![]),
            disabled_permissions: Map::new(vec![Permission::Authenticate]),
        })
    }

    fn switch(from: Permissions, change: impl FnOnce(&mut UserAccount)) -> bool {
        let mut old = user();
        old.roles = UserRoles::User;
        old.permissions = from;
        let mut new = old.clone();
        change(&mut new);
        is_login_switch(&Account::User(new), &Account::User(old))
    }

    #[test]
    fn switching_the_login_off_and_on_is_exempt() {
        // Suspend: Inherit -> Merge{disabled: authenticate}
        assert!(switch(Permissions::Inherit, |u| u.permissions = off()));
        // Resume: exactly that Merge -> Inherit
        assert!(switch(off(), |u| u.permissions = Permissions::Inherit));
    }

    #[test]
    fn other_permission_changes_need_the_full_check() {
        // No change at all is not a switch (and needs no exemption)
        assert!(!switch(Permissions::Inherit, |_| {}));
        assert!(!switch(off(), |_| {}));
        // Suspended -> custom
        assert!(!switch(off(), |u| u.permissions = permissions()));
        // Inherit -> Merge with anything extra
        assert!(!switch(Permissions::Inherit, |u| {
            u.permissions = Permissions::Merge(PermissionsList {
                enabled_permissions: Map::new(vec![Permission::Impersonate]),
                disabled_permissions: Map::new(vec![Permission::Authenticate]),
            })
        }));
        assert!(!switch(Permissions::Inherit, |u| {
            u.permissions = Permissions::Merge(PermissionsList {
                enabled_permissions: Map::new(vec![]),
                disabled_permissions: Map::new(vec![
                    Permission::Authenticate,
                    Permission::Impersonate,
                ]),
            })
        }));
        // Inherit -> Replace with only authenticate disabled
        assert!(!switch(Permissions::Inherit, |u| {
            u.permissions = Permissions::Replace(PermissionsList {
                enabled_permissions: Map::new(vec![]),
                disabled_permissions: Map::new(vec![Permission::Authenticate]),
            })
        }));
        // Custom -> Inherit (would give back more than was taken)
        assert!(!switch(permissions(), |u| u.permissions = Permissions::Inherit));
        // The switch together with any other property
        assert!(!switch(Permissions::Inherit, |u| {
            u.permissions = off();
            u.roles = UserRoles::Admin;
        }));
        assert!(!switch(off(), |u| {
            u.permissions = Permissions::Inherit;
            u.member_group_ids = Map::new(vec![]);
        }));
        assert!(!switch(Permissions::Inherit, |u| {
            u.permissions = off();
            u.name = "john".into();
        }));
        // Administrators and custom roles are never a login switch
        for roles in [UserRoles::Admin, UserRoles::Custom(CustomRoles::default())] {
            let mut old = user();
            old.roles = roles;
            let mut new = old.clone();
            new.permissions = off();
            assert!(!is_login_switch(&Account::User(new), &Account::User(old)));
        }
        // Groups are never a login switch
        let mut old = group();
        old.permissions = Permissions::Inherit;
        let mut new = old.clone();
        new.permissions = off();
        assert!(!is_login_switch(&Account::Group(new), &Account::Group(old)));
    }
}
