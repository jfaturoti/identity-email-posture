# Export format

One JSON file. Every list is optional; checks for a missing list are skipped. Dates are
`YYYY-MM-DD`.

| Key | Fields | Used by |
|---|---|---|
| `org`, `as_of` | organization name; the date the export was taken (ages are counted from it) | all |
| `users[]` | `id`, `upn`, `type` (`employee`, `contractor`, `partner`, `service`), `enabled`, `hr_id`, `mfa` (list of `fido2`, `passkey`, `windows_hello`, `piv`, `certificate`, `push`, `totp`, `sms`, `voice`, `email`), `admin_roles`, `daily_account`, `last_sign_in`, `created`, `end_date` (contractors), `sponsor` (partners: a user `id`) | IAM-MFA-\*, IAM-ADMIN-\*, IAM-STALE, IAM-CONTRACTOR-\*, IAM-PARTNER-SPONSOR, IAM-EXTERNAL-ADMIN |
| `hr[]` | `hr_id`, `status` (`active`, `terminated`), `termination_date` | IAM-LEAVER, every owner and sponsor check |
| `break_glass[]` | user `id`s of emergency accounts; left out of people checks and allowed as policy exclusions | IAM-CA-EXCLUDE, IAM-BREAKGLASS |
| `apps[]` | `name`, `sso` (`saml`, `oidc`, `none`), `provisioning` (`scim`, `manual`, `jit`), `users`, `data` (`phi`, `pii`, `financial`, `confidential`, `internal`), `local_accounts` | IAM-APP-\* |
| `oauth_grants[]` | `app`, `publisher_verified`, `consent` (`user`, `admin`), `scopes`, `users` | IAM-OAUTH\* |
| `service_accounts[]` | `name`, `owner` (user `id`), `interactive_login`, `privileged`, `password_last_set`, `last_used` | IAM-NHI-\* |
| `api_keys[]` | `id`, `owner`, `created`, `expires`, `last_used` | IAM-KEY-\* |
| `conditional_access[]` | `name`, `state` (`enabled`, `report_only`, `disabled`), `users.include` (`all`, `admins` or groups), `users.exclude`, `conditions.client_apps` (`legacy`), `grant` (`mfa`, `phishing_resistant_mfa`, `compliant_device`, `block`) | IAM-CA-\* |
| `agents[]` | `name`, `state`, `owner`, `expires_at` (Unix time), `data_classes`, `autonomy` (`suggest`, `act_with_approval`, `act`) | IAM-AGENT-\*; replaced by `--agp-db` when given |

An owner, sponsor or agent owner counts as active only if the user exists, is enabled, and
isn't terminated in `hr`.
