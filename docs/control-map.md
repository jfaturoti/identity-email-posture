# Control map

How each check maps to common references. The mapping shows intent; this lab hasn't been
assessed against any of them.

| Checks | NIST SP 800-53 | Other references |
|---|---|---|
| IAM-MFA-\*, IAM-ADMIN-MFA, IAM-CA-MFA, IAM-CA-ADMIN, IAM-CA-LEGACY, IAM-CA-GUESTS | IA-2 | NIST SP 800-63B authenticator assurance levels; CISA, Implementing Phishing-Resistant MFA |
| IAM-ADMIN-SEP, IAM-EXTERNAL-ADMIN, IAM-OAUTH\*, IAM-NHI-INTERACTIVE, IAM-AGENT-AUTONOMY | AC-6 | |
| IAM-LEAVER, IAM-STALE, IAM-CONTRACTOR-\*, IAM-PARTNER-SPONSOR, IAM-NHI-OWNER, IAM-AGENT-\*, IAM-BREAKGLASS | AC-2 | |
| IAM-NHI-ROTATION, IAM-KEY-\* | IA-5 | |
| IAM-APP-SSO, IAM-APP-LOCAL | IA-2 | |
| IAM-APP-SCIM | AC-2 | |
| MAIL-SPF-\* | SC-8 | RFC 7208 |
| MAIL-DKIM-\* | SC-8 | RFC 6376, RFC 8301 |
| MAIL-DMARC-\*, MAIL-PARKED | SC-8, SI-8 | RFC 7489, RFC 7505, CISA BOD 18-01 |
| MAIL-MTASTS-\*, MAIL-TLSRPT | SC-8 | RFC 8461, RFC 8460 |
