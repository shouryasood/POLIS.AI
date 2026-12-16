# Security Policy

This document describes how to report security vulnerabilities in POLIS.AI
and how reports are handled.

## Supported Versions

Security fixes are provided for the latest code on the default branch:

| Version or track | Supported |
| --- | --- |
| Latest default branch | Yes |
| Docker image built from the latest default branch | Yes |
| Older commits and releases | [SUPPORTED_VERSION_POLICY] |

Please include the commit, Docker image, or release identifier you tested.

## Reporting a Vulnerability

Do not report security vulnerabilities in a public GitHub issue, discussion,
or pull request.

Report vulnerabilities through one of these private channels:

- GitHub Security Advisories: <https://github.com/shouryasood/POLIS.AI/security/advisories/new>
- Security contact: [SECURITY_CONTACT_EMAIL](mailto:[SECURITY_CONTACT_EMAIL])
- Security contact URL: [SECURITY_CONTACT_URL]

Provide as much of the following information as practical:

- A clear description of the issue and affected component
- Steps to reproduce or a minimally reproducible test
- Expected and observed behavior
- The environment and configuration tested
- The impact and likely attack scenario
- Database engine and relevant `POLIS_*` configuration, with secrets removed
- Suggested mitigation or fix, if known

Do not include real passwords, session cookies, private keys, database
credentials, or unredacted policy documents. Use synthetic data in reports.

We aim to acknowledge reports within **[ACKNOWLEDGMENT_TIME]** and keep the
reporter informed as an investigation progresses.

## Areas of Particular Interest

Reports are especially useful when they demonstrate a concrete risk involving:

- Authentication or session management
- CSRF protection
- Role, department, workspace, or tenant authorization
- Confidential policy access
- Approval or publication bypass
- Direct policy, upload, database, or audit-log access
- Migration or row-level-security enforcement
- Credential exposure or unsafe logging
- Sensitive-file handling
- Container or production deployment misconfiguration

Q&A answers must respect policy authorization and source citations. Changes that
call external AI providers must not expose private data without explicit
configuration and disclosure.

## Out of Scope

The following reports are generally not valid security findings unless they
demonstrate a practical impact on this project:

- Vulnerabilities in dependencies without a reachable or exploitable path in
  POLIS.AI
- Missing security headers or features that do not create exploitable behavior
- Vulnerabilities that require unsupported configurations or unsupported
  runtime versions
- Social engineering, physical attacks, or spam
- Automated scan output without a reproducible security impact
- Reports based only on use of an intentionally unsupported development or
  SQLite deployment
- Expected prototype limitations that are already documented in [README.md](README.md)

This list does not prevent responsible reports that show a real, demonstrated
risk.

## Coordinated Disclosure

We ask reporters to:

- Give us reasonable time to investigate and prepare a fix before public
  disclosure
- Avoid degrading or disrupting the service
- Do not access, modify, or delete data that is not yours
- Do not use the vulnerability beyond what is necessary to prove it
- Protect report data and affected user information

We will coordinate disclosure timing with the reporter when practical. With
permission and consent, we can acknowledge responsible researchers in the
release notes or an advisory.

## Incident Response

For a confirmed vulnerability or incident, maintainers will:

1. Confirm the problem and identify the affected versions or deployments
2. Assess impact and the systems or data exposed
3. Contain the issue and add an interim mitigation when possible
4. Review for equivalent issues in related code paths
5. Prepare, test, and release a fix
6. Publish a GitHub Security Advisory or other disclosure as appropriate
7. Document remediation steps and, where applicable, notify affected operators

Fixes may vary with severity, deployment model, migration requirements, and the
availability of a safe rollback.
