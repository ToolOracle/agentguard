# Security Policy

## Reporting a vulnerability

Do not disclose suspected vulnerabilities through a public GitHub issue.

Send security reports to:

**info@tooloracle.io**

Please include:

- affected component, version, or commit;
- reproduction steps;
- expected and observed behavior;
- potential impact;
- suggested remediation, when available.

Do not send live credentials, private keys, personal data, or production
database contents.

## Secret handling

AgentGuard does not ship with a default signing secret.

`AGENTGUARD_SECRET` must be supplied through the runtime environment and must
contain at least 32 bytes. Known placeholder values and the historical public
fallback value are rejected.

Use a deployment secret manager, protected environment file, or operating-system
credential store. Never commit secrets to this repository.

## Supported versions

Until a formal release policy is published, security fixes apply to the current
default branch.
