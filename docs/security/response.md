# Security response process

## Reporting a vulnerability

Do not publish exploit details, credentials or customer data in a public issue. If private vulnerability reporting is enabled, use the repository's GitHub **Security → Advisories → Report a vulnerability** flow. Otherwise contact the repository maintainer privately through GitHub and provide only the minimum information needed to establish a secure communication channel.

Include the affected version/commit, impact, reproducible steps and any suggested mitigation. Do not attach live secrets or customer exports.

## Triage

- Acknowledge the report and restrict access to the report to people needed to investigate.
- Assess exploitability, affected versions, data exposure, authentication boundary and whether the issue is being actively exploited.
- Assign an owner and severity. Treat exposed credentials and active production compromise as urgent.
- Preserve relevant request IDs, deployment commit IDs and audit evidence without copying secrets into the incident record.

## Containment and remediation

1. Revoke exposed credentials immediately and rotate dependent secrets.
2. Disable or restrict the affected integration/endpoint if safe operation cannot be assured.
3. Prepare a fix and regression test that demonstrates the abuse path is closed.
4. Review repository history, CI logs, artifacts, backups and deployed configuration for exposure.
5. Deploy the fix through the protected main-branch pipeline and verify readiness and the affected control.
6. Publish a security advisory when appropriate, coordinate disclosure with the reporter and affected users, and document any required customer action.

## Dependency advisories

Review Dependabot and GitHub Security alerts weekly. Prioritise actively exploited, critical and high-severity issues, then assess runtime exposure and reachability. Track accepted risk with an owner, compensating controls and a next-review date.

## Post-incident review

Record the timeline, root cause, affected assets, containment, credential rotations, deployed fix, evidence-retention decisions and preventive actions. Update the [threat model](threat-model.md), tests and runbooks when the incident reveals a missing control.
