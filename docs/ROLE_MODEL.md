# Grievance Redressal System: access model
## Purpose
GRS helps an institution replace informal, untracked complaint follow-up with accountable case handling. The data includes potentially sensitive grievances. Keep access to cases limited to the people who need it, maintain a history of decisions, and provide status visibility to the person who raised the issue.
## Six scoped roles
The table describes implemented isolated-pilot access controls plus the intended operations responsibilities. The pilot is not production-enabled. Membership provisioning and institution settings are controlled operator workflows, not public role-grant endpoints.

| Role | Scope | Allowed responsibilities | Explicit restrictions |
|---|---|---|---|
| Student | Own case/profile | File case, see own timeline, supply information, acknowledge resolution, request reopening | Cannot read another student's case or choose staff roles |
| Triage coordinator | Assigned institution, intake queue | Categorize, prioritize, route, ask for missing information | Cannot edit identity, close cases arbitrarily or change permission policy |
| Resolution officer | Assigned cases only | Investigate, record updates, propose resolution | Cannot self-assign outside authority, erase evidence or see unrelated cases |
| Supervisor | Assigned institution/department | Approve escalations, review resolution, reassign, handle appeals, view scoped KPIs | No global data export or administrator provisioning |
| Institution administrator | Assigned institution | Manage authorized memberships, reference data, configuration | No blanket access to grievance content, no self-escalation or audit alteration |
| Auditor | Explicit institution and audit mandate | Read minimal, redacted audit evidence and approved reports | No complaint mutation, role change or unrestricted identities |

Hosting operator is an infrastructure identity, not an application grievance reader. No all-powerful public role. Break-glass production access requires an independently documented reason, time limit and audit evidence. Unverified or inactive memberships fail closed.
## Current enforcement
Existing Student and Admin JWTs are verified for algorithm, issuer, audience, expiry, version and current enabled account. The named server-side permission matrix replaces generic role checks at route entry. Every student's self-resource check remains mandatory. Display identity is memory-only and obtained from a verified session endpoint, never authorization. Legacy Admin routes are blocked while the isolated pilot is enabled; legacy data surfaces must be retired or scoped before production. Older session tokens are deliberately invalid after the v4 cookie-session upgrade.
## Enterprise release gates
- Per-institution record keys and indexed tenant-scoped queries. Deny by default across all API routes, including object IDs and search.
- Role memberships only through approved provisioning; membership changes revoke sessions. Staff permission scopes are read from database state.
- Complaint lifecycle with constrained transitions, optimistic concurrency, append-only audit events and visible actor transitions.
- No real students or sensitive grievances in public demo. Minimize collected fields; define retention, secure deletion, backup/restore and moderation.
- Same-origin HttpOnly/Secure session design, CSRF origin controls and script CSP exist; browser and production-origin verification remain release requirements. HttpOnly is not a guarantee against all XSS side effects.
- Test cross-student, cross-assignment and cross-institution access negatively and positively against a disposable database before enabling roles or publishing the service.
