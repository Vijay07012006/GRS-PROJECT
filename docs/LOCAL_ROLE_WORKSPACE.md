# Verified role workspace

This local review change improves the canonical school workspace without changing the authority model or any deployed service. After entering an approved school reference, a signed-in user can explicitly check their current institution roles and open relevant shortcuts.

- Owner, staff and student role receipts come only from the existing authenticated, school-scoped read endpoints. Exact receipt shape, school, current account identity and revision are validated before displaying a role.
- The owner shortcut manages staff invitations or begins a student eligibility review; it deliberately grants no general grievance-content access. Each staff role receives its own casework description; Student receives own-grievance access only.
- Pending applicants and invitation recipients retain the separate onboarding workflow; absence of a current role is not an authorization error by itself.
- Changing the school clears earlier role evidence and unmounts the previous workflow. Aborted or malformed requests and lost sessions cannot display stale role cards. Every operation remains independently authorized by the server.
- No credential, role receipt or case content is persisted in browser storage by this workspace.

Local verification: 53 frontend tests, lint, both preview builds, and the actual isolated Mongo/Chromium local preview browser flow passed. The browser test checks real owner role receipt, role shortcut, cross-school denial, clearing stale role evidence and no browser storage. The four added frontend tests verify both transport namespaces, exact receipt validation, denial, throttling, abort and session loss. These results describe the local branch, not hosted production. Real institution authorization, hosted migration and deployed browser acceptance remain separate gates.
