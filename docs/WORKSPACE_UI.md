# Workspace interaction design

The case workspace has separate Student, Triage, Resolver, Supervisor, Auditor
and InstitutionAdmin views. Role-specific page summaries describe only the
currently loaded authorized data, never an institution-wide aggregate. Auditors
receive redacted status counts, not SLA/priority or narrative-derived metrics.
Institution administrators retain their isolated configuration view.

The case register provides bounded server search, filtering, cursor-based next
and previous navigation, explicit loading/error/empty states and a selected
case indicator. Page history resets on scope, filter, refresh and mutation.
Keyboard users can skip the sidebar and focus the selected case after opening
it; narrow layouts provide a return-to-register control. Long references,
notes and filenames wrap, form controls fit narrow widths, local-only system
font fallbacks avoid external requests, and reduced-motion preferences are
respected. Metrics are suppressed while loading or on errors.

The public demo continues to use only fictional browser-side records; the
authenticated v2 workflow remains an isolated pilot. The UI never grants access:
API role, institution, membership, case scope and revision remain authoritative.
This is not a claim of a completed independent accessibility or security audit.
