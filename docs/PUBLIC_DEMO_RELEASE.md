# Fictional static portfolio release

The public build is separate from the authenticated application entrypoint:

    npm ci --prefix client
    npm run build:demo --prefix client

Publish **only client/dist-demo** to an approved free static host. Its
HashRouter serves the landing page and fictional six-role case simulation
without server rewrites. There are no sign-in, account registration, recovery,
or protected workspace routes exposed by this entrypoint, and no operational
backend or database connection. The static demo never submits real records,
calls AI, sends notifications, or persists the simulation beyond the page.
The static build excludes protected report/evidence components at compile time.
CI checks that its JavaScript contains no protected API markers and that
no API or external requests occur. Host no /api route or protected app assets
on this site.

Do not connect the existing GRS Render service, production database or
environment variables to the static demo. Do not turn on automatic deployment
or publish the review branch without an explicit release decision. The
protected workflow is a local synthetic replica-set pilot; it cannot be
enabled on hosted production by configuration. Real identity proofing,
privacy governance, independent lost-authenticator/owner recovery, deployment
architecture and security review remain mandatory for any future live service.

The isolated browser smoke suite runs in CI against a fresh marked MongoDB
fixture on loopback and a separate static-only loopback service. It verifies
the public fictional role views, protected role scopes, report and private
text evidence flow, mobile geometry and session/logout behavior. Browser
tests use runtime-generated synthetic passphrases and stop their fixture;
no production site, real user data or credentials are used. A passing run
is functional verification, not certification of every accessibility or
security property.

Release approval checklist:

- Exact reviewed commit and green quality, MongoDB, backup/restore, browser,
  Docker and secret checks.
- Verify existing production branch/auto-deployment state is unchanged.
- Review public static-only artifact, including no account links or /api
  network traffic, and no secrets in source or built assets.
- Obtain permission for merge and the chosen separate free static host.
- After creation, verify the actual public URL, fictional labels, principal
  interactions, network requests and no working protected endpoint. Share
  verified link and report with Vijay; seek separate approval before LinkedIn.
