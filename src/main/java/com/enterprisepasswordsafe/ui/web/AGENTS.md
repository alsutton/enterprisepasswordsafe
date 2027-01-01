# Web layer — AGENTS.md

Scope: `com.enterprisepasswordsafe.ui.web` (servlets, filters, the raw API,
plus the `spring/` classes that register them from configuration). JSP pages
themselves live in `src/main/webapp/` (see the `AGENTS.md` there).

## Servlet registration

- All servlets and all filters are registered through indexed `eps.web.*`
  entries in `src/main/resources/application.properties`. `WEB-INF/web.xml`
  retains container settings, not component registrations. When you add or
  rename a servlet, update `application.properties` in the same change and
  check the filter mappings below cover it. See
  `docs/spring-web-configuration.md` for the property format.
- Servlet names are unique and (conventionally) equal to the simple class
  name; URL patterns are `/CamelCase` paths grouped by area
  (`/admin/*`, `/subadmin/*`, `/system/*`, `/support/*`, `/nomenu/*`,
  `/api/*`).
- Most servlets extend `HttpServlet` directly. `BaseServlet` (itself an
  `HttpServlet`) adds constants, message/error attributes and redirect handling
  and underlies most of the admin/CRUD servlets; `ImporterServlet`,
  `AuthSourceModificationServlet`, `AbstractPasswordManipulatingServlet` and
  `LoginAuthenticationServlet` are abstract bases for their own areas. Handlers
  are plain `doGet`/`doPost` overrides; follow an existing servlet (e.g.
  `CreateNewGroup`) for the shape.
- `utils/ServletPaths.java` centralises internal paths (e.g. `/system/Explorer`);
  use it instead of hard-coding URLs in Java code.

## Filters (request pipeline)

`CharacterEncodingFilter` → (`AuthenticationFilter`, on the paths it gates) →
(`RoleFilter`, one instance per area) → `DenyFilter` (`/includes/*`) →
`HeaderParameterFilter` → `WelcomeFilter` → `ErrorCatcherFilter` →
`DatabaseCleanupFilter` → SiteMesh decorator filter. The ascending
`eps.web.filters[n].order` values define this order; do not reorder them.

- `AuthenticationFilter` gates `/admin/*`, `/nomenu/*`, `/subadmin/*`,
  `/subadminsupport/*`, `/system/*`, `/support/*` — it checks the login session.
- The role check on top of authentication is `RoleFilter` — one class,
  parameterised in `application.properties` via the filter's
  `init-parameters.requiredSessionAttribute`/`areaName` entries. The `/admin/*`
  instance requires `user_is_admin`; the `/subadmin/*` +
  `/subadminsupport/*` instance requires `user_is_subadmin`. (It replaces the
  former `AdminFilter`/`SubadminFilter` pair; the filter names are unchanged.)
- `/api/*` and `/Login*` are **not** behind `AuthenticationFilter`. The raw API
  authenticates itself per request (see below); the login servlets are public
  by design.
- `DenyFilter` exists so JSP fragments under `WEB-INF/includes` can't be
  requested directly.
- `ErrorCatcherFilter` and `DatabaseCleanupFilter` wrap `/*`; the SiteMesh
  decorator filter has the highest order value (10).
- `DatabaseCleanupFilter` has a higher order value than `ErrorCatcherFilter`,
  so it is the inner of the two: its `finally` runs while a request failure is
  still propagating (ErrorCatcher hasn't caught it yet). It therefore commits any
  open transaction only when the filtered chain completed normally, and rolls
  it back when the chain threw — partial work from a failed request is never
  committed. Don't "simplify" this back to an unconditional commit.

## Raw API (`rawapi/`)

- `RawAPIServlet` base class: POST-only (`doGet` → 400), credentials passed as
  **request parameters** (`username`, `password`). Its `final` `doPost` is the
  template: it authenticates the caller (`getAndAuthenticateUser` →
  `UserDAO.authenticateUser`), decrypts the user's access key, switches the
  response to plain text and then calls the endpoint's `handlePost`. Any failure
  — unknown user, bad password, database or crypto error — is logged under the
  endpoint's class name and answered with a 400.
- Current endpoints: `GetPassword` (plain-text password body for `id`),
  `FindIds` (lookup by `searchUsername`/`searchSystem`), `CreatePassword`,
  `UpdatePassword`. They are mapped at `/api/*`.
- Security-wise this surface is deliberately outside the session filters. When
  touching it, apply the same access checks the UI performs; don't assume a
  session exists.

## Authorisation feature (`servlets/authorisation/`)

Implements the "restricted access" (RA) approval workflow (approver votes via
`AccessApprover`, `UserLevelConditionalConfigurationAccessApprover`). Related
UI: `ViewRARequests`, `AnalyseRARequest`, `SubmitRAVote`. Restricted-access
rules are enforced in the engine layer (`engine/permissions/`) — the servlets
only render and forward votes.

## Misc

- `login.jsp` is the only page that includes `bootstrap.min.css` itself;
  the other root-level pages (`passwordsync.jsp`, `configure_jdbc.jsp`) are
  content pages that take the stylesheet from the `default` decorator — check
  `AllJspBootstrapTest`/`BootstrapUITest`/`LoginFormTest` expectations before
  moving or restyling them.
- Password generation lives in `engine/utils/PasswordGenerator.java`;
  `ui/web/utils/ServletUtils` and `engine/utils/StringUtils` hold shared helpers
  (redirect/back-button handling, numeric checks, etc.).
- CSRF: forms are regular POST forms; there is no CSRF token framework yet, so
  avoid turning state-changing GET links into endpoints.
