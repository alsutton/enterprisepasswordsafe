# Web layer — AGENTS.md

Scope: `com.enterprisepasswordsafe.ui.web` (servlets, filters, JSP tag
libraries, raw API). JSP pages themselves live in `src/main/webapp/` (see the
`AGENTS.md` there).

## Servlet registration

- All servlets and all filters are registered in
  `src/main/webapp/WEB-INF/web.xml` — `<servlet>` + `<servlet-mapping>`, and
  `<filter>` + `<filter-mapping>`. There are no `@WebServlet` annotations
  except `InitialiseDatabaseServlet`. When you add/rename a servlet, update
  `web.xml` in the same change, and check the filter mappings below cover it.
- Servlet names in `web.xml` are unique and (conventionally) equal to the
  simple class name; URL patterns are `/CamelCase` paths grouped by area
  (`/admin/*`, `/subadmin/*`, `/system/*`, `/support/*`, `/nomenu/*`,
  `/api/*`).
- Servlets extend `BaseServlet` (constants, message/error attributes, redirect
  handling) or `PasswordSafeBaseServlet` (adds session/hierarchy-node helpers).
  Handlers are plain `doGet`/`doPost` overrides; follow an existing servlet
  (e.g. `CreateNewGroup`) for the shape.
- `utils/ServletPaths.java` centralises internal paths (e.g. `/system/Explorer`);
  use it instead of hard-coding URLs in Java code.

## Filters (request pipeline, order in web.xml)

`CharacterEncodingFilter` → (`AuthenticationFilter`, on the paths it gates) →
(`RoleFilter`, one instance per area) → `DenyFilter` (`/includes/*`) →
`HeaderParameterFilter` → `WelcomeFilter` → `ErrorCatcherFilter` →
`DatabaseCleanupFilter` → SiteMesh decorator filter. Order is declaration
order in `web.xml`.

- `AuthenticationFilter` gates `/admin/*`, `/nomenu/*`, `/subadmin/*`,
  `/subadminsupport/*`, `/system/*`, `/support/*` — it checks the login session.
- The role check on top of authentication is `RoleFilter` — one class,
  parameterised in `web.xml` via `requiredSessionAttribute`/`areaName`
  init-params. The `/admin/*` instance requires `user_is_admin`; the
  `/subadmin/*` + `/subadminsupport/*` instance requires
  `user_is_subadmin`. (It replaces the former `AdminFilter`/`SubadminFilter`
  pair; the `filter-name`s in `web.xml` are unchanged.)
- `/api/*` and `/Login*` are **not** behind `AuthenticationFilter`. The raw API
  authenticates itself per request (see below); the login servlets are public
  by design.
- `DenyFilter` exists so JSP fragments under `WEB-INF/includes` can't be
  requested directly.
- `ErrorCatcherFilter` and `DatabaseCleanupFilter` wrap `/*`; the SiteMesh
  decorator filter is declared last.
- `DatabaseCleanupFilter` is declared *after* `ErrorCatcherFilter`, so it is
  the inner of the two: its `finally` runs while a request failure is still
  propagating (ErrorCatcher hasn't caught it yet). It therefore commits any
  open transaction only when the filtered chain completed normally, and rolls
  it back when the chain threw — partial work from a failed request is never
  committed. Don't "simplify" this back to an unconditional commit.

## Raw API (`rawapi/`)

- `RawAPIServlet` base class: POST-only (`doGet` → 400), credentials passed as
  **request parameters** (`username`, `password`); each servlet authenticates
  the caller itself via `UserDAO.authenticateUser` and then decrypts the user's
  access key. Responses are plain text.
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

## JSP tag libraries (`jsptags/`)

Legacy custom tags (`TextInputTag`, `IteratedSelectListTag`, `ResultRowTag`,
…). There are **no TLD files** in the tree and no JSP references the tags —
JSPs use JSTL core/fmt and SiteMesh only (`grep -r taglib src/main/webapp`).
Treat `jsptags/` as unmaintained/dead code: don't extend it, and if you need a
new view-side helper, prefer JSTL or a `<c:...>` construct over resurrecting
these tags.

## Misc

- Root-level standalone pages (`login.jsp`, `passwordsync.jsp`) render
  outside the decorators and include `bootstrap.min.css` directly — check
  `AllJspBootstrapTest`/`BootstrapUITest`/`LoginFormTest` expectations before
  moving or restyling them.
- Password generation lives in `utils/PasswordGenerator.java`;
  `ServletUtils`/`StringUtils` hold shared helpers (redirect/back-button
  handling, numeric checks, etc.).
- CSRF: forms are regular POST forms; there is no CSRF token framework yet, so
  avoid turning state-changing GET links into endpoints.
