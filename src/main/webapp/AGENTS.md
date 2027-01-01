# Web application tree — AGENTS.md

Scope: `src/main/webapp` — JSP pages, static resources and `WEB-INF/`
configuration. Java-side code lives in `src/main/java/com/enterprisepasswordsafe/ui/web`
(see its `AGENTS.md`).

## How pages are served

- Servlets (registered through `eps.web.servlets[n]` in
  `src/main/resources/application.properties`) handle requests and `forward()`
  to JSPs. `WEB-INF/web.xml` retains the `welcome-file` setting (`index.jsp`),
  not servlet mappings. JSPs are still reachable at their URLs, so the
  container's `.jsp` handling is why the **filters** (not servlet-only checks)
  are the auth boundary — keep that in mind before adding an
  "innocent-looking" JSP under `/admin`, `/subadmin`, `/system` or `/nomenu`.
- JSPs are **content**; chrome (html/head/nav/footer/CSS) comes from SiteMesh
  decorators. `WEB-INF/decorators.xml`:
  `default.jsp` → `/*` (except `/subadminsupport/*`), `loggedin_nomenu.jsp` →
  `/nomenu/*`, `loggedin.jsp` → `/admin/*`, `/subadmin/*`, `/system/*`.
  Decorator JSPs include `bootstrap.min.css` / `bootstrap-theme.min.css` /
  `js/bootstrap.min.js` and `css/eps.css` themselves.
- `src/test/.../ui/AllJspBootstrapTest.java` enforces the stylesheet wiring
  for every page and decorator. `BootstrapUITest` and `LoginFormTest` check the
  login/UI shells. These tests read this tree via Bazel `data` deps
  (`//src/main/webapp:webapp_files`) with the webapp at
  `src/main/webapp` relative to the runfiles root.

## Bootstrap 3.3.7 only

The bundled Bootstrap is **3.3.7** (`css/bootstrap.min.css`). Do not use
Bootstrap 4/5 class names (utility spacing like `mt-5`, display utilities like
`d-flex`, `w-100`, `form-label`, `form-text`, …) — `AllJspBootstrapTest`
rejects them. `css/eps.css` holds EPS-specific styles; `css/datepicker.css`
pairs with `js/bootstrap-datepicker.js`. `less/` contains LESS sources
(currently just the datepicker theme) — edit the compiled CSS, or rebuild it,
don't hand-edit both.

## JSP conventions

- JSTL (`jstl core/fmt`) + SiteMesh decorator tags only.
- Shared fragments live in `WEB-INF/includes/` (`yes_no_select.jsp`,
  `password_with_links.jsp`, …). They are pulled in with
  `<jsp:include page="/WEB-INF/includes/...">` and are **not** rendered standalone —
  `DenyFilter` blocks `/includes/*` at the filter level.
- Root-level pages: `login.jsp` is the only page in the tree that includes
  Bootstrap itself; `passwordsync.jsp` and `configure_jdbc.jsp` are content
  pages that take it from the `default` decorator (`AllJspBootstrapTest` accepts
  either route, but only those two). `index.jsp` is a meta-refresh to the
  `VerifyJDBCConfiguration` servlet. Most feature pages are grouped by area:
  `admin/`, `subadmin/`, `system/`, `nomenu/`. (The SiteMesh exclude
  `/subadminsupport/*` and the `subadminsupport/*` filter mappings exist in
  config only — there is no such directory in the tree.)
- Forms post to `/CamelCase` servlet paths (never to another JSP); servlet
  handlers read parameters, call DAOs/engine services, then set `message` /
  `error` request (or session) attributes and forward back to a JSP.
  Decorators clear those attributes after rendering.
- Use `<c:url value='...'/>` for links/resources (context-path safe).
- Encoding: pages are served UTF-8 via `CharacterEncodingFilter`; keep the
  page `<meta>` charset consistent with it.

## Adding a page

1. Create the JSP under the right area (or root if standalone).
2. If a new servlet backs it: add an `eps.web.servlets[n]` entry and mappings
   to `src/main/resources/application.properties`; for role-restricted areas
   confirm the enclosing `AuthenticationFilter` / `AdminFilter` /
   `SubadminFilter` mappings apply to the URL.
3. Don't add `bootstrap.min.css` to a decorated page — the decorator provides
   it. Standalone pages (root) must include it themselves.
4. `bazel build //src/main/webapp:eps_war` (smoke WAR) and
   `bazel test //:all_jsp_bootstrap_test` (stylesheet/class-name rules).

## WEB-INF inventory

- `web.xml` — Servlet 4.0 container settings (session timeout and welcome
  file); servlet/filter registrations live in `application.properties`.
- `decorators.xml`, `decorators/{default,loggedin,loggedin_nomenu}.jsp` —
  SiteMesh chrome.
- `includes/` — JSP fragments (access control selector, password restriction
  fields, nav menus, …).
- `sitemesh.xml` — SiteMesh filter configuration.
