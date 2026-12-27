# Spring Boot web configuration

EPS remains a Servlet 4.0 web application. Spring Boot is used to configure the
container; the existing servlet and filter implementations still handle
requests. `EpsApplication` extends `SpringBootServletInitializer`, imports
`EpsWebConfiguration`, and binds `EpsWebProperties`. It does not component-scan
the engine, enable Spring MVC, or replace EPS authentication and authorization
with Spring Security.

## Servlet and filter registrations

`src/main/resources/application.properties` is the registry for servlet and
filter registrations. `WEB-INF/web.xml` retains container settings such as the
session timeout and welcome-file list.

Each indexed `eps.web.servlets[n]` entry has:

- `name`: the unique servlet registration name;
- `class-name`: the existing `HttpServlet` implementation;
- `mappings[n]`: one or more URL patterns; and
- optional `init-parameters.<name>` entries, passed to the servlet's existing
  `getInitParameter` calls.

Filters use the same fields under `eps.web.filters[n]`, plus `order`. For
example:

```properties
eps.web.servlets[96].name=CreateGroup
eps.web.servlets[96].class-name=com.enterprisepasswordsafe.ui.web.servlets.ForwardToPageServlet
eps.web.servlets[96].mappings[0]=/admin/CreateGroup
eps.web.servlets[96].init-parameters.jsp=/admin/new_group.jsp

eps.web.filters[2].name=AdminFilter
eps.web.filters[2].class-name=com.enterprisepasswordsafe.ui.web.servletfilter.RoleFilter
eps.web.filters[2].order=3
eps.web.filters[2].mappings[0]=/admin/*
eps.web.filters[2].init-parameters.requiredSessionAttribute=user_is_admin
eps.web.filters[2].init-parameters.areaName=admin
```

A servlet can have multiple mappings (for example, `ProfileServlet` retains
both `/nomenu/Profile` and `/system/Profile`). Spring Boot's relaxed binding
also accepts the `initparameters.` form. The registrar rejects duplicate
servlet/filter names and conflicting servlet URL mappings.

The raw `/api/*` endpoints remain outside the UI session filters and continue
to authenticate themselves from request parameters. JSP forwarding, SiteMesh
decoration, and the existing filter authentication/authorization checks are
unchanged.

## Filter ordering

Filters are registered in ascending `eps.web.filters[n].order` order. The
values are part of the request-pipeline contract, not merely list positions:

1. `CharacterEncodingFilter`
2. `AuthenticationFilter`
3. `AdminFilter` (the parameterized `RoleFilter`)
4. `SubadminFilter` (the parameterized `RoleFilter`)
5. `DenyFilter`
6. `HeaderParameterFilter`
7. `WelcomeFilter`
8. `ErrorCatcherFilter`
9. `DatabaseCleanupFilter`
10. `Sitemesh`

Do not reorder these entries. In particular, `DatabaseCleanupFilter` must
retain its commit-on-normal-completion and rollback-on-exception behavior, and
SiteMesh must remain last. `ServletRegistrationCharacterizationTests` checks
the registrations and filter order against the checked-in legacy manifest.

## Compatibility and the Jakarta migration

The current dependencies are Spring Boot **2.7.18** and Spring **5.3.31**,
selected because they support the existing `javax.servlet` API and Tomcat 9.
Spring Boot's default error-page filter is disabled so EPS retains its own
`ErrorCatcherFilter` behavior.

Spring Boot 3 / Spring 6 is a separate migration, not a property-only upgrade:
it uses the Jakarta namespace and requires coordinated changes to the servlet
API usage, Tomcat version, JSP/JSTL and SiteMesh integration, and deployment
configuration. Do not upgrade these dependencies independently of that work.

## Verification

Useful checks after changing registrations are:

```bash
bazel test //:servlet_registration_characterization_tests \
  //:eps_web_configuration_tests //:forward_to_page_servlet_tests \
  //:all_jsp_bootstrap_test
bazel build //...
bazel test //...
bazel run //:run
```

The standalone smoke check should confirm Spring Boot startup, JSP/SiteMesh
rendering, database initialization, and login on the configured port.
