# Test suite — AGENTS.md

Scope: `src/test` (JUnit 5 unit tests, plus unwired HtmlUnit integration tests).

## How tests run under Bazel

- Unit tests are **JUnit 5**, but Bazel's bundled `java_test` runner only knows
  JUnit 4 — so every test class runs through a custom launcher,
  `com.enterprisepasswordsafe.testing.JupiterClassRunner` (writes
  Bazel-compatible JUnit XML to `$XML_OUTPUT_FILE`).
- `tests.bzl` generates the `java_test` targets via `eps_jupiter_tests()`. The
  registry is the hard-coded `_UNIT_TESTS` dict:
  **a new test class does not exist to Bazel until you add it there**, and
  `bazel test //...` will silently skip it otherwise.
- Helpers that are not tests live in `TEST_SUPPORT_SRCS` (embedded-Derby base,
  JDBC test configuration, password utilities) and build the `//:test_support`
  library that all tests depend on.
- Shared deps come from `TEST_DEPS` (JUnit 5 API/engine, Mockito core +
  jupiter). Strict deps: reference only what your test directly uses; add to
  `TEST_DEPS` or `BUILD.bazel` rather than relying on transitivity.
- Tests that read the webapp source tree are listed in `_WEBAPP_TESTS` and get
  `data = ["//src/main/webapp:webapp_files"]`; the runfiles working directory
  means the webapp is at `src/main/webapp` relative to cwd (see
  `ui/AllJspBootstrapTest`).

## Adding a test

1. Write `src/test/java/.../YourThingTests.java` (JUnit 5: `org.junit.jupiter`).
   Class/file names end in `Tests`; `EmbeddedDatabaseTestBase`-derived tests
   boot an embedded Derby database.
2. Add `"your_thing_tests": "com.enterprisepasswordsafe.YourThingTests"` to
   `_UNIT_TESTS` in `tests.bzl` (and to `_WEBAPP_TESTS` if it touches the
   webapp tree).
3. `bazel test //:your_thing_tests`.

## Embedded Derby pattern

`EmbeddedDatabaseTestBase.initialise()` (a `@BeforeAll` in the base class) calls
`TestJDBCConfiguration.forceTestingConfiguration()`, which points the EPS at a
temporary embedded Derby database (fresh schema each run) and swaps the
`Repositories` suppliers for test ones. `PasswordDAOTests`,
`UserAccessControlDAOTests` etc. follow this pattern; use it for any test that
touches the DAL, DAOs, or `SchemaVersion`.

- Admin user is always `admin` / `admin`; `getAdminUser()` helper in the base
  class decrypts its access key.
- Derby is picky about identifiers/types — prefer the DAL for DDL instead of
  raw SQL in tests.

## Webapp / JSP checks

`ui/AllJspBootstrapTest` (Bootstrap 3.3.7 only + stylesheet inclusion for every
page and decorator), `ui/BootstrapUITest`, `ui/LoginFormTest` — these keep the
front end consistent. If you add a page, servlet, or decorator, make sure they
pass: `bazel test //:all_jsp_bootstrap_test //:bootstrap_ui_test //:login_form_test`.

## Not in Bazel

`src/test/htmlunit/` contains HtmlUnit integration tests that drive a
**deployed** application against a real database (see `HtmlUnitUtils`). They
are deliberately unwired; do not "fix" this without a deployed test target, and
do not move them under `_UNIT_TESTS`.

## Code conventions

Match existing style (JUnit 5 assertions + Mockito; indentation is mixed
4-space/tab in the tree — follow the file you're editing), and keep the EPS
copyright header on new files. Test resources (e.g. `mockito-extensions` for
the inline mock-maker) live in `src/test/resources` and are placed on the
runtime classpath via `test_resources`.
