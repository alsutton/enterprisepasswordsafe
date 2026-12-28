# End-to-end tests

This top-level suite drives the real EPS web application through HtmlUnit. It is
intentionally separate from `src/test/java` (fast unit tests) and from the old,
unwired `src/test/htmlunit` scenarios.

## Run

```bash
bazel test //e2e:framework_smoke_tests --cache_test_results=no --test_output=errors
bazel test //e2e:all --cache_test_results=no --test_output=errors
```

Each test target starts `//:run` in a child JVM. The launcher uses an embedded
Tomcat and a fresh file-backed Derby database in a temporary
`BUILD_WORKSPACE_DIRECTORY`; a free port is selected and `/Login` is polled until
the application is ready. The process and temporary state are cleaned up after
the test class. No externally running EPS server or database is required.

The child is launched from the test runfiles directory so the standalone
launcher can find `src/main/webapp/enterprisepasswordsafe.war`. Do not start
multiple standalone servers in one test JVM: EPS repository and connection-pool
state is process-wide.

## Add a flow test

Add a JUnit 5 class ending in `Tests` under `e2e/src/test/java`, extending
`E2ETestBase`. The `e2e_jupiter_tests` macro in `e2e/tests.bzl` registers it
automatically; each class gets its own server and database.

`EpsBrowser` supplies HTML navigation, form submission, login, radio/checkbox/
select helpers, and form-encoded POSTs for the raw API. Tests should use unique
fixture names, follow actual links/forms where possible, and assert both DOM
state and HTTP status where authorization or API behaviour is involved.

The legacy HtmlUnit tests are useful as a catalogue of scenarios, but their
hard-coded context path, JUnit 4 APIs, shared account mutations, and missing
server lifecycle should not be copied into this suite.
