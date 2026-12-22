"""JUnit 5 test target factory for Enterprise Password Safe.

The test runner bundled with rules_java only supports JUnit 4, so the unit
tests are executed through com.enterprisepasswordsafe.testing.JupiterClassRunner,
a small JUnit Platform launcher that writes Bazel-compatible JUnit XML to
$XML_OUTPUT_FILE. Each concrete test class gets its own java_test target,
created by eps_jupiter_tests().

The test targets are discovered from the source tree rather than hand-listed:
the BUILD file globs src/test/java for *Test.java / *Tests.java sources (glob()
is not available in .bzl files, so it is passed in) and this macro derives the
fully-qualified class name and the target name (lower-snake-case of the class
simple name) from each path. Adding a test class therefore means adding one
source file and nothing else - with two exceptions handled below: tests that
read the webapp source tree must be listed in _WEBAPP_TEST_CLASSES, and helper
files that happen to end in Test(s).java must be listed in
_TEST_CLASS_EXCLUSIONS.
"""

load("@rules_java//java:defs.bzl", "java_test")

# Dependencies shared by all unit tests.
TEST_DEPS = [
    "//:enterprise_password_safe",
    "@maven//:org_junit_jupiter_junit_jupiter_api",
    "@maven//:org_junit_jupiter_junit_jupiter_engine",
    "@maven//:org_mockito_mockito_core",
    "@maven//:org_mockito_mockito_junit_jupiter",
]

# Shared test helpers (not tests themselves): the embedded-Derby test base,
# its JDBC configuration and password test utilities. These are compiled into
# the :test_support library, and their file names do not match the
# *Test.java/*Tests.java test glob, so they never become test targets.
TEST_SUPPORT_SRCS = [
    "src/test/java/com/enterprisepasswordsafe/database/EmbeddedDatabaseTestBase.java",
    "src/test/java/com/enterprisepasswordsafe/engine/configuration/TestConfigurationJDBCConfigurationRepository.java",
    "src/test/java/com/enterprisepasswordsafe/engine/configuration/TestJDBCConfiguration.java",
    "src/test/java/com/enterprisepasswordsafe/engine/tests/utils/PasswordTestUtils.java",
]

JUPITER_RUNNER_CLASS = "com.enterprisepasswordsafe.testing.JupiterClassRunner"

# Source files matched by the test glob that are not test classes and must
# not become java_test targets. Anything added here is worth a comment: a
# helper that merely happens to end in Test(s).java (an abstract base, an
# interactive helper) would otherwise fail as a test target.
_TEST_CLASS_EXCLUSIONS = [
    # Interactive input helper; contains no tests.
    "src/test/java/com/enterprisepasswordsafe/engine/scripting/InputWaiterTest.java",
]

# Test classes whose tests read files from the webapp source tree; they need
# the webapp files on their runfiles (see //src/main/webapp:webapp_files).
_WEBAPP_TEST_CLASSES = [
    "com.enterprisepasswordsafe.ui.AllJspBootstrapTest",
    "com.enterprisepasswordsafe.ui.BootstrapUITest",
    "com.enterprisepasswordsafe.ui.LoginFormTest",
]

_TEST_SRC_PREFIX = "src/test/java/"

_TEST_SRC_SUFFIX = ".java"

def _test_class_from_src(src):
    """Maps src/test/java/com/foo/BarTests.java to com.foo.BarTests."""
    package_path = src[len(_TEST_SRC_PREFIX):-len(_TEST_SRC_SUFFIX)]
    return package_path.replace("/", ".")

def _test_target_name(test_class):
    """Maps com.foo.BarTests to bar_tests (acronym-aware camelCase -> snake_case).

    A word boundary is inserted at a lower/digit-to-upper transition and at
    the end of an acronym run, so BootstrapUITest -> bootstrap_ui_test and
    GroupAccessControlDAOTests -> group_access_control_dao_tests.
    """
    simple_name = test_class.split(".")[-1]
    name = []
    for i in range(len(simple_name)):
        char = simple_name[i]
        if char.isupper():
            previous = simple_name[i - 1] if i > 0 else ""
            following = simple_name[i + 1] if i + 1 < len(simple_name) else ""
            if previous.islower() or previous.isdigit() or \
                    (previous.isupper() and following.islower()):
                name.append("_")
        name.append(char.lower())
    return "".join(name)

def eps_jupiter_tests(test_srcs, test_resources = []):
    """Defines one java_test target per JUnit 5 test class.

    Args:
      test_srcs: the test source files, globbed from the BUILD file (glob() is
        not available in .bzl files):
        glob(["src/test/java/**/*Test.java", "src/test/java/**/*Tests.java"]).
      test_resources: resource files to put on the test runtime classpath.
    """
    names_seen = {}
    for src in test_srcs:
        if src in _TEST_CLASS_EXCLUSIONS:
            continue

        test_class = _test_class_from_src(src)
        name = _test_target_name(test_class)
        if name in names_seen:
            fail(
                "Test target name '" + name + "' was derived from both " +
                names_seen[name] + " and " + test_class +
                "; rename one of the test classes so their target names differ.",
            )
        names_seen[name] = test_class

        java_test(
            name = name,
            srcs = [src],
            # Run via the JUnit 5 runner instead of the bundled JUnit 4 runner.
            main_class = JUPITER_RUNNER_CLASS,
            use_testrunner = False,
            # The runner reads the test class from this system property
            # (java_test has no "arguments" attribute).
            jvm_flags = ["-Deps.test.class=" + test_class],
            # Test resources (e.g. the Mockito inline mock-maker configuration)
            # must be on the test runtime classpath.
            resources = test_resources,
            deps = [
                "//:junit5_runner",
                "//:test_support",
            ] + TEST_DEPS,
            # Some tests inspect the webapp source tree directly.
            data = ["//src/main/webapp:webapp_files"] if test_class in _WEBAPP_TEST_CLASSES else [],
        )