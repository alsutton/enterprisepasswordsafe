"""Test target factory for the top-level browser end-to-end suite.

Each test class runs in its own Bazel test process. The framework starts a
standalone EPS child process, so tests do not share a server or database with
other test targets.
"""

load("@rules_java//java:defs.bzl", "java_test")

_E2E_TEST_DEPS = [
    ":framework",
    "//:junit5_runner",
    "@maven//:net_sourceforge_htmlunit_htmlunit",
    "@maven//:org_junit_jupiter_junit_jupiter_api",
    "@maven//:org_junit_jupiter_junit_jupiter_engine",
]

_JUPITER_RUNNER_CLASS = "com.enterprisepasswordsafe.testing.JupiterClassRunner"
_TEST_SRC_PREFIX = "src/test/java/"
_TEST_SRC_SUFFIX = ".java"


def _test_class_from_src(src):
    package_path = src[len(_TEST_SRC_PREFIX):-len(_TEST_SRC_SUFFIX)]
    return package_path.replace("/", ".")


def _test_target_name(test_class):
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


def e2e_jupiter_tests(test_srcs):
    """Creates one JUnit 5 java_test target for each supplied test source."""
    names_seen = {}
    for src in test_srcs:
        test_class = _test_class_from_src(src)
        name = _test_target_name(test_class)
        if name in names_seen:
            fail("E2E test target name '" + name + "' is used by both " +
                 names_seen[name] + " and " + test_class + ".")
        names_seen[name] = test_class

        java_test(
            name = name,
            srcs = [src],
            main_class = _JUPITER_RUNNER_CLASS,
            use_testrunner = False,
            # JupiterClassRunner accepts the class as its sole argument.
            args = [test_class],
            deps = _E2E_TEST_DEPS,
            # //:run carries the complete WAR in its data runfiles. The
            # framework launches it from this test's runfiles working directory.
            data = ["//:run"],
            # Every target boots its own standalone server and drives it with a
            # browser, which under the parallelism of a full `bazel test //...`
            # run takes most of the 60 seconds a small test is allowed — and a
            # password now costs a 3072 bit RSA key pair to create.
            size = 'medium',
        )
