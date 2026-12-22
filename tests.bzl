"""JUnit 5 test target factory for Enterprise Password Safe.

The test runner bundled with rules_java only supports JUnit 4, so the unit
tests are executed through com.enterprisepasswordsafe.testing.JupiterClassRunner,
a small JUnit Platform launcher that writes Bazel-compatible JUnit XML to
$XML_OUTPUT_FILE. Each concrete test class gets its own java_test target,
created by eps_jupiter_tests().
"""

load("@rules_java//java:defs.bzl", "java_test")

# Dependencies shared by all unit tests.
TEST_DEPS = [
    "//:enterprise_password_safe",
    "@maven//:javax_servlet_javax_servlet_api",
    "@maven//:org_junit_jupiter_junit_jupiter_api",
    "@maven//:org_junit_jupiter_junit_jupiter_engine",
    "@maven//:org_mockito_mockito_core",
    "@maven//:org_mockito_mockito_junit_jupiter",
]

# Shared test helpers (not tests themselves): the embedded-Derby test base,
# its JDBC configuration and password test utilities.
TEST_SUPPORT_SRCS = [
    "src/test/java/com/enterprisepasswordsafe/database/EmbeddedDatabaseTestBase.java",
    "src/test/java/com/enterprisepasswordsafe/engine/configuration/TestConfigurationJDBCConfigurationRepository.java",
    "src/test/java/com/enterprisepasswordsafe/engine/configuration/TestJDBCConfiguration.java",
    "src/test/java/com/enterprisepasswordsafe/engine/tests/utils/PasswordTestUtils.java",
]

JUPITER_RUNNER_CLASS = "com.enterprisepasswordsafe.testing.JupiterClassRunner"

# One entry per concrete JUnit 5 test class. Excluded from this list:
#  - EmbeddedDatabaseTestBase (abstract helper, in :test_support)
#  - PasswordTestUtils and the engine.configuration Test* classes (helpers)
#  - InputWaiterTest (contains no tests)
_UNIT_TESTS = {
    "access_control_tests": "com.enterprisepasswordsafe.engine.accesscontrol.AccessControlTests",
    "add_auth_source_stage2_tests": "com.enterprisepasswordsafe.ui.web.servlets.AddAuthSourceStage2Tests",
    "all_jsp_bootstrap_test": "com.enterprisepasswordsafe.ui.AllJspBootstrapTest",
    "auth_source_form_support_tests": "com.enterprisepasswordsafe.ui.web.servlets.AuthSourceFormSupportTests",
    "authentication_source_module_factory_tests": "com.enterprisepasswordsafe.engine.jaas.AuthenticationSourceModuleFactoryTests",
    "authentication_source_tests": "com.enterprisepasswordsafe.database.AuthenticationSourceTests",
    "bootstrap_ui_test": "com.enterprisepasswordsafe.ui.BootstrapUITest",
    "date_formatter_tests": "com.enterprisepasswordsafe.engine.utils.DateFormatterTests",
    "expanded_tamperproof_event_log_entry_tests": "com.enterprisepasswordsafe.database.ExpandedTamperproofEventLogEntryTests",
    "group_access_control_tests": "com.enterprisepasswordsafe.engine.accesscontrol.GroupAccessControlTests",
    "group_access_control_dao_tests": "com.enterprisepasswordsafe.database.GroupAccessControlDAOTests",
    "ip_zone_tests": "com.enterprisepasswordsafe.database.IPZoneTests",
    "login_form_test": "com.enterprisepasswordsafe.ui.LoginFormTest",
    "password_dao_tests": "com.enterprisepasswordsafe.database.PasswordDAOTests",
    "password_generator_tests": "com.enterprisepasswordsafe.ui.web.utils.PasswordGeneratorTests",
    "password_hasher_tests": "com.enterprisepasswordsafe.engine.users.PasswordHasherTests",
    "password_importer_tests": "com.enterprisepasswordsafe.engine.passwords.PasswordImporterTests",
    "password_permission_tests": "com.enterprisepasswordsafe.engine.accesscontrol.PasswordPermissionTests",
    "password_restriction_dao_tests": "com.enterprisepasswordsafe.database.PasswordRestrictionDAOTests",
    "password_search_action_tests": "com.enterprisepasswordsafe.database.PasswordSearchActionTests",
    "passwords_table_upgrade_test": "com.enterprisepasswordsafe.database.schema.PasswordsTableUpgradeTest",
    "schema_version_test": "com.enterprisepasswordsafe.database.schema.SchemaVersionTest",
    "sitemap_tests": "com.enterprisepasswordsafe.database.SitemapTests",
    "string_utils_tests": "com.enterprisepasswordsafe.engine.utils.StringUtilsTests",
    "user_access_control_tests": "com.enterprisepasswordsafe.engine.accesscontrol.UserAccessControlTests",
    "user_access_control_dao_tests": "com.enterprisepasswordsafe.database.UserAccessControlDAOTests",
    "user_classifier_tests": "com.enterprisepasswordsafe.engine.users.UserClassifierTests",
    "user_password_encryption_handler_tests": "com.enterprisepasswordsafe.engine.users.UserPasswordEncryptionHandlerTests",
}

# Test classes whose tests read files from the webapp source tree.
_WEBAPP_TESTS = [
    "all_jsp_bootstrap_test",
    "bootstrap_ui_test",
    "login_form_test",
]

def _test_src(test_class):
    parts = test_class.split(".")
    return "src/test/java/" + "/".join(parts[:-1]) + "/" + parts[-1] + ".java"

def eps_jupiter_tests(test_resources = []):
    """Defines one java_test target per JUnit 5 test class.

    Args:
      test_resources: resource files to put on the test runtime classpath
        (glob() is not available in .bzl files, so this is passed in from the
        BUILD file).
    """
    for name, test_class in _UNIT_TESTS.items():
        java_test(
            name = name,
            srcs = [_test_src(test_class)],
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
            data = ["//src/main/webapp:webapp_files"] if name in _WEBAPP_TESTS else [],
        )
