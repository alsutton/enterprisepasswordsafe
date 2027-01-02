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
    "@maven//:com_sun_mail_javax_mail",
    "@maven//:javax_servlet_javax_servlet_api",
    "@maven//:org_apache_commons_commons_csv",
    "@maven//:org_junit_jupiter_junit_jupiter_api",
    "@maven//:org_junit_jupiter_junit_jupiter_engine",
    "@maven//:org_mockito_mockito_core",
    "@maven//:org_mockito_mockito_junit_jupiter",
    "@maven//:org_springframework_boot_spring_boot",
    "@maven//:org_springframework_spring_core",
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
    # Counts the statements prepared during a block, for tests that hold the
    # number of database round trips a path takes still.
    "src/test/java/com/enterprisepasswordsafe/testing/CountedDatabaseCalls.java",
    # Test-only fixture used to ensure the removed legacy short-name fallback
    # cannot be reintroduced unnoticed.
    "src/test/java/com/enterprisepasswordsafe/passwordsafe/integration/integrators/LegacyIntegrator.java",
]

JUPITER_RUNNER_CLASS = "com.enterprisepasswordsafe.testing.JupiterClassRunner"

# One entry per concrete JUnit 5 test class. Excluded from this list:
#  - EmbeddedDatabaseTestBase (abstract helper, in :test_support)
#  - PasswordTestUtils and the engine.configuration Test* classes (helpers)
#  - InputWaiterTest (contains no tests)
_UNIT_TESTS = {
    "abstract_dal_connection_tests": "com.enterprisepasswordsafe.database.vendorspecific.AbstractDALConnectionTests",
    "access_summaries_tests": "com.enterprisepasswordsafe.database.AccessSummariesTests",
    "abstract_security_entity_tests": "com.enterprisepasswordsafe.database.AbstractSecurityEntityTests",
    "access_control_dao_precedence_tests": "com.enterprisepasswordsafe.database.AccessControlDAOPrecedenceTests",
    "access_control_tests": "com.enterprisepasswordsafe.engine.accesscontrol.AccessControlTests",
    "active_directory_domain_login_module_tests": "com.enterprisepasswordsafe.engine.jaas.ActiveDirectoryDomainLoginModuleTests",
    "add_auth_source_stage2_tests": "com.enterprisepasswordsafe.ui.web.servlets.AddAuthSourceStage2Tests",
    "access_role_dao_tests": "com.enterprisepasswordsafe.database.AccessRoleDAOTests",
    "all_jsp_bootstrap_test": "com.enterprisepasswordsafe.ui.AllJspBootstrapTest",
    "approver_list_dao_tests": "com.enterprisepasswordsafe.database.ApproverListDAOTests",
    "auth_source_form_support_tests": "com.enterprisepasswordsafe.ui.web.servlets.AuthSourceFormSupportTests",
    "authentication_source_configuration_tests": "com.enterprisepasswordsafe.engine.jaas.AuthenticationSourceConfigurationTests",
    "authentication_source_module_factory_tests": "com.enterprisepasswordsafe.engine.jaas.AuthenticationSourceModuleFactoryTests",
    "authentication_source_tests": "com.enterprisepasswordsafe.database.AuthenticationSourceTests",
    "base_active_directory_login_module_tests": "com.enterprisepasswordsafe.engine.jaas.BaseActiveDirectoryLoginModuleTests",
    "base_servlet_tests": "com.enterprisepasswordsafe.ui.web.servlets.BaseServletTests",
    "bootstrap_ui_test": "com.enterprisepasswordsafe.ui.BootstrapUITest",
    "database_cleanup_filter_tests": "com.enterprisepasswordsafe.ui.web.servletfilter.DatabaseCleanupFilterTests",
    "date_formatter_tests": "com.enterprisepasswordsafe.engine.utils.DateFormatterTests",
    "expanded_tamperproof_event_log_entry_tests": "com.enterprisepasswordsafe.database.ExpandedTamperproofEventLogEntryTests",
    "generic_jdbc_connection_information_tests": "com.enterprisepasswordsafe.engine.configuration.GenericJDBCConnectionInformationTests",
    "forward_to_page_servlet_tests": "com.enterprisepasswordsafe.ui.web.servlets.ForwardToPageServletTests",
    "group_access_control_tests": "com.enterprisepasswordsafe.engine.accesscontrol.GroupAccessControlTests",
    "group_access_control_dao_tests": "com.enterprisepasswordsafe.database.GroupAccessControlDAOTests",
    "group_access_role_dao_tests": "com.enterprisepasswordsafe.database.GroupAccessRoleDAOTests",
    "hierarchy_manipulator_tests": "com.enterprisepasswordsafe.engine.nodes.HierarchyManipulatorTests",
    "hierarchy_node_dao_tests": "com.enterprisepasswordsafe.database.HierarchyNodeDAOTests",
    "hierarchy_node_access_rule_dao_no_group_rule_tests": "com.enterprisepasswordsafe.database.HierarchyNodeAccessRuleDAONoGroupRuleTests",
    "hierarchy_node_access_rule_dao_precedence_tests": "com.enterprisepasswordsafe.database.HierarchyNodeAccessRuleDAOPrecedenceTests",
    "importer_servlet_tests": "com.enterprisepasswordsafe.ui.web.servlets.ImporterServletTests",
    "ip_zone_tests": "com.enterprisepasswordsafe.database.IPZoneTests",
    "ldap_filter_escaping_tests": "com.enterprisepasswordsafe.engine.jaas.LDAPFilterEscapingTests",
    "legacy_hex_storage_upgrade_test": "com.enterprisepasswordsafe.database.schema.LegacyHexStorageUpgradeTest",
    "log_event_mailer_tests": "com.enterprisepasswordsafe.engine.logging.LogEventMailerTests",
    "log_event_parser_tests": "com.enterprisepasswordsafe.engine.logging.LogEventParserTests",
    "login_form_test": "com.enterprisepasswordsafe.ui.LoginFormTest",
    "navigation_exception_tests": "com.enterprisepasswordsafe.ui.web.utils.NavigationExceptionTests",
    "password_dao_tests": "com.enterprisepasswordsafe.database.PasswordDAOTests",
    "password_generator_tests": "com.enterprisepasswordsafe.engine.utils.PasswordGeneratorTests",
    "password_hasher_tests": "com.enterprisepasswordsafe.engine.users.PasswordHasherTests",
    "password_importer_tests": "com.enterprisepasswordsafe.engine.passwords.PasswordImporterTests",
    "password_permission_tests": "com.enterprisepasswordsafe.engine.accesscontrol.PasswordPermissionTests",
    "password_restriction_dao_tests": "com.enterprisepasswordsafe.database.PasswordRestrictionDAOTests",
    "password_search_action_tests": "com.enterprisepasswordsafe.database.PasswordSearchActionTests",
    "password_store_manipulator_tests": "com.enterprisepasswordsafe.database.PasswordStoreManipulatorTests",
    "password_utils_tests": "com.enterprisepasswordsafe.engine.utils.PasswordUtilsTests",
    "password_settings_round_trip_tests": "com.enterprisepasswordsafe.database.PasswordSettingsRoundTripTests",
    "passwords_table_upgrade_test": "com.enterprisepasswordsafe.database.schema.PasswordsTableUpgradeTest",
    "raw_api_servlet_tests": "com.enterprisepasswordsafe.ui.web.rawapi.RawApiServletTests",
    "role_filter_tests": "com.enterprisepasswordsafe.ui.web.servletfilter.RoleFilterTests",
    "schema_table_tests": "com.enterprisepasswordsafe.database.schema.SchemaTableTests",
    "schema_version_test": "com.enterprisepasswordsafe.database.schema.SchemaVersionTest",
    "schema_version_upgrade_test": "com.enterprisepasswordsafe.database.schema.SchemaVersionUpgradeTest",
    "search_servlet_tests": "com.enterprisepasswordsafe.ui.web.servlets.SearchServletTests",
    "servlet_navigation_tests": "com.enterprisepasswordsafe.ui.web.servlets.ServletNavigationTests",
    "servlet_utils_tests": "com.enterprisepasswordsafe.ui.web.utils.ServletUtilsTests",
    "sitemap_tests": "com.enterprisepasswordsafe.database.SitemapTests",
    "string_utils_tests": "com.enterprisepasswordsafe.engine.utils.StringUtilsTests",
    "tamperproof_event_log_dao_tests": "com.enterprisepasswordsafe.database.TamperproofEventLogDAOTests",
    "translation_map_tests": "com.enterprisepasswordsafe.database.vendorspecific.TranslationMapTests",
    "user_access_control_tests": "com.enterprisepasswordsafe.engine.accesscontrol.UserAccessControlTests",
    "user_access_control_dao_tests": "com.enterprisepasswordsafe.database.UserAccessControlDAOTests",
    "user_classifier_tests": "com.enterprisepasswordsafe.engine.users.UserClassifierTests",
    "user_dao_tests": "com.enterprisepasswordsafe.database.UserDAOTests",
    "user_password_encryption_handler_tests": "com.enterprisepasswordsafe.engine.users.UserPasswordEncryptionHandlerTests",
    "users_table_upgrade_test": "com.enterprisepasswordsafe.database.schema.UsersTableUpgradeTest",
    "welcome_filter_tests": "com.enterprisepasswordsafe.ui.web.servletfilter.WelcomeFilterTests",
}

# Test classes whose tests read files from the webapp source tree.
_WEBAPP_TESTS = [
    "all_jsp_bootstrap_test",
    "bootstrap_ui_test",
    "forward_to_page_servlet_tests",
    "login_form_test",
]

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
    "com.enterprisepasswordsafe.ui.web.servlets.ForwardToPageServletTests",
    "com.enterprisepasswordsafe.ui.web.servlets.ServletRegistrationCharacterizationTests",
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