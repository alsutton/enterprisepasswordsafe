/*
 * Copyright (c) 2001-2027 Al Sutton
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

package com.enterprisepasswordsafe.ui.web.servlets;

import com.enterprisepasswordsafe.database.AccessControledObject;
import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.database.dbpool.DatabasePoolFactory;
import com.enterprisepasswordsafe.database.IntegrationModule;
import com.enterprisepasswordsafe.database.IntegrationModuleConfigurationDAO;
import com.enterprisepasswordsafe.database.IntegrationModuleDAO;
import com.enterprisepasswordsafe.database.IntegrationModuleScript;
import com.enterprisepasswordsafe.database.IntegrationModuleScriptDAO;
import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.database.PasswordDAO;
import com.enterprisepasswordsafe.database.PasswordRestriction;
import com.enterprisepasswordsafe.database.PasswordRestrictionDAO;
import com.enterprisepasswordsafe.database.TamperproofEventLogDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserAccessControlDAO;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.accesscontrol.AccessControl;
import com.enterprisepasswordsafe.engine.accesscontrol.PasswordPermission;
import com.enterprisepasswordsafe.engine.Repositories;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.integration.PasswordChanger;
import com.enterprisepasswordsafe.engine.integration.PasswordChangerProperty;
import com.enterprisepasswordsafe.engine.passwords.AuditingLevel;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import com.enterprisepasswordsafe.engine.utils.PasswordGenerator;
import com.enterprisepasswordsafe.ui.web.servletfilter.DatabaseCleanupFilter;
import com.enterprisepasswordsafe.ui.web.utils.ServletPaths;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.RequestDispatcher;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.IntPredicate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link RandomizePassword}: the servlet that replaces a stored
 * password with a freshly generated one. The happy paths run against the real
 * embedded Derby database, so the generated password, the audit trail and the
 * forward to Explorer are all asserted on real state.
 *
 * <p>Characterisations of the request and transaction behaviour, pinned so
 * that any change is a deliberate one:</p>
 * <ul>
 * <li>Every failure — including the access-control ServletExceptions thrown
 * by {@link com.enterprisepasswordsafe.ui.web.servlets.utils.AccessControlFetcher}
 * — is caught by the single {@code catch (Exception)} in doPost() and
 * re-thrown as {@code ServletException("There was a problem talking to the
 * system holding the password.", cause)}. A missing password is rejected with
 * a controlled {@code ServletException} rather than being dereferenced.</li>
 * <li>With a script attached to the password, the configured
 * {@link PasswordChanger} runs before the database update and receives the
 * username, location, old and new password properties. (Historically this
 * path was unreachable because {@link IntegrationModuleConfigurationDAO#getProperties}
 * dereferenced a null password and threw a {@link NullPointerException};
 * issue #368 fixed the DAO.)</li>
 * <li>The servlet disables auto-commit before integration-script, password
 * update and audit work. {@link DatabaseCleanupFilter} commits that
 * transaction when the request completes normally and rolls it back when the
 * request fails, so no partial change is committed by cleanup.</li>
 * </ul>
 */
@ExtendWith(MockitoExtension.class)
public class RandomizePasswordTests {

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;
    @Mock
    RequestDispatcher dispatcher;

    private RandomizePassword servlet;
    private DatabasePoolFactory originalPoolFactory;

    /**
     * Every {@link PasswordChanger#changePassword} callback the recording
     * changer received. Static because the integration module DAO creates
     * changer instances reflectively, so the only way to observe them is
     * through shared test state.
     */
    private static final List<String> CHANGER_CALLS =
            Collections.synchronizedList(new ArrayList<>());

    /**
     * The password-properties map handed to the changer, per call.
     */
    private static final List<Map<String, String>> PASSWORD_PROPERTIES_SEEN =
            Collections.synchronizedList(new ArrayList<>());

    private static final String DELETE_CONFIGURATION_SQL = "DELETE FROM intmodules_conf";
    private static final String DELETE_SCRIPTS_SQL = "DELETE FROM intmodules_scripts";
    private static final String DELETE_MODULES_SQL = "DELETE FROM intmodules";

    private static final String EVENT_LOG_MESSAGES_SQL =
            "SELECT event FROM event_log WHERE item_id = ?";

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @BeforeEach
    public void resetStateAndClearIntegrationTables() throws SQLException {
        servlet = new RandomizePassword();

        // The embedded database is shared by every test method of this class,
        // so each test starts with no installed integration modules: wiping
        // the three integration tables keeps the script fixture of one test
        // from leaking into the next.
        runResultlessSQL(DELETE_CONFIGURATION_SQL);
        runResultlessSQL(DELETE_SCRIPTS_SQL);
        runResultlessSQL(DELETE_MODULES_SQL);

        CHANGER_CALLS.clear();
        PASSWORD_PROPERTIES_SEEN.clear();
    }

    @BeforeEach
    public void reportTheTestPoolAsConfigured() {
        // forceTestingConfiguration() registers the "pwsafe" pool with the
        // DBCP driver directly, so the filter must be told that it is usable.
        originalPoolFactory = Repositories.databasePoolFactory;
        Repositories.databasePoolFactory = new DatabasePoolFactory() {
            @Override
            public boolean isConfigured() {
                return true;
            }
        };
    }

    @AfterEach
    public void restorePoolFactory() {
        Repositories.databasePoolFactory = originalPoolFactory;
    }

    //------------------------
    // Proposal 1: the request fails before anything is generated, updated or
    // audited when the password id is missing, the password is gone, or the
    // caller holds no modify rights.
    //------------------------

    @Test
    public void missingPasswordIdFailsBeforeGenerationUpdateOrAudit() throws Exception {
        User admin = adminUser();
        String runId = uniqueRunId();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        List<String> auditBaseline = eventLogMessages(passwordId);

        logInAs(admin);
        // No "id" request parameter is stubbed, so getParameter("id") returns
        // null: there is no access control for a null item id.

        ServletException ex = assertThrows(ServletException.class,
                () -> doPost());

        assertEquals("There was a problem talking to the system holding the password.",
                ex.getMessage());
        assertInstanceOf(ServletException.class, ex.getCause());
        assertEquals("You do not have access to this password.", ex.getCause().getMessage());

        // Nothing was generated, updated or audited, and no forward happened.
        Password stored = PasswordDAO.getInstance().getById(admin, passwordId);
        assertEquals("p" + runId, stored.getPassword());
        assertEquals(auditBaseline, eventLogMessages(passwordId));
        verify(dispatcher, never()).forward(any(), any());
    }

    @Test
    public void missingPasswordIsRejectedWithControlledServletException() throws Exception {
        User admin = adminUser();
        String runId = uniqueRunId();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);

        // Remove the password row but leave the admin's user access control
        // in place (no foreign key links the two): the servlet finds modify
        // access, then the password lookup returns null.
        runResultlessSQL("DELETE FROM passwords WHERE password_id = ?", passwordId);

        logInAs(admin);
        when(request.getParameter("id")).thenReturn(passwordId);

        ServletException ex = assertThrows(ServletException.class,
                () -> doPost());

        assertEquals("There was a problem talking to the system holding the password.",
                ex.getMessage());
        assertInstanceOf(ServletException.class, ex.getCause());
        assertEquals("The specified password was not found.", ex.getCause().getMessage());

        assertNull(PasswordDAO.getInstance().getById(admin, passwordId));
        verify(dispatcher, never()).forward(any(), any());
    }

    @Test
    public void readOnlyAccessFailsBeforeGenerationUpdateOrAudit() throws Exception {
        User admin = adminUser();
        String runId = uniqueRunId();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        List<String> auditBaseline = eventLogMessages(passwordId);

        // A second user with read-only (no modify key) access to the password.
        User readOnlyUser = UserDAO.getInstance().createUser(admin, "reader" + runId,
                "Read Only User", "password" + runId, "reader" + runId + "@example.com");
        Password password = PasswordDAO.getInstance().getById(admin, passwordId);
        UserAccessControlDAO.getInstance().create(readOnlyUser, password, PasswordPermission.READ);

        logInAs(readOnlyUser);
        when(request.getParameter("id")).thenReturn(passwordId);

        ServletException ex = assertThrows(ServletException.class,
                () -> doPost());

        // Characterisation: the fetcher's own ServletException is wrapped by
        // the servlet's catch-all rather than propagating on its own.
        assertEquals("There was a problem talking to the system holding the password.",
                ex.getMessage());
        assertInstanceOf(ServletException.class, ex.getCause());
        assertEquals("You do not have modification rights to the password.",
                ex.getCause().getMessage());

        Password stored = PasswordDAO.getInstance().getById(admin, passwordId);
        assertEquals("p" + runId, stored.getPassword());
        assertEquals(auditBaseline, eventLogMessages(passwordId));
        verify(dispatcher, never()).forward(any(), any());
    }

    //------------------------
    // Proposal 2: the happy path uses the password's own restriction, falls
    // back to the migrated restriction when it is absent, updates, audits and
    // forwards to Explorer.
    //------------------------

    @Test
    public void successfulRandomizationUsesThePasswordsRestrictionUpdatesAuditsAndForwardsToExplorer()
            throws Exception {
        User admin = adminUser();
        String runId = uniqueRunId();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        String oldPassword = "p" + runId;

        // A distinctive restriction: its special character set ("#~") shares
        // no character with the migrated restriction's set, so a generated
        // password containing '#' or '~' can only have come from this policy.
        PasswordRestriction restriction = PasswordRestrictionDAO.getInstance()
                .create("rs" + runId, 1, 1, 1, 2, 12, 24, "#~", 0);

        Password password = PasswordDAO.getInstance().getById(admin, passwordId);
        password.setRestrictionId(restriction.getId());
        PasswordDAO.getInstance().update(password, admin);

        // The fixture update above audited once ("Changed the password").
        List<String> auditBaseline = eventLogMessages(passwordId);
        assertEquals(1, auditBaseline.size());

        logInAs(admin);
        when(request.getParameter("id")).thenReturn(passwordId);
        when(request.getSession(true)).thenReturn(session);
        when(request.getRequestDispatcher(ServletPaths.getExplorerPath())).thenReturn(dispatcher);

        doPost();

        Password randomized = PasswordDAO.getInstance().getById(admin, passwordId);
        String newPassword = randomized.getPassword();
        assertNotEquals(oldPassword, newPassword,
                "The password must have been replaced");

        // The password's own restriction drove the generation: with
        // startSpecial=true the generator guarantees the first character is
        // special, and the only special characters it can use are "#~".
        assertTrue("#~".indexOf(newPassword.charAt(0)) >= 0,
                "The randomized password must start with a special character from the restriction, got: "
                        + newPassword);
        assertTrue(countOccurrences(newPassword, '#') + countOccurrences(newPassword, '~') >= 2,
                "The randomized password must meet the restriction's minimum special count, got: "
                        + newPassword);
        assertTrue(countMatching(newPassword, Character::isUpperCase) >= 1,
                "The randomized password must meet the restriction's minimum upper case count, got: "
                        + newPassword);
        assertTrue(countMatching(newPassword, Character::isLowerCase) >= 1,
                "The randomized password must meet the restriction's minimum lower case count, got: "
                        + newPassword);
        assertTrue(countMatching(newPassword, Character::isDigit) >= 1,
                "The randomized password must meet the restriction's minimum numeric count, got: "
                        + newPassword);
        assertTrue(newPassword.length() <= 24 && newPassword.length() >= 1,
                "The randomized password must respect the restriction's maximum length, got: "
                        + newPassword);

        // Audited twice more: PasswordStoreManipulator.update() logs "Changed
        // the password" and the servlet itself logs "Randomized the password.".
        List<String> messages = eventLogMessages(passwordId);
        assertEquals(auditBaseline.size() + 2, messages.size(),
                "The randomization must add the update's audit entry and the servlet's own, got: "
                        + messages);
        assertTrue(messages.contains("Randomized the password."));

        // A success message is stored and the request is forwarded to Explorer.
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "The password has been changed.");
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void absentRestrictionFallsBackToTheMigratedRestriction() throws Exception {
        User admin = adminUser();
        String runId = uniqueRunId();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);

        // Point the password at a restriction that does not exist (the schema
        // has no foreign key enforcing restriction_id).
        Password password = PasswordDAO.getInstance().getById(admin, passwordId);
        password.setRestrictionId("rs-missing" + runId);
        PasswordDAO.getInstance().update(password, admin);

        assertNotNull(PasswordRestrictionDAO.getInstance()
                        .getById(PasswordRestriction.MIGRATED_RESTRICTION_ID),
                "The schema seeds the migrated restriction");

        logInAs(admin);
        when(request.getParameter("id")).thenReturn(passwordId);
        when(request.getSession(true)).thenReturn(session);
        when(request.getRequestDispatcher(ServletPaths.getExplorerPath())).thenReturn(dispatcher);

        // The generator is mocked so the restriction the servlet actually
        // selected is directly observable: the migrated restriction can
        // legitimately generate a zero-length password (its minimum length is
        // 0), so asserting on the generated characters alone would be flaky.
        try (MockedStatic<PasswordGenerator> generators = mockStatic(PasswordGenerator.class)) {
            PasswordGenerator generator = mock(PasswordGenerator.class);
            generators.when(PasswordGenerator::getInstance).thenReturn(generator);
            when(generator.generate(any(PasswordRestriction.class), eq(true)))
                    .thenReturn("MigratedFallback#1");

            doPost();

            ArgumentCaptor<PasswordRestriction> usedRestriction =
                    ArgumentCaptor.forClass(PasswordRestriction.class);
            verify(generator).generate(usedRestriction.capture(), eq(true));
            assertEquals(PasswordRestriction.MIGRATED_RESTRICTION_ID,
                    usedRestriction.getValue().getId(),
                    "A missing restriction must fall back to the migrated restriction");
            assertEquals("Default policy", usedRestriction.getValue().getName());
        }

        Password randomized = PasswordDAO.getInstance().getById(admin, passwordId);
        assertEquals("MigratedFallback#1", randomized.getPassword());
        assertTrue(eventLogMessages(passwordId).contains("Randomized the password."));
        verify(dispatcher).forward(request, response);
    }

    //------------------------
    // Proposals 3 and 4: the integration-script path, and failures being
    // wrapped as servlet errors.
    //------------------------

    @Test
    public void integrationScriptForPasswordRunsBeforeThePasswordIsUpdated() throws Exception {
        User admin = adminUser();
        String runId = uniqueRunId();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        String oldPassword = "p" + runId;
        List<String> auditBaseline = eventLogMessages(passwordId);

        // Install an integration module and attach a script to the password.
        IntegrationModule module = new IntegrationModule("rm" + runId,
                RecordingChanger.class.getName());
        IntegrationModuleDAO.getInstance().install(module);
        IntegrationModuleScript script =
                new IntegrationModuleScript(module.getId(), "rs" + runId, "echo randomize");
        IntegrationModuleScriptDAO.getInstance().store(script);
        IntegrationModuleConfigurationDAO.getInstance().store(script, passwordId,
                IntegrationModuleConfigurationDAO.MODULE_CONFIGURED_PARAMETER, "Y");

        logInAs(admin);
        when(request.getParameter("id")).thenReturn(passwordId);
        when(request.getSession(true)).thenReturn(session);
        when(request.getRequestDispatcher(ServletPaths.getExplorerPath())).thenReturn(dispatcher);

        // The generator is mocked so the new password is deterministic and
        // the properties handed to the script are directly observable.
        try (MockedStatic<PasswordGenerator> generators = mockStatic(PasswordGenerator.class)) {
            PasswordGenerator generator = mock(PasswordGenerator.class);
            generators.when(PasswordGenerator::getInstance).thenReturn(generator);
            when(generator.generate(any(PasswordRestriction.class), eq(true)))
                    .thenReturn("Scripted#1");

            doPost();

            // Issue #368 fixed: getProperties(script, password) no longer
            // throws, so the integration script runs before the database
            // update — issue #278's expectation that the script receives the
            // username, location, old and new password properties.
            assertEquals(List.of("changePassword"), CHANGER_CALLS,
                    "The PasswordChanger must have run exactly once, got: " + CHANGER_CALLS);
            assertEquals(1, PASSWORD_PROPERTIES_SEEN.size());
            Map<String, String> seen = PASSWORD_PROPERTIES_SEEN.get(0);
            assertEquals("u" + runId, seen.get(PasswordChanger.USERNAME_PROPERTY));
            assertEquals("l" + runId, seen.get(PasswordChanger.SYSTEM));
            assertEquals(oldPassword, seen.get(PasswordChanger.OLD_PASSWORD));
            assertEquals("Scripted#1", seen.get(PasswordChanger.NEW_PASSWORD));

            // The randomisation then completes: the new password is stored,
            // audited and the request forwarded to Explorer.
            Password stored = PasswordDAO.getInstance().getById(admin, passwordId);
            assertEquals("Scripted#1", stored.getPassword());
            List<String> messages = eventLogMessages(passwordId);
            assertEquals(auditBaseline.size() + 2, messages.size(),
                    "The randomization must add the update's audit entry and the servlet's own, got: "
                            + messages);
            assertTrue(messages.contains("Randomized the password."));
            verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                    "The password has been changed.");
            verify(dispatcher).forward(request, response);
        }
    }

    @Test
    public void daoFailureIsWrappedAsServletErrorWithoutAuditOrForward() throws Exception {
        User admin = adminUser();
        String runId = uniqueRunId();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        String oldPassword = "p" + runId;
        Password password = PasswordDAO.getInstance().getById(admin, passwordId);
        List<String> auditBaseline = eventLogMessages(passwordId);

        SQLException daoFailure = new SQLException("The password store is down");

        logInAs(admin);
        when(request.getParameter("id")).thenReturn(passwordId);

        try (MockedStatic<PasswordDAO> passwordDaos = mockStatic(PasswordDAO.class)) {
            PasswordDAO failingDao = mock(PasswordDAO.class);
            passwordDaos.when(PasswordDAO::getInstance).thenReturn(failingDao);
            when(failingDao.getById(eq(passwordId), any(AccessControl.class)))
                    .thenReturn(password);
            doThrow(daoFailure).when(failingDao)
                    .update(any(Password.class), any(User.class), any(AccessControl.class));

            ServletException ex = assertThrows(ServletException.class,
                    () -> doPost());

            assertEquals("There was a problem talking to the system holding the password.",
                    ex.getMessage());
            assertSame(daoFailure, ex.getCause());
        }

        // The failed DAO update left no trace: the password is unchanged,
        // nothing was audited and nothing was forwarded.
        Password stored = PasswordDAO.getInstance().getById(admin, passwordId);
        assertEquals(oldPassword, stored.getPassword());
        assertEquals(auditBaseline, eventLogMessages(passwordId));
        verify(dispatcher, never()).forward(any(), any());
    }

    @Test
    public void auditFailureRollsBackThePasswordUpdateOnAFreshConnection()
            throws Exception {
        User admin = adminUser();
        String runId = uniqueRunId();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        String oldPassword = "p" + runId;

        // Audit level NONE keeps PasswordStoreManipulator.update() out of the
        // audit log, so the servlet's own audit call is the only one made
        // during the request.
        Password password = PasswordDAO.getInstance().getById(admin, passwordId);
        password.setAuditLevel(AuditingLevel.NONE);
        PasswordDAO.getInstance().update(password, admin);
        assertEquals(0, eventLogMessages(passwordId).size());

        logInAs(admin);
        when(request.getParameter("id")).thenReturn(passwordId);

        Connection requestConnection = BOMFactory.getCurrentConntection();
        SQLException auditFailure = new SQLException("The audit log is unavailable");
        try (MockedStatic<TamperproofEventLogDAO> eventLogs =
                     mockStatic(TamperproofEventLogDAO.class)) {
            TamperproofEventLogDAO failingLog = mock(TamperproofEventLogDAO.class);
            eventLogs.when(TamperproofEventLogDAO::getInstance).thenReturn(failingLog);
            doThrow(auditFailure).when(failingLog).create(anyString(), any(User.class),
                    any(AccessControledObject.class), anyString(), anyBoolean());

            ServletException ex = assertThrows(ServletException.class,
                    () -> doPost());

            assertEquals("There was a problem talking to the system holding the password.",
                    ex.getMessage());
            assertSame(auditFailure, ex.getCause());
        }

        // The failed request went through DatabaseCleanupFilter, which rolled
        // back the open transaction and closed the request connection.
        assertTrue(requestConnection.isClosed(),
                "The cleanup filter must close the failed request's connection");

        // No audit entry was written, and the password read below uses a new
        // connection: the old password must still be stored.
        assertEquals(0, eventLogMessages(passwordId).size());
        Password stored = PasswordDAO.getInstance().getById(admin, passwordId);
        assertEquals(oldPassword, stored.getPassword(),
                "The audit failure must roll back the password update");
    }

    //------------------------
    // Test changer.
    //------------------------

    /**
     * A {@link PasswordChanger} that records every callback, so tests can
     * observe what the servlet's integration-script path actually invoked.
     */
    public static class RecordingChanger implements PasswordChanger {

        @Override
        public void changePassword(final Connection conn,
                                   final Map<String, String> pluginProperties,
                                   final Map<String, String> passwordProperties,
                                   final String script) {
            CHANGER_CALLS.add("changePassword");
            PASSWORD_PROPERTIES_SEEN.add(
                    passwordProperties == null ? null : new HashMap<>(passwordProperties));
        }

        @Override
        public void rollbackChange(final Connection conn,
                                   final Map<String, String> pluginProperties,
                                   final Map<String, String> passwordProperties,
                                   final String script) {
            CHANGER_CALLS.add("rollbackChange");
        }

        @Override
        public List<PasswordChangerProperty> getProperties() {
            return List.of();
        }

        @Override
        public void install(final Connection conn) {
            // No-op: the module only needs to install cleanly.
        }

        @Override
        public void uninstall(final Connection conn) {
            // No-op.
        }
    }

    //------------------------
    // Helpers.
    //------------------------

    /**
     * Runs the servlet through the real request cleanup boundary. This both
     * exercises the production filter and ensures each test starts with a
     * fresh connection after commit or rollback.
     */
    private void doPost() throws Exception {
        new DatabaseCleanupFilter().doFilter(request, response,
                (req, res) -> servlet.doPost((HttpServletRequest) req, (HttpServletResponse) res));
    }

    private User adminUser() throws Exception {
        User admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");
        return admin;
    }

    /**
     * Generates an identifier unique within this test run so fixtures do not
     * interfere with each other (the embedded database is shared by all test
     * methods of this class). Base-36 keeps it short: id-like columns are
     * VARCHAR(20).
     */
    private String uniqueRunId() {
        return Long.toString(System.nanoTime(), Character.MAX_RADIX);
    }

    /**
     * Puts the given user in the session, as AuthenticationFilter would after
     * a successful login.
     */
    private void logInAs(final User user) {
        when(request.getSession(false)).thenReturn(session);
        when(session.getAttribute(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE))
                .thenReturn(user);
    }

    private static List<String> eventLogMessages(final String itemId) throws SQLException {
        List<String> messages = new ArrayList<>();
        try (PreparedStatement ps = BOMFactory.getCurrentConntection()
                .prepareStatement(EVENT_LOG_MESSAGES_SQL)) {
            ps.setString(1, itemId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    messages.add(rs.getString(1));
                }
            }
        }
        return messages;
    }

    private static void runResultlessSQL(final String sql, final String... parameters)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(sql)) {
            for (int i = 0; i < parameters.length; i++) {
                ps.setString(i + 1, parameters[i]);
            }
            ps.execute();
        }
    }

    private static int countOccurrences(final String text, final char character) {
        int count = 0;
        for (char c : text.toCharArray()) {
            if (c == character) {
                count++;
            }
        }
        return count;
    }

    private static long countMatching(final String text, final IntPredicate predicate) {
        return text.chars().filter(predicate).count();
    }
}