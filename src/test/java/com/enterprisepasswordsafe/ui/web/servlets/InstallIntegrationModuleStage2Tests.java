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

import com.enterprisepasswordsafe.database.IntegrationModule;
import com.enterprisepasswordsafe.database.IntegrationModuleDAO;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.integration.PasswordChanger;
import com.enterprisepasswordsafe.engine.integration.PasswordChangerProperty;
import org.junit.jupiter.api.BeforeAll;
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
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link InstallIntegrationModuleStage2}: the blank-name guard,
 * the fully-qualified and legacy-short-name class resolution, the module
 * handed to {@link IntegrationModuleDAO#install}, the success message and
 * forward to the integration module list, and the ServletException wrapping
 * of installation failures (which lands the user back on the stage 1 form).
 *
 * <p>The end-to-end test reuses the fixture technique from
 * {@code IntegrationModuleDAOTests} (PR #311): a public static nested
 * {@link PasswordChanger} addressed by its binary name, so the real DAO runs
 * its reflective install path against the embedded Derby database.</p>
 *
 * <p>Non-admin access to {@code /admin/InstallIntegrationModuleStage2} is
 * not retested here: the servlet is mapped under {@code /admin/*}, which the
 * {@code user_is_admin} {@code RoleFilter} guards, and that denial (403
 * before the chain — and therefore before the servlet loads any class or
 * touches any DAO) is already covered by
 * {@code RoleFilterTests#testDeniesSessionWithoutAdminFlagOnAdminAreaFilter}.</p>
 */
@ExtendWith(MockitoExtension.class)
public class InstallIntegrationModuleStage2Tests {

    private static final String FORWARDS_TO = "/admin/IntegrationModules";

    private static final String STAGE1_ERROR_PAGE = "/admin/im_install_stage1.jsp";

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    RequestDispatcher dispatcher;
    @Mock
    HttpSession session;

    private final InstallIntegrationModuleStage2 servlet =
            new InstallIntegrationModuleStage2();

    @BeforeAll
    public static void initialise() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    //---------------- blank names (issue #295, proposal 1)

    /**
     * A request with no {@code im.name} parameter at all must be rejected
     * immediately: no class is loaded and the DAO is never consulted.
     */
    @Test
    public void missingModuleNameIsRejectedBeforeClassLoadingOrInstallation()
            throws Exception {
        // No stubbing: the mock request returns null for "im.name". The
        // distinctive blank-name message proves the guard fired before any
        // class lookup (a lookup of a missing name would instead surface as
        // a ClassNotFoundException), and the DAO must never be consulted.
        try (MockedStatic<IntegrationModuleDAO> daos =
                mockStatic(IntegrationModuleDAO.class)) {

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("An integration module name was not specified.",
                    thrown.getMessage());
            daos.verifyNoInteractions();
            verify(request, never()).getRequestDispatcher(anyString());
        }
    }

    /**
     * An empty {@code im.name} is rejected the same way: the blank check runs
     * before any class loading or DAO installation.
     */
    @Test
    public void emptyModuleNameIsRejectedBeforeClassLoadingOrInstallation()
            throws Exception {
        when(request.getParameter("im.name")).thenReturn("");

        try (MockedStatic<IntegrationModuleDAO> daos =
                mockStatic(IntegrationModuleDAO.class)) {

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("An integration module name was not specified.",
                    thrown.getMessage());
            daos.verifyNoInteractions();
            verify(request, never()).getRequestDispatcher(anyString());
        }
    }

    //---------------- name resolution (issue #295, proposal 2)

    /**
     * A fully qualified module name resolves on the first lookup and is
     * installed under the submitted name and the resolved class's binary
     * name.
     */
    @Test
    public void fullyQualifiedModuleNameIsInstalledUnderItsResolvedClassName()
            throws Exception {
        String moduleName = ServletTestModule.class.getName();
        when(request.getParameter("im.name")).thenReturn(moduleName);
        IntegrationModuleDAO dao = mock(IntegrationModuleDAO.class);
        when(request.getSession(true)).thenReturn(session);
        when(request.getRequestDispatcher(FORWARDS_TO)).thenReturn(dispatcher);

        try (MockedStatic<IntegrationModuleDAO> daos =
                mockStatic(IntegrationModuleDAO.class)) {
            daos.when(IntegrationModuleDAO::getInstance).thenReturn(dao);

            servlet.doPost(request, response);
        }

        ArgumentCaptor<IntegrationModule> installed =
                ArgumentCaptor.forClass(IntegrationModule.class);
        verify(dao).install(installed.capture());
        assertEquals(moduleName, installed.getValue().getName(),
                "The module must be stored under the name the administrator submitted.");
        assertEquals(ServletTestModule.class.getName(),
                installed.getValue().getClassName(),
                "The module must be stored under the resolved class's binary name.");
    }

    /**
     * Characterisation (issue #295, proposal 2 — short-name resolution): the
     * servlet's fallback for a short module name prepends the legacy package
     * {@code com.enterprisepasswordsafe.passwordsafe.integration.integrators}
     * — but no class lives in that package in this codebase: it is the
     * pre-modernisation EPS package layout, renamed away. Short-name
     * resolution therefore always fails, even for a module name that would
     * have resolved in EPS 1.x; only fully qualified names can be installed.
     *
     * <p>This cannot be exercised as a success path: no fixture class can be
     * placed in the legacy package (it would require a main-source change,
     * which this issue's tests-only mandate forbids), and {@code
     * Class.forName} is native, so Mockito's inline mock maker cannot stub
     * the lookup either. The dead fallback branch is characterised here
     * rather than fixed.</p>
     */
    @Test
    public void shortModuleNameFailsBecauseTheLegacyIntegratorPackageIsAbsent()
            throws Exception {
        // A name shaped like a real EPS 1.x integrator; the legacy package it
        // used to live in no longer exists, so both lookups must fail.
        when(request.getParameter("im.name")).thenReturn("LdapPasswordChanger");

        try (MockedStatic<IntegrationModuleDAO> daos =
                mockStatic(IntegrationModuleDAO.class)) {

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("The integration module is unavailable at the current time.",
                    thrown.getMessage());
            // The swallowed second-lookup exception is not the cause: the
            // servlet reports the first (exact-name) lookup failure.
            assertTrue(thrown.getCause() instanceof ClassNotFoundException,
                    "The failure must carry the class-loading cause, got: "
                            + thrown.getCause());
            assertEquals("LdapPasswordChanger", thrown.getCause().getMessage());
            daos.verifyNoInteractions();
        }
    }

    /**
     * When a fully qualified module name resolves on neither the exact
     * lookup nor the legacy-prefixed retry, the servlet throws a
     * ServletException and installs nothing. The cause is the <em>first</em>
     * lookup's ClassNotFoundException — the retry's exception is swallowed
     * (characterisation of the current behaviour).
     */
    @Test
    public void unknownModuleNameFailsBothLookupsAndInstallsNothing()
            throws Exception {
        try (MockedStatic<IntegrationModuleDAO> daos =
                mockStatic(IntegrationModuleDAO.class)) {
            when(request.getParameter("im.name"))
                    .thenReturn("com.example.integration.NoSuchModule");
            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("The integration module is unavailable at the current time.",
                    thrown.getMessage());
            assertTrue(thrown.getCause() instanceof ClassNotFoundException,
                    "The failure must carry the class-loading cause, got: "
                            + thrown.getCause());
            assertEquals("com.example.integration.NoSuchModule",
                    thrown.getCause().getMessage(),
                    "The cause must be the exact-name lookup failure.");

            daos.verifyNoInteractions();
        }
    }

    //---------------- success path (issue #295, proposal 3)

    /**
     * A successful installation stores the module, records the success
     * message on the session and forwards to the integration module list.
     */
    @Test
    public void successfulInstallationSetsTheSuccessMessageAndForwardsToIntegrationModules()
            throws Exception {
        when(request.getParameter("im.name")).thenReturn(ServletTestModule.class.getName());
        IntegrationModuleDAO dao = mock(IntegrationModuleDAO.class);
        when(request.getSession(true)).thenReturn(session);
        when(request.getRequestDispatcher(FORWARDS_TO)).thenReturn(dispatcher);

        try (MockedStatic<IntegrationModuleDAO> daos =
                mockStatic(IntegrationModuleDAO.class)) {
            daos.when(IntegrationModuleDAO::getInstance).thenReturn(dao);

            servlet.doPost(request, response);
        }

        verify(dao).install(any(IntegrationModule.class));
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "The module has been installed.");
        verify(dispatcher).forward(request, response);
    }

    //---------------- failure path (issue #295, proposal 4)

    /**
     * An installation failure becomes a ServletException carrying the DAO's
     * exception, no success message or forward happens, and the servlet's
     * error page hook lands the user back on the stage 1 install form.
     */
    @Test
    public void installationFailureBecomesServletExceptionWithTheStage1ErrorPage()
            throws Exception {
        SQLException failure = new SQLException("the intmodules insert failed");
        when(request.getParameter("im.name")).thenReturn(ServletTestModule.class.getName());
        IntegrationModuleDAO dao = mock(IntegrationModuleDAO.class);
        doThrow(failure).when(dao).install(any(IntegrationModule.class));

        ServletException thrown;
        try (MockedStatic<IntegrationModuleDAO> daos =
                mockStatic(IntegrationModuleDAO.class)) {
            daos.when(IntegrationModuleDAO::getInstance).thenReturn(dao);

            thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));
        }

        assertEquals("The integration module is unavailable at the current time.",
                thrown.getMessage());
        assertSame(failure, thrown.getCause(),
                "The DAO's failure must be preserved as the cause.");
        assertEquals(STAGE1_ERROR_PAGE, servlet.getErrorPage(request),
                "Failures must land the user back on the stage 1 install form.");
        verify(request, never()).getRequestDispatcher(anyString());
    }

    //---------------- end to end against the embedded database

    /**
     * The full path through the real {@link IntegrationModuleDAO}: the
     * module's own {@link PasswordChanger#install(Connection)} callback runs
     * first with a live database connection, then the module is stored under
     * the submitted name and the resolved class's binary name.
     */
    @Test
    public void installationRunsTheModulesInstallerAndStoresTheModule()
            throws Exception {
        String moduleName = ServletTestModule.class.getName();
        when(request.getParameter("im.name")).thenReturn(moduleName);
        when(request.getSession(true)).thenReturn(session);
        when(request.getRequestDispatcher(FORWARDS_TO)).thenReturn(dispatcher);
        ServletTestModule.CALL_LOG.clear();
        ServletTestModule.connectionUsableWhenInstalled = false;

        servlet.doPost(request, response);

        assertEquals(List.of("install"), ServletTestModule.CALL_LOG,
                "The module's installer callback must run exactly once.");
        assertTrue(ServletTestModule.connectionUsableWhenInstalled,
                "The installer must be handed an open database connection.");

        List<IntegrationModule> installed = IntegrationModuleDAO.getInstance()
                .getAll().stream()
                .filter(module -> moduleName.equals(module.getClassName()))
                .toList();
        assertEquals(1, installed.size(),
                "Exactly one module row must have been stored.");
        assertEquals(moduleName, installed.get(0).getName(),
                "The stored module must carry the submitted name.");
        assertEquals(moduleName, installed.get(0).getClassName(),
                "The stored module must carry the resolved class name.");
        verify(dispatcher).forward(request, response);
    }

    //---------------- misc

    @Test
    public void getServletInfoDescribesTheInstallation() {
        assertEquals(
                "Installs a specified integration module and forwards the user to the configuration page.",
                servlet.getServletInfo());
    }

    /**
     * A minimal {@link PasswordChanger} addressed by its binary name — the
     * same fixture technique as {@code IntegrationModuleDAOTests} (PR #311):
     * the DAO reflects over the stored class name, so a public static nested
     * class of this test is a fully functional integration module for the
     * embedded database.
     */
    public static class ServletTestModule implements PasswordChanger {

        /**
         * Lifecycle callbacks, in order. Static because the DAO creates
         * changer instances reflectively, so the only way to observe them is
         * through shared test state.
         */
        static final List<String> CALL_LOG =
                Collections.synchronizedList(new ArrayList<>());

        /**
         * Whether the connection handed to {@link #install(Connection)} was
         * still usable.
         */
        static volatile boolean connectionUsableWhenInstalled;

        @Override
        public void install(final Connection conn) {
            CALL_LOG.add("install");
            boolean usable = false;
            if (conn != null) {
                try {
                    usable = !conn.isClosed();
                } catch (SQLException sqle) {
                    usable = false;
                }
            }
            connectionUsableWhenInstalled = usable;
        }

        @Override
        public void uninstall(final Connection conn) {
            CALL_LOG.add("uninstall");
        }

        @Override
        public List<PasswordChangerProperty> getProperties() {
            return List.of();
        }

        @Override
        public void changePassword(final Connection conn,
                final Map<String, String> pluginProperties,
                final Map<String, String> passwordProperties,
                final String script) {
            // Never invoked by the servlet under test.
        }

        @Override
        public void rollbackChange(final Connection conn,
                final Map<String, String> pluginProperties,
                final Map<String, String> passwordProperties,
                final String script) {
            // Never invoked by the servlet under test.
        }
    }
}