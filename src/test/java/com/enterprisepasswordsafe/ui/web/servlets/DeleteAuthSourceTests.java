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

import com.enterprisepasswordsafe.database.AuthenticationSource;
import com.enterprisepasswordsafe.database.AuthenticationSourceDAO;
import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.ConfigurationOption;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.jaas.EPSJAASConfiguration;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.ServletException;
import javax.servlet.ServletConfig;
import javax.servlet.ServletContext;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link DeleteAuthSource}, the servlet behind
 * {@code /admin/DeleteAuthSource}.
 *
 * <p>The mock-based tests cover the servlet's decision table: missing, blank,
 * unknown and default source IDs are rejected without deletion or a success
 * message, unused sources are deleted with a success message and a redirect to
 * {@code /admin/AuthSources}, in-use sources are kept with an error naming
 * every associated user, and SQLExceptions from the DAO or the configuration
 * are wrapped in the deletion error and land on the AuthSources error page via
 * the {@code BaseServlet.service} catch-all.</p>
 *
 * <p>The embedded-Derby tests re-run the interesting paths against the real
 * {@link AuthenticationSourceDAO} to prove the database effect (or the
 * lack of one).</p>
 *
 * <p>Issue proposal 5 (a non-admin request is denied before the servlet
 * runs) is deliberately not duplicated here: {@code /admin/*} is gated by
 * the admin {@code RoleFilter} instance (see the
 * {@code servlet-registration-manifest.tsv} characterisation in
 * {@code ServletRegistrationCharacterizationTests}), and
 * {@code RoleFilterTests.testDeniesSessionWithoutAdminFlagOnAdminAreaFilter}
 * already proves such a request gets a 403 without the filter chain — and
 * therefore without this servlet — running.</p>
 */
@ExtendWith(MockitoExtension.class)
public class DeleteAuthSourceTests {

    private static final String CONTEXT_PATH = "/eps";
    private static final String AUTH_SOURCES_PAGE = "/admin/AuthSources";
    private static final String NOT_FOUND_MESSAGE =
            "The specified authentication source was not found.";
    private static final String DEFAULT_SOURCE_MESSAGE =
            "The source can not be deleted because it is currently the default source.";
    private static final String DELETE_ERROR_MESSAGE =
            "There was a problem deleting the authentication source.";
    private static final String SUCCESS_MESSAGE =
            "The authentication source has been deleted";
    private static final String IN_USE_MESSAGE_PREFIX =
            "The source could not be deleted because it is still in use by the following users ;";

    /**
     * Fixture username for the embedded-Derby tests; application_users.user_id
     * is VARCHAR(20), so keep it within that limit.
     */
    private static final String TEST_USER_ID = "delete-auth-test-u1";

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;

    private final DeleteAuthSource servlet = new DeleteAuthSource();

    /**
     * Boots the embedded Derby database for the DB-backed tests in this
     * class (same pattern as EmbeddedDatabaseTestBase, which is package
     * private to the database tests).
     */
    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    /**
     * Every test starts from an empty auth_sources table and without any of
     * this class's fixture users, so the DB-backed assertions are
     * deterministic regardless of the method execution order.
     */
    @BeforeEach
    public void clearAuthenticationState() throws SQLException {
        AuthenticationSourceDAO dao = AuthenticationSourceDAO.getInstance();
        for (AuthenticationSource source : dao.getAll()) {
            dao.delete(source);
        }
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement()) {
            stmt.executeUpdate(
                    "DELETE FROM application_users WHERE user_id LIKE 'delete-auth-test-%'");
        }
    }

    //------------------------
    // Rejections: unknown and default sources
    //------------------------

    @Test
    public void unknownSourceIdIsRejectedWithoutDeletingAnything() throws Exception {
        AuthenticationSourceDAO dao = mock(AuthenticationSourceDAO.class);
        when(request.getParameter("id")).thenReturn("src-missing");
        when(dao.getById("src-missing")).thenReturn(null);

        try (MockedStatic<AuthenticationSourceDAO> daoStatic = mockStatic(AuthenticationSourceDAO.class)) {
            daoStatic.when(AuthenticationSourceDAO::getInstance).thenReturn(dao);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doGet(request, response));

            assertEquals(NOT_FOUND_MESSAGE, thrown.getMessage());
        }

        verify(dao, never()).getUsernames(any(AuthenticationSource.class));
        verify(dao, never()).delete(any(AuthenticationSource.class));
        verify(session, never()).setAttribute(eq(BaseServlet.MESSAGE_ATTRIBUTE), any());
        verify(response, never()).sendRedirect(any(String.class));
    }

    @Test
    public void defaultSourceIdIsRejectedWithoutDeletingAnything() throws Exception {
        AuthenticationSourceDAO dao = mock(AuthenticationSourceDAO.class);
        when(request.getParameter("id")).thenReturn(AuthenticationSource.DEFAULT_SOURCE_ID);
        when(dao.getById(AuthenticationSource.DEFAULT_SOURCE_ID))
                .thenReturn(AuthenticationSource.DEFAULT_SOURCE);

        try (MockedStatic<AuthenticationSourceDAO> daoStatic = mockStatic(AuthenticationSourceDAO.class);
                MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class)) {
            daoStatic.when(AuthenticationSourceDAO::getInstance).thenReturn(dao);
            configuration
                    .when(() -> ConfigurationDAO.getValue(
                            ConfigurationOption.DEFAULT_AUTHENTICATION_SOURCE_ID))
                    .thenReturn(AuthenticationSource.DEFAULT_SOURCE_ID);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doGet(request, response));

            assertEquals(DEFAULT_SOURCE_MESSAGE, thrown.getMessage());
        }

        verify(dao, never()).getUsernames(any(AuthenticationSource.class));
        verify(dao, never()).delete(any(AuthenticationSource.class));
        verify(response, never()).sendRedirect(any(String.class));
    }

    @Test
    public void syntheticDefaultIsRejectedWhenAnotherSourceIsConfiguredDefault() throws Exception {
        AuthenticationSourceDAO dao = mock(AuthenticationSourceDAO.class);
        when(request.getParameter("id")).thenReturn(AuthenticationSource.DEFAULT_SOURCE_ID);
        when(dao.getById(AuthenticationSource.DEFAULT_SOURCE_ID))
                .thenReturn(AuthenticationSource.DEFAULT_SOURCE);

        try (MockedStatic<AuthenticationSourceDAO> daoStatic = mockStatic(AuthenticationSourceDAO.class);
                MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class)) {
            daoStatic.when(AuthenticationSourceDAO::getInstance).thenReturn(dao);
            configuration
                    .when(() -> ConfigurationDAO.getValue(
                            ConfigurationOption.DEFAULT_AUTHENTICATION_SOURCE_ID))
                    .thenReturn("src-other-default");

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doGet(request, response));

            assertEquals(DEFAULT_SOURCE_MESSAGE, thrown.getMessage());
        }

        verify(dao, never()).getUsernames(any(AuthenticationSource.class));
        verify(dao, never()).delete(any(AuthenticationSource.class));
        verify(session, never()).setAttribute(eq(BaseServlet.MESSAGE_ATTRIBUTE), any());
        verify(response, never()).sendRedirect(any(String.class));
    }

    @Test
    public void configuredDefaultSourceIsRejectedWithoutDeletingAnything() throws Exception {
        // The guard compares the configured default ID with the resolved
        // source ID, so a non-"0" default must be rejected too.
        AuthenticationSource corpDefault = new AuthenticationSource("src-corp-default",
                "Corporate LDAP", EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION,
                new HashMap<>());
        AuthenticationSourceDAO dao = mock(AuthenticationSourceDAO.class);
        when(request.getParameter("id")).thenReturn("src-corp-default");
        when(dao.getById("src-corp-default")).thenReturn(corpDefault);

        try (MockedStatic<AuthenticationSourceDAO> daoStatic = mockStatic(AuthenticationSourceDAO.class);
                MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class)) {
            daoStatic.when(AuthenticationSourceDAO::getInstance).thenReturn(dao);
            configuration
                    .when(() -> ConfigurationDAO.getValue(
                            ConfigurationOption.DEFAULT_AUTHENTICATION_SOURCE_ID))
                    .thenReturn("src-corp-default");

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doGet(request, response));

            assertEquals(DEFAULT_SOURCE_MESSAGE, thrown.getMessage());
        }

        verify(dao, never()).getUsernames(any(AuthenticationSource.class));
        verify(dao, never()).delete(any(AuthenticationSource.class));
        verify(response, never()).sendRedirect(any(String.class));
    }

    /**
     * Regression: a missing ID must be rejected before the DAO's intentional
     * null-to-default mapping can turn it into a deletion request.
     */
    @Test
    public void missingIdIsRejectedWithoutDeletingAnythingOrReportingSuccess() throws Exception {
        AuthenticationSourceDAO dao = mock(AuthenticationSourceDAO.class);
        when(request.getParameter("id")).thenReturn(null);

        try (MockedStatic<AuthenticationSourceDAO> daoStatic = mockStatic(AuthenticationSourceDAO.class)) {
            daoStatic.when(AuthenticationSourceDAO::getInstance).thenReturn(dao);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doGet(request, response));

            assertEquals(NOT_FOUND_MESSAGE, thrown.getMessage());
        }

        verify(dao, never()).getById(any());
        verify(dao, never()).getUsernames(any(AuthenticationSource.class));
        verify(dao, never()).delete(any(AuthenticationSource.class));
        verify(session, never()).setAttribute(eq(BaseServlet.MESSAGE_ATTRIBUTE), any());
        verify(response, never()).sendRedirect(any(String.class));
    }

    @Test
    public void blankIdsAreRejectedWithoutDeletingAnythingOrReportingSuccess() throws Exception {
        AuthenticationSourceDAO dao = mock(AuthenticationSourceDAO.class);

        try (MockedStatic<AuthenticationSourceDAO> daoStatic = mockStatic(AuthenticationSourceDAO.class)) {
            daoStatic.when(AuthenticationSourceDAO::getInstance).thenReturn(dao);

            for (String id : List.of("", " ", "\t")) {
                when(request.getParameter("id")).thenReturn(id);
                ServletException thrown = assertThrows(ServletException.class,
                        () -> servlet.doGet(request, response));
                assertEquals(NOT_FOUND_MESSAGE, thrown.getMessage());
            }
        }

        verify(dao, never()).getById(any());
        verify(dao, never()).getUsernames(any(AuthenticationSource.class));
        verify(dao, never()).delete(any(AuthenticationSource.class));
        verify(session, never()).setAttribute(eq(BaseServlet.MESSAGE_ATTRIBUTE), any());
        verify(response, never()).sendRedirect(any(String.class));
    }

    //------------------------
    // Unused sources: delete, message, redirect
    //------------------------

    @Test
    public void unusedSourceIsDeletedWithSuccessMessageAndRedirect() throws Exception {
        AuthenticationSource source = new AuthenticationSource("src-unused", "Unused LDAP",
                EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION, new HashMap<>());
        AuthenticationSourceDAO dao = mock(AuthenticationSourceDAO.class);
        when(request.getParameter("id")).thenReturn("src-unused");
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);
        when(request.getSession(true)).thenReturn(session);
        when(dao.getById("src-unused")).thenReturn(source);
        when(dao.getUsernames(source)).thenReturn(Collections.emptyList());

        try (MockedStatic<AuthenticationSourceDAO> daoStatic = mockStatic(AuthenticationSourceDAO.class);
                MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class)) {
            daoStatic.when(AuthenticationSourceDAO::getInstance).thenReturn(dao);
            configuration
                    .when(() -> ConfigurationDAO.getValue(
                            ConfigurationOption.DEFAULT_AUTHENTICATION_SOURCE_ID))
                    .thenReturn(AuthenticationSource.DEFAULT_SOURCE_ID);

            servlet.doGet(request, response);
        }

        verify(dao).delete(source);
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESS_MESSAGE);
        verify(session, never()).setAttribute(eq(BaseServlet.ERROR_ATTRIBUTE), any());
        verify(response).sendRedirect(CONTEXT_PATH + AUTH_SOURCES_PAGE);
    }

    @Test
    public void sourceWithNullUserListIsDeleted() throws Exception {
        // The servlet tolerates a null user list from the DAO as "unused".
        AuthenticationSource source = new AuthenticationSource("src-null-users",
                "Null-user LDAP", EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION,
                new HashMap<>());
        AuthenticationSourceDAO dao = mock(AuthenticationSourceDAO.class);
        when(request.getParameter("id")).thenReturn("src-null-users");
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);
        when(request.getSession(true)).thenReturn(session);
        when(dao.getById("src-null-users")).thenReturn(source);
        when(dao.getUsernames(source)).thenReturn(null);

        try (MockedStatic<AuthenticationSourceDAO> daoStatic = mockStatic(AuthenticationSourceDAO.class);
                MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class)) {
            daoStatic.when(AuthenticationSourceDAO::getInstance).thenReturn(dao);
            configuration
                    .when(() -> ConfigurationDAO.getValue(
                            ConfigurationOption.DEFAULT_AUTHENTICATION_SOURCE_ID))
                    .thenReturn(AuthenticationSource.DEFAULT_SOURCE_ID);

            servlet.doGet(request, response);
        }

        verify(dao).delete(source);
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESS_MESSAGE);
        verify(response).sendRedirect(CONTEXT_PATH + AUTH_SOURCES_PAGE);
    }

    //------------------------
    // In-use sources: keep, error naming every user, redirect
    //------------------------

    @Test
    public void inUseSourceIsNotDeletedAndErrorListsEveryUser() throws Exception {
        AuthenticationSource source = new AuthenticationSource("src-in-use", "In-use LDAP",
                EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION, new HashMap<>());
        AuthenticationSourceDAO dao = mock(AuthenticationSourceDAO.class);
        when(request.getParameter("id")).thenReturn("src-in-use");
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);
        when(request.getSession(true)).thenReturn(session);
        when(dao.getById("src-in-use")).thenReturn(source);
        when(dao.getUsernames(source)).thenReturn(List.of("alice", "bob"));

        try (MockedStatic<AuthenticationSourceDAO> daoStatic = mockStatic(AuthenticationSourceDAO.class);
                MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class)) {
            daoStatic.when(AuthenticationSourceDAO::getInstance).thenReturn(dao);
            configuration
                    .when(() -> ConfigurationDAO.getValue(
                            ConfigurationOption.DEFAULT_AUTHENTICATION_SOURCE_ID))
                    .thenReturn(AuthenticationSource.DEFAULT_SOURCE_ID);

            servlet.doGet(request, response);
        }

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                IN_USE_MESSAGE_PREFIX + " alice, bob");
        verify(session, never()).setAttribute(eq(BaseServlet.MESSAGE_ATTRIBUTE), any());
        verify(dao, never()).delete(any(AuthenticationSource.class));
        verify(response).sendRedirect(CONTEXT_PATH + AUTH_SOURCES_PAGE);
    }

    //------------------------
    // SQLException wrapping and the error page
    //------------------------

    @Test
    public void lookupSqlExceptionIsWrappedAsDeletionError() throws Exception {
        AuthenticationSourceDAO dao = mock(AuthenticationSourceDAO.class);
        SQLException failure = new SQLException("the auth_sources table went away");
        when(request.getParameter("id")).thenReturn("src-1");
        when(dao.getById("src-1")).thenThrow(failure);

        try (MockedStatic<AuthenticationSourceDAO> daoStatic = mockStatic(AuthenticationSourceDAO.class)) {
            daoStatic.when(AuthenticationSourceDAO::getInstance).thenReturn(dao);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doGet(request, response));

            assertEquals(DELETE_ERROR_MESSAGE, thrown.getMessage());
            assertSame(failure, thrown.getCause(),
                    "the underlying SQLException must be attached as the cause");
        }

        verify(dao, never()).delete(any(AuthenticationSource.class));
        verify(response, never()).sendRedirect(any(String.class));
    }

    @Test
    public void configurationSqlExceptionIsWrappedAsDeletionError() throws Exception {
        AuthenticationSource source = new AuthenticationSource("src-1", "Some LDAP",
                EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION, new HashMap<>());
        AuthenticationSourceDAO dao = mock(AuthenticationSourceDAO.class);
        SQLException failure = new SQLException("the configuration table went away");
        when(request.getParameter("id")).thenReturn("src-1");
        when(dao.getById("src-1")).thenReturn(source);

        try (MockedStatic<AuthenticationSourceDAO> daoStatic = mockStatic(AuthenticationSourceDAO.class);
                MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class)) {
            daoStatic.when(AuthenticationSourceDAO::getInstance).thenReturn(dao);
            configuration
                    .when(() -> ConfigurationDAO.getValue(
                            ConfigurationOption.DEFAULT_AUTHENTICATION_SOURCE_ID))
                    .thenThrow(failure);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doGet(request, response));

            assertEquals(DELETE_ERROR_MESSAGE, thrown.getMessage());
            assertSame(failure, thrown.getCause(),
                    "the underlying SQLException must be attached as the cause");
        }

        verify(dao, never()).delete(any(AuthenticationSource.class));
        verify(response, never()).sendRedirect(any(String.class));
    }

    @Test
    public void deleteFailureLandsOnTheAuthSourcesErrorPage() throws Exception {
        // End-to-end through BaseServlet.service: the wrapped ServletException
        // is caught by the catch-all, published as the session error message
        // and the user is redirected to the error page published by
        // getErrorPage (/admin/AuthSources).
        AuthenticationSource source = new AuthenticationSource("src-doomed", "Doomed LDAP",
                EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION, new HashMap<>());
        AuthenticationSourceDAO dao = mock(AuthenticationSourceDAO.class);
        SQLException failure = new SQLException("derby exploded");

        when(request.getParameter("id")).thenReturn("src-doomed");
        when(request.getMethod()).thenReturn("GET");
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);
        when(request.getSession(true)).thenReturn(session);
        when(dao.getById("src-doomed")).thenReturn(source);
        when(dao.getUsernames(source)).thenReturn(Collections.emptyList());
        doThrow(failure).when(dao).delete(source);

        // Route the catch-all's log() at mocks: GenericServlet.log delegates
        // to the ServletContext, and there is no container in unit tests.
        ServletConfig config = mock(ServletConfig.class);
        when(config.getServletContext()).thenReturn(mock(ServletContext.class));
        servlet.init(config);

        try (MockedStatic<AuthenticationSourceDAO> daoStatic = mockStatic(AuthenticationSourceDAO.class);
                MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class)) {
            daoStatic.when(AuthenticationSourceDAO::getInstance).thenReturn(dao);
            configuration
                    .when(() -> ConfigurationDAO.getValue(
                            ConfigurationOption.DEFAULT_AUTHENTICATION_SOURCE_ID))
                    .thenReturn(AuthenticationSource.DEFAULT_SOURCE_ID);

            servlet.service(request, response);
        }

        verify(request).setAttribute("error_page", AUTH_SOURCES_PAGE);
        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE, DELETE_ERROR_MESSAGE);
        verify(response).sendRedirect(CONTEXT_PATH + AUTH_SOURCES_PAGE);
    }

    @Test
    public void errorPageHookPointsAtTheAuthSourcesPage() {
        assertEquals(AUTH_SOURCES_PAGE, servlet.getErrorPage(request));
    }

    //------------------------
    // Embedded-Derby tests: the real AuthenticationSourceDAO
    //------------------------

    @Test
    public void unusedSourceIsRemovedFromTheDatabase() throws Exception {
        AuthenticationSourceDAO dao = AuthenticationSourceDAO.getInstance();
        Map<String,String> properties = new HashMap<>();
        properties.put("server", "ldap.example.com");
        dao.store(new AuthenticationSource("src-delete-me", "Doomed LDAP",
                EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION, properties));
        assertNotNull(dao.getById("src-delete-me"),
                "fixture: the source must exist before the request");

        when(request.getParameter("id")).thenReturn("src-delete-me");
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);
        when(request.getSession(true)).thenReturn(session);

        servlet.doGet(request, response);

        assertNull(dao.getById("src-delete-me"),
                "the source must be gone from the database after the request");
        assertEquals(0, countRows("SELECT COUNT(*) FROM auth_sources "
                + "WHERE source_id = 'src-delete-me'"));
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESS_MESSAGE);
        verify(response).sendRedirect(CONTEXT_PATH + AUTH_SOURCES_PAGE);
    }

    @Test
    public void inUseSourceAndItsUsersSurviveDeletionAttempt() throws Exception {
        AuthenticationSourceDAO dao = AuthenticationSourceDAO.getInstance();
        dao.store(new AuthenticationSource("src-in-use", "In-use LDAP",
                EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION, new HashMap<>()));
        seedUser(TEST_USER_ID, "src-in-use", "N");

        when(request.getParameter("id")).thenReturn("src-in-use");
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);
        when(request.getSession(true)).thenReturn(session);

        servlet.doGet(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                IN_USE_MESSAGE_PREFIX + " " + TEST_USER_ID);
        verify(session, never()).setAttribute(eq(BaseServlet.MESSAGE_ATTRIBUTE), any());
        verify(response).sendRedirect(CONTEXT_PATH + AUTH_SOURCES_PAGE);
        assertNotNull(dao.getById("src-in-use"),
                "the in-use source must survive the deletion attempt");
        assertEquals(1, countRows("SELECT COUNT(*) FROM application_users "
                        + "WHERE user_id = '" + TEST_USER_ID + "'"),
                "the user of an in-use source must survive the deletion attempt");
    }

    /**
     * Regression against the real DAO: a missing ID is rejected before its
     * null-to-default mapping, with neither a success message nor a redirect.
     */
    @Test
    public void missingIdIsRejectedWithoutSuccessWithRealDao() throws Exception {
        AuthenticationSourceDAO dao = AuthenticationSourceDAO.getInstance();
        assertSame(AuthenticationSource.DEFAULT_SOURCE, dao.getById(null),
                "the DAO's synthetic-default contract must remain unchanged");
        assertEquals(0, countRows("SELECT COUNT(*) FROM auth_sources"),
                "the fixture must start from an empty auth_sources table");

        when(request.getParameter("id")).thenReturn(null);

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doGet(request, response));

        assertEquals(NOT_FOUND_MESSAGE, thrown.getMessage());
        verify(session, never()).setAttribute(eq(BaseServlet.MESSAGE_ATTRIBUTE), any());
        verify(response, never()).sendRedirect(any(String.class));
        assertEquals(0, countRows("SELECT COUNT(*) FROM auth_sources"),
                "a missing ID must not delete anything");
    }

    //------------------------
    // Helpers: fixture SQL goes through BOMFactory like the other
    // DAO tests in the tree.
    //------------------------

    private static void seedUser(final String userId, final String authSource,
            final String disabled) throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO application_users (user_id, user_name, auth_source, disabled) "
                + "VALUES (?, ?, ?, ?)")) {
            ps.setString(1, userId);
            ps.setString(2, userId);
            ps.setString(3, authSource);
            ps.setString(4, disabled);
            ps.executeUpdate();
        }
    }

    private static int countRows(final String sql) throws SQLException {
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement()) {
            try (var rs = stmt.executeQuery(sql)) {
                rs.next();
                return rs.getInt(1);
            }
        }
    }
}