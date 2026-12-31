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

import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.TamperproofEventLog;
import com.enterprisepasswordsafe.database.TamperproofEventLogDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.database.dbpool.DatabasePoolFactory;
import com.enterprisepasswordsafe.engine.Repositories;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.ui.web.servletfilter.DatabaseCleanupFilter;
import com.enterprisepasswordsafe.ui.web.servletfilter.RoleFilter;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.RequestDispatcher;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link ConfigureEmail}: the GET form loader and the POST
 * handler that persists the SMTP/audit configuration options and writes a
 * tamper-evident configuration audit event for every changed setting.
 *
 * <p>The happy paths run against the real embedded Derby database, so the
 * configuration rows actually stored and the audit events actually written
 * are asserted; the event/write ordering and the failure paths use mocked
 * DAOs (the inline mock-maker is configured for this test suite) so the
 * servlet's own wrapping code is exercised without a real database failure.
 * The rollback test runs the servlet inside a {@link DatabaseCleanupFilter}
 * chain over an open transaction, proving a mid-loop failure leaves the
 * configuration half-updated state rolled back rather than committed.
 *
 * <p>Failure and no-op behaviour is pinned so that any change is deliberate:
 * <ul>
 * <li>GET retrieval failures and POST update failures use distinct messages.</li>
 * <li>A missing HTTP session produces the same friendly login-again failure as
 * a session without a logged-in user, rather than a NullPointerException.</li>
 * <li>Unchanged settings produce neither audit events nor DAO writes.</li>
 * </ul>
 *
 * <p>The generic RoleFilter denial mechanics (403 + chain not invoked for a
 * session missing the required attribute) are pinned by
 * {@code RoleFilterTests}; the route-level test here only pins that the
 * admin-area filter guards this servlet's writes.
 */
@ExtendWith(MockitoExtension.class)
public class ConfigureEmailTests {

    private static final String SETUP_PAGE = "/admin/setup_email_events.jsp";
    private static final String SUCCESS_MESSAGE = "The settings have been updated.";
    private static final String RETRIEVAL_ERROR_MESSAGE =
            "The Email settings could not be retrieved due to an error.";
    private static final String UPDATE_ERROR_MESSAGE =
            "The Email settings could not be updated due to an error.";
    private static final String LOGIN_AGAIN_MESSAGE =
            "Please log in again to continue using the EPS";

    /**
     * The nine configuration parameters the servlet reads and writes, in the
     * exact order it processes them. Hard-coded (rather than read back from
     * production) so the contract is pinned independently of the servlet.
     */
    private static final String[] PARAMETER_NAMES = {
            "smtp.enabled.authentication",
            "smtp.enabled.configuration",
            "smtp.enabled.reports",
            "smtp.enabled.user_manipulation",
            "smtp.enabled.group_manipulation",
            "smtp.enabled.object_manipulation",
            "smtp.enabled.hierarchy_manipulation",
            "smtpto",
            "audit.email_user" };

    /**
     * The JSTL-sanitised request attribute names for the parameters above
     * (dots become underscores; an underscore upper-cases the next letter).
     */
    private static final String[] ATTRIBUTE_NAMES = {
            "smtp_enabled_authentication",
            "smtp_enabled_configuration",
            "smtp_enabled_reports",
            "smtp_enabled_userManipulation",
            "smtp_enabled_groupManipulation",
            "smtp_enabled_objectManipulation",
            "smtp_enabled_hierarchyManipulation",
            "smtpto",
            "audit_emailUser" };

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;
    @Mock
    RequestDispatcher dispatcher;

    /** Parameters served to the servlet; anything absent reads as null. */
    private final Map<String, String> requestParameters = new HashMap<>();

    private final ConfigureEmail servlet = new ConfigureEmail();

    /** The real admin user, used by the database-backed tests. */
    private static User admin;

    private ConfigurationDAO configurationDao;

    private DatabasePoolFactory originalPoolFactory;

    @BeforeAll
    public static void initialise() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();

        admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");
    }

    @BeforeEach
    public void resetConfigurationAndStubRequests() throws SQLException {
        configurationDao = ConfigurationDAO.getInstance();
        // The embedded database is shared by every test method of this class:
        // start each test from a configuration table with none of the nine
        // parameters set. Deleting through the DAO also clears the DAO's
        // value cache for them, so no test sees a previous test's value.
        for (String parameterName : PARAMETER_NAMES) {
            configurationDao.delete(parameterName);
        }

        // Lenient: doGet never reads a parameter, and some POST tests supply none.
        lenient().when(request.getParameter(anyString())).thenAnswer(invocation ->
                requestParameters.get(invocation.getArgument(0, String.class)));

        // DatabaseCleanupFilter only cleans up when it believes the pool is
        // configured; forceTestingConfiguration() registers the "pwsafe" pool
        // with the DBCP driver directly, so tell the truth (the same swap
        // DatabaseCleanupFilterTests makes).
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
    // GET: load the form.
    //------------------------

    @Test
    public void doGetLoadsEverySmtpAndAuditSettingIntoSanitisedAttributesAndForwards() throws Exception {
        configurationDao.set("smtpto", "admin@example.com");
        configurationDao.set("audit.email_user", "Y");
        configurationDao.set("smtp.enabled.reports", "Y");

        when(request.getRequestDispatcher(SETUP_PAGE)).thenReturn(dispatcher);

        servlet.doGet(request, response);

        // Every parameter lands under its sanitised JSTL name; the six that
        // were never configured read as null.
        verify(request).setAttribute(ATTRIBUTE_NAMES[0], null);
        verify(request).setAttribute(ATTRIBUTE_NAMES[1], null);
        verify(request).setAttribute(ATTRIBUTE_NAMES[2], "Y");
        verify(request).setAttribute(ATTRIBUTE_NAMES[3], null);
        verify(request).setAttribute(ATTRIBUTE_NAMES[4], null);
        verify(request).setAttribute(ATTRIBUTE_NAMES[5], null);
        verify(request).setAttribute(ATTRIBUTE_NAMES[6], null);
        verify(request).setAttribute(ATTRIBUTE_NAMES[7], "admin@example.com");
        verify(request).setAttribute(ATTRIBUTE_NAMES[8], "Y");

        verify(request).getRequestDispatcher(SETUP_PAGE);
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void doGetWrapsAConfigurationSqlFailureInAServletExceptionWithoutForwarding() throws Exception {
        SQLException failure = new SQLException("Configuration unavailable");
        ConfigurationDAO configuration = mock(ConfigurationDAO.class);
        when(configuration.get(anyString(), any())).thenThrow(failure);

        try (MockedStatic<ConfigurationDAO> config = mockStatic(ConfigurationDAO.class)) {
            config.when(ConfigurationDAO::getInstance).thenReturn(configuration);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doGet(request, response));

            assertEquals(RETRIEVAL_ERROR_MESSAGE, thrown.getMessage());
            assertSame(failure, thrown.getCause());
        }

        verify(request, never()).getRequestDispatcher(anyString());
        verify(dispatcher, never()).forward(any(), any());
    }

    //------------------------
    // POST: persist the form.
    //------------------------

    @Test
    public void doPostConvertsEmptyValuesToNullPersistsChangesAndSkipsAuditEventsForUnchangedValues()
            throws Exception {
        configurationDao.set("smtpto", "old@example.com");
        configurationDao.set("audit.email_user", "Y");

        stubLoggedInAdmin();
        when(request.getSession(true)).thenReturn(session);
        when(request.getContextPath()).thenReturn("/eps");

        // reports changes from unset to Y; smtpto is emptied out;
        // audit.email_user is resubmitted unchanged; everything else absent.
        requestParameters.put("smtp.enabled.reports", "Y");
        requestParameters.put("smtpto", "");
        requestParameters.put("audit.email_user", "Y");

        List<String> eventsBefore = allEventMessages();

        servlet.doPost(request, response);

        // The empty smtpto was converted to null and persisted, the changed
        // reports value was stored, and the unchanged audit.email_user kept
        // its value.
        assertEquals("Y", configurationDao.get("smtp.enabled.reports", null));
        assertNull(configurationDao.get("smtpto", null));
        assertEquals("Y", configurationDao.get("audit.email_user", null));

        // Only the two changed settings produced audit events; the unchanged
        // audit.email_user produced none.
        List<String> newEvents = diffEvents(eventsBefore, allEventMessages());
        assertEquals(2, newEvents.size(), "Expected two audit events, got: " + newEvents);
        assertTrue(newEvents.contains(
                "Changed the event email setting smtp.enabled.reports to be \"Y\""),
                "Missing the reports event in: " + newEvents);
        assertTrue(newEvents.contains(
                "Changed the event email setting smtpto to be \"\""),
                "Missing the emptied-smtpto event in: " + newEvents);
        assertTrue(newEvents.stream().noneMatch(message -> message.contains("audit.email_user")),
                "The unchanged setting must not be audited: " + newEvents);

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESS_MESSAGE);
        verify(response).sendRedirect("/eps/admin/ConfigureEmail");
    }

    @Test
    public void doPostWritesEachAuditEventBeforeItsConfigurationUpdateAndFinishesWithMessageAndRedirect()
            throws Exception {
        stubLoggedInAdmin();
        when(request.getSession(true)).thenReturn(session);
        when(request.getContextPath()).thenReturn("/eps");

        ConfigurationDAO configuration = mock(ConfigurationDAO.class);
        when(configuration.get(anyString(), any())).thenReturn("OLD");
        TamperproofEventLogDAO auditLog = mock(TamperproofEventLogDAO.class);

        // Every submitted value differs from the stored "OLD" value, so all
        // nine settings must be audited and written.
        String[] values = { "Y", "Y", "Y", "Y", "Y", "Y", "Y", "admin@example.com", "Y" };
        for (int i = 0; i < PARAMETER_NAMES.length; i++) {
            requestParameters.put(PARAMETER_NAMES[i], values[i]);
        }

        try (MockedStatic<ConfigurationDAO> config = mockStatic(ConfigurationDAO.class);
                MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class)) {
            config.when(ConfigurationDAO::getInstance).thenReturn(configuration);
            eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(auditLog);

            servlet.doPost(request, response);
        }

        // Each changed setting produces its configuration audit event before
        // the ConfigurationDAO write for that same setting, in parameter
        // order; only after all nine updates may the success message and the
        // redirect happen.
        InOrder ordered = inOrder(auditLog, configuration, session, response);
        for (int i = 0; i < PARAMETER_NAMES.length; i++) {
            ordered.verify(auditLog).create(eq(TamperproofEventLog.LOG_LEVEL_CONFIGURATION),
                    same(admin), isNull(),
                    eq("Changed the event email setting " + PARAMETER_NAMES[i]
                            + " to be \"" + values[i] + "\""),
                    eq(true));
            ordered.verify(configuration).set(PARAMETER_NAMES[i], values[i]);
        }
        ordered.verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESS_MESSAGE);
        ordered.verify(response).sendRedirect("/eps/admin/ConfigureEmail");
    }

    @Test
    public void doPostSkipsConfigurationAndAuditWritesWhenEverySettingIsUnchanged()
            throws Exception {
        stubLoggedInAdmin();
        when(request.getSession(true)).thenReturn(session);
        when(request.getContextPath()).thenReturn("/eps");

        ConfigurationDAO configuration = mock(ConfigurationDAO.class);
        when(configuration.get(anyString(), any())).thenReturn("Y");
        TamperproofEventLogDAO auditLog = mock(TamperproofEventLogDAO.class);

        for (String parameterName : PARAMETER_NAMES) {
            requestParameters.put(parameterName, "Y");
        }

        try (MockedStatic<ConfigurationDAO> config = mockStatic(ConfigurationDAO.class);
                MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class)) {
            config.when(ConfigurationDAO::getInstance).thenReturn(configuration);
            eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(auditLog);

            servlet.doPost(request, response);
        }

        verify(configuration, never()).set(anyString(), any());
        verify(auditLog, never()).create(anyString(), any(), any(), anyString(), anyBoolean());
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESS_MESSAGE);
        verify(response).sendRedirect("/eps/admin/ConfigureEmail");
    }

    //------------------------
    // POST: failure paths.
    //------------------------

    @Test
    public void doPostWithoutALoggedInUserFailsWithAServletExceptionWithoutRedirecting() throws Exception {
        when(request.getSession(false)).thenReturn(session);
        // The session exists but carries no logged-in user.

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doPost(request, response));

        assertEquals(UPDATE_ERROR_MESSAGE, thrown.getMessage());
        assertEquals(LOGIN_AGAIN_MESSAGE, thrown.getCause().getMessage());
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void doPostWithoutAnySessionFailsWithFriendlyLoginAgainErrorWithoutRedirecting() throws Exception {
        when(request.getSession(false)).thenReturn(null);

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doPost(request, response));

        assertEquals(UPDATE_ERROR_MESSAGE, thrown.getMessage());
        assertInstanceOf(ServletException.class, thrown.getCause());
        assertEquals(LOGIN_AGAIN_MESSAGE, thrown.getCause().getMessage());
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void doPostWrapsAConfigurationUpdateFailureInAServletExceptionWithoutRedirecting() throws Exception {
        stubLoggedInAdmin();
        requestParameters.put("smtp.enabled.reports", "Y");

        SQLException failure = new SQLException("Configuration unavailable");
        ConfigurationDAO configuration = mock(ConfigurationDAO.class);
        when(configuration.get(anyString(), any())).thenReturn(null);
        doThrow(failure).when(configuration).set("smtp.enabled.reports", "Y");
        TamperproofEventLogDAO auditLog = mock(TamperproofEventLogDAO.class);

        try (MockedStatic<ConfigurationDAO> config = mockStatic(ConfigurationDAO.class);
                MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class)) {
            config.when(ConfigurationDAO::getInstance).thenReturn(configuration);
            eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(auditLog);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals(UPDATE_ERROR_MESSAGE, thrown.getMessage());
            assertSame(failure, thrown.getCause());
        }

        verify(configuration).set("smtp.enabled.reports", "Y");
        verify(response, never()).sendRedirect(anyString());
        verify(session, never()).setAttribute(eq(BaseServlet.MESSAGE_ATTRIBUTE), any());
    }

    @Test
    public void doPostWrapsAnAuditLogFailureInAServletExceptionWithoutRedirectingOrPersistingTheSetting()
            throws Exception {
        stubLoggedInAdmin();
        requestParameters.put("smtp.enabled.reports", "Y");

        GeneralSecurityException failure = new GeneralSecurityException("Tamperstamp unavailable");
        TamperproofEventLogDAO auditLog = mock(TamperproofEventLogDAO.class);
        doThrow(failure).when(auditLog).create(anyString(), any(), any(), anyString(), anyBoolean());

        try (MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class)) {
            eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(auditLog);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals(UPDATE_ERROR_MESSAGE, thrown.getMessage());
            assertSame(failure, thrown.getCause());
        }

        // The audit event is written before the configuration update, so an
        // audit failure leaves the setting unchanged...
        assertNull(configurationDao.get("smtp.enabled.reports", null));
        verify(response, never()).sendRedirect(anyString());
        verify(session, never()).setAttribute(eq(BaseServlet.MESSAGE_ATTRIBUTE), any());
    }

    /**
     * A failure part-way through the multi-write POST must not leave the
     * settings half-updated: the servlet's writes run inside the request's
     * database transaction, and {@link DatabaseCleanupFilter} rolls that
     * transaction back when the filtered chain failed. Here the audit write
     * for the second changed setting fails after the first setting's event
     * and configuration update have already been made inside the open
     * transaction; after the roll-back neither may be visible.
     */
    @Test
    public void doPostRollsBackPartialUpdatesWhenAnAuditWriteFailsMidway() throws Exception {
        stubLoggedInAdmin();

        requestParameters.put("smtp.enabled.reports", "Y");
        requestParameters.put("smtpto", "admin@example.com");

        List<String> eventsBefore = allEventMessages();

        // Emulate the open transaction the servlet's writes run in.
        BOMFactory.getCurrentConntection().setAutoCommit(false);

        // The first audit event really is written; the second fails, as if
        // the tamper-evident log became unavailable part-way through.
        TamperproofEventLogDAO auditLog = mock(TamperproofEventLogDAO.class, CALLS_REAL_METHODS);
        SQLException failure = new SQLException("Audit log unavailable");
        AtomicInteger auditWrites = new AtomicInteger();
        doAnswer(invocation -> {
            if (auditWrites.incrementAndGet() == 2) {
                throw failure;
            }
            return invocation.callRealMethod();
        }).when(auditLog).create(anyString(), any(), any(), anyString(), anyBoolean());

        DatabaseCleanupFilter cleanupFilter = new DatabaseCleanupFilter();
        AtomicBoolean servletRan = new AtomicBoolean();
        FilterChain chain = (req, res) -> {
            servletRan.set(true);
            servlet.doPost((HttpServletRequest) req, (HttpServletResponse) res);
        };

        try (MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class)) {
            eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(auditLog);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> cleanupFilter.doFilter(request, response, chain));

            assertEquals(UPDATE_ERROR_MESSAGE, thrown.getMessage());
            assertSame(failure, thrown.getCause());
        }

        assertTrue(servletRan.get(), "The servlet must have run (and failed) for this to mean anything");
        verify(response, never()).sendRedirect(anyString());

        // The roll-back discarded the first setting's update and its audit
        // event...
        assertEquals(0, configurationRowCount("smtp.enabled.reports"),
                "The rolled-back setting update must not be visible");
        // ...and the setting whose audit write failed was never written at all.
        assertEquals(0, configurationRowCount("smtpto"));
        assertTrue(diffEvents(eventsBefore, allEventMessages()).isEmpty(),
                "Rolled-back audit events must not survive");
    }

    //------------------------
    // Route protection.
    //------------------------

    /**
     * The /admin/* area is guarded by the admin instance of RoleFilter
     * (application.properties declares requiredSessionAttribute=user_is_admin
     * for it). This pins the route-level contract for this servlet: a
     * logged-in non-admin is denied with 403 before ConfigureEmail runs, so
     * no configuration value is touched. The generic denial mechanics are
     * covered by RoleFilterTests.
     */
    @Test
    public void nonAdminRequestsAreDeniedByTheAdminRoleFilterBeforeAnyConfigurationWrite() throws Exception {
        configurationDao.set("smtpto", "seed@example.com");

        FilterConfig filterConfig = mock(FilterConfig.class);
        when(filterConfig.getInitParameter(RoleFilter.REQUIRED_SESSION_ATTRIBUTE_PARAM))
                .thenReturn("user_is_admin");
        when(filterConfig.getInitParameter(RoleFilter.AREA_NAME_PARAM)).thenReturn("admin");
        RoleFilter adminFilter = new RoleFilter();
        adminFilter.init(filterConfig);

        // Logged in (so AuthenticationFilter would pass it on) but not an admin.
        when(request.getSession()).thenReturn(session);
        when(session.getAttribute(anyString())).thenAnswer(invocation ->
                LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE.equals(invocation.getArgument(0, String.class))
                        ? admin
                        : null);
        // Lenient: only consulted if the filter wrongly lets the request through.
        lenient().when(request.getSession(false)).thenReturn(session);

        // If the filter let the request through, the servlet would run and
        // clear smtpto (the form submits an empty value here).
        requestParameters.put("smtpto", "");

        AtomicBoolean chainCalled = new AtomicBoolean();
        FilterChain chain = (req, res) -> {
            chainCalled.set(true);
            servlet.doPost((HttpServletRequest) req, (HttpServletResponse) res);
        };

        adminFilter.doFilter(request, response, chain);

        assertFalse(chainCalled.get(), "The role filter must stop the request before the servlet");
        verify(response).sendError(HttpServletResponse.SC_FORBIDDEN);

        // The seeded value survived: no configuration write happened.
        assertEquals("seed@example.com", configurationDao.get("smtpto", null));
    }

    //------------------------
    // Helpers
    //------------------------

    /** The session carries the logged-in admin user, as AuthenticationFilter would leave it. */
    private void stubLoggedInAdmin() {
        when(request.getSession(false)).thenReturn(session);
        when(session.getAttribute(anyString())).thenAnswer(invocation ->
                LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE.equals(invocation.getArgument(0, String.class))
                        ? admin
                        : null);
    }

    private static List<String> allEventMessages() throws SQLException {
        List<String> messages = new ArrayList<>();
        try (PreparedStatement ps = normaliseConnection().prepareStatement(
                "SELECT event FROM event_log");
                ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                messages.add(rs.getString(1));
            }
        }
        return messages;
    }

    /** Multiset difference: the entries in {@code after} that are not in {@code before}. */
    private static List<String> diffEvents(final List<String> before, final List<String> after) {
        List<String> remaining = new ArrayList<>(after);
        for (String message : before) {
            remaining.remove(message);
        }
        return remaining;
    }

    private static int configurationRowCount(final String propertyName) throws SQLException {
        try (PreparedStatement ps = normaliseConnection().prepareStatement(
                "SELECT COUNT(*) FROM configuration WHERE property_name = ?")) {
            ps.setString(1, propertyName);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getInt(1);
            }
        }
    }

    /**
     * A connection used inside a rolled-back transaction may come back from
     * the pool with auto-commit still off; put it back so the assertion
     * reads (and later tests) are not left inside a transaction (the same
     * normalisation DatabaseCleanupFilterTests performs).
     */
    private static Connection normaliseConnection() throws SQLException {
        Connection connection = BOMFactory.getCurrentConntection();
        if (!connection.getAutoCommit()) {
            connection.setAutoCommit(true);
        }
        return connection;
    }
}