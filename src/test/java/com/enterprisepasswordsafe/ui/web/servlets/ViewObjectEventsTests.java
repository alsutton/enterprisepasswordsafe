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

import com.enterprisepasswordsafe.database.AccessRole;
import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.ConfigurationOption;
import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.database.PasswordDAO;
import com.enterprisepasswordsafe.database.TamperproofEventLogDAO;
import com.enterprisepasswordsafe.database.TamperproofEventLogDAO.EventsForDay;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserAccessRoleDAO;
import com.enterprisepasswordsafe.database.UserAccessControlDAO;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.database.derived.AbstractUserSummary;
import com.enterprisepasswordsafe.engine.accesscontrol.PasswordPermission;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import com.enterprisepasswordsafe.engine.users.UserPriviledgeTransitioner;
import com.enterprisepasswordsafe.engine.utils.DateFormatter;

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
import java.security.GeneralSecurityException;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Types;
import java.util.Calendar;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link ViewObjectEvents}: the authorisation matrix around the
 * history-viewer role, administrators and subadministrators, the rejection
 * paths (missing password ID, no access control, missing password, invalid
 * dates) and the full success path — request attributes, user list, events
 * and the forward to {@code /system/view_object_events.jsp}.
 *
 * <p>
 * The servlet is driven against a real embedded Derby database: users,
 * passwords, access controls, access roles and event-log rows are created
 * through the DAOs (plus a parameterised event-log INSERT for fixed
 * timestamps, mirroring TamperproofEventLogDAOTests). Only the two failure
 * injections that cannot be produced with real data — a configuration read
 * and an audit-log query blowing up — use {@code mockStatic}, following the
 * pattern established by UserAccessCSVTests.
 * </p>
 */
@ExtendWith(MockitoExtension.class)
public class ViewObjectEventsTests {

    /**
     * The exact message the servlet's catch-all wraps every failure in.
     */
    private static final String WRAPPER_MESSAGE =
            "There was a problem retrieving the data for the date given.";

    private static final String DENIED_MESSAGE =
            "You are not allowed to view the history of that password.";

    private static final String NO_ACCESS_CONTROL_MESSAGE =
            "You are not allowed to view the history for that password.";

    private static final String PASSWORD_NOT_FOUND_MESSAGE =
            "The password was not found.";

    private static final String INSERT_EVENT_SQL =
            "INSERT INTO event_log(dt_l, item_id, event, user_id, stamp_b) VALUES (?, ?, ?, ?, ?)";

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;
    @Mock
    RequestDispatcher dispatcher;

    private final ViewObjectEvents servlet = new ViewObjectEvents();

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    // ---------------------------------------------------------------------
    // Proposal 1: the request must carry a password ID, and only authorised
    // users may get as far as event retrieval.
    // ---------------------------------------------------------------------

    @Test
    public void missingPasswordIdFailsBeforeEventRetrieval() throws Exception {
        stubLoggedInUser(adminUser());
        // No "id" attribute, parameter or session attribute anywhere.

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doGet(request, response));

        assertEquals(WRAPPER_MESSAGE, thrown.getMessage());
        assertInstanceOf(RuntimeException.class, thrown.getCause());
        assertEquals("A password was not specified.", thrown.getCause().getMessage());
        verify(request, never()).getRequestDispatcher(anyString());
        verify(request, never()).setAttribute(eq("events"), any());
    }

    @Test
    public void ordinaryUserWithoutRolesIsDenied() throws Exception {
        User admin = adminUser();
        String passwordId = PasswordTestUtils.createPassword(
                Long.toString(System.currentTimeMillis()), admin);
        stubLoggedInUser(createOrdinaryUser(admin, "usr"));

        when(request.getParameter(SharedParameterNames.PASSWORD_ID_PARAMETER))
                .thenReturn(passwordId);

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doGet(request, response));

        assertEquals(WRAPPER_MESSAGE, thrown.getMessage());
        assertInstanceOf(GeneralSecurityException.class, thrown.getCause());
        assertEquals(DENIED_MESSAGE, thrown.getCause().getMessage());
        verify(request, never()).getRequestDispatcher(anyString());
        verify(request, never()).setAttribute(eq("events"), any());
    }

    // ---------------------------------------------------------------------
    // Proposal 2: the authorisation matrix. Each branch of the three-way
    // role/admin/subadmin check is exercised explicitly against real
    // database fixtures.
    // ---------------------------------------------------------------------

    @Test
    public void historyViewerRoleAuthorizesOrdinaryUser() throws Exception {
        User admin = adminUser();
        String runId = Long.toString(System.currentTimeMillis());
        String passwordId = PasswordTestUtils.createPassword(runId, admin);

        User viewer = createOrdinaryUser(admin, "hv");
        // The history-viewer role on the password is the ONLY access this
        // ordinary user holds besides an explicit user access control (the
        // servlet also requires a resolvable access control to read the
        // password, so both are granted here).
        UserAccessRoleDAO.getInstance().create(passwordId, viewer.getId(),
                AccessRole.HISTORYVIEWER_ROLE);
        grantPasswordAccess(viewer, passwordId);
        insertEvent(localTimestamp(2026, Calendar.JUNE, 15, 12), admin.getId(),
                passwordId, "history viewer event");

        stubLoggedInUser(viewer);
        stubPasswordId(passwordId);
        stubDateRange("1", "5", "2026", "30", "5", "2026");
        when(request.getRequestDispatcher("/system/view_object_events.jsp"))
                .thenReturn(dispatcher);

        servlet.doGet(request, response);

        // Forwarding can only happen if the HISTORYVIEWER_ROLE branch of
        // the authorisation check passed for this ordinary user.
        verify(request).setAttribute("object.name", "u" + runId + "@l" + runId);
        verify(request).setAttribute(SharedParameterNames.PASSWORD_ID_PARAMETER, passwordId);
        verify(request).setAttribute("viewing.user", viewer);
        assertSingleEventForDay(15, "history viewer event");
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void administratorIsAuthorizedAndForwardsWithAllAttributes() throws Exception {
        User admin = adminUser();
        String runId = Long.toString(System.currentTimeMillis());
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        insertEvent(localTimestamp(2026, Calendar.JUNE, 15, 12), admin.getId(),
                passwordId, "servlet test event");

        stubLoggedInUser(admin);
        stubPasswordId(passwordId);
        stubDateRange("1", "5", "2026", "30", "5", "2026");
        when(request.getRequestDispatcher("/system/view_object_events.jsp"))
                .thenReturn(dispatcher);

        servlet.doGet(request, response);

        // Proposal 4: every request attribute set before the forward.
        verify(request).setAttribute("object.name", "u" + runId + "@l" + runId);
        verify(request).setAttribute(SharedParameterNames.PASSWORD_ID_PARAMETER, passwordId);
        verify(request).setAttribute("viewing.user", admin);
        verify(request).setAttribute("start_day", 1);
        verify(request).setAttribute("start_month", 5);
        verify(request).setAttribute("start_year", 2026);
        verify(request).setAttribute("end_day", 30);
        verify(request).setAttribute("end_month", 5);
        verify(request).setAttribute("end_year", 2026);
        assertSingleEventForDay(15, "servlet test event");

        ArgumentCaptor<Object> usersCaptor = ArgumentCaptor.forClass(Object.class);
        verify(request).setAttribute(eq(BaseServlet.USER_LIST), usersCaptor.capture());
        List<?> userList = (List<?>) usersCaptor.getValue();
        assertTrue(userList.stream()
                        .anyMatch(summary -> admin.getId().equals(((AbstractUserSummary) summary).getId())),
                "The user list attribute should contain the admin user: " + userList);

        verify(request).getRequestDispatcher("/system/view_object_events.jsp");
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void subadminWithHistoryAccessEnabledIsAuthorized() throws Exception {
        User admin = adminUser();
        String runId = Long.toString(System.currentTimeMillis());
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        User subadmin = createSubadmin(admin, "sub");
        grantPasswordAccess(subadmin, passwordId);
        insertEvent(localTimestamp(2026, Calendar.JUNE, 15, 12), admin.getId(),
                passwordId, "subadmin event");

        ConfigurationDAO.getInstance().set(
                ConfigurationOption.SUBADMINS_HAVE_HISTORY_ACCESS, "Y");

        stubLoggedInUser(subadmin);
        stubPasswordId(passwordId);
        stubDateRange("1", "5", "2026", "30", "5", "2026");
        when(request.getRequestDispatcher("/system/view_object_events.jsp"))
                .thenReturn(dispatcher);

        servlet.doGet(request, response);

        verify(request).setAttribute(SharedParameterNames.PASSWORD_ID_PARAMETER, passwordId);
        verify(request).setAttribute("viewing.user", subadmin);
        assertSingleEventForDay(15, "subadmin event");
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void subadminWithHistoryAccessDisabledIsDenied() throws Exception {
        User admin = adminUser();
        String passwordId = PasswordTestUtils.createPassword(
                Long.toString(System.currentTimeMillis()), admin);
        User subadmin = createSubadmin(admin, "sub");

        // Characterisation: with the configuration explicitly disabled the
        // subadministrator branch withholds access even though the user is
        // otherwise privileged. Set explicitly because the configuration
        // cache is shared across the tests in this class.
        ConfigurationDAO.getInstance().set(
                ConfigurationOption.SUBADMINS_HAVE_HISTORY_ACCESS, "N");

        stubLoggedInUser(subadmin);
        when(request.getParameter(SharedParameterNames.PASSWORD_ID_PARAMETER))
                .thenReturn(passwordId);

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doGet(request, response));

        assertEquals(WRAPPER_MESSAGE, thrown.getMessage());
        assertInstanceOf(GeneralSecurityException.class, thrown.getCause());
        assertEquals(DENIED_MESSAGE, thrown.getCause().getMessage());
        verify(request, never()).getRequestDispatcher(anyString());
        verify(request, never()).setAttribute(eq("events"), any());
    }

    // ---------------------------------------------------------------------
    // Proposal 3: access control and password resolution failures, plus the
    // date-parsing fallback.
    // ---------------------------------------------------------------------

    @Test
    public void nullAccessControlIsRejected() throws Exception {
        User admin = adminUser();
        String passwordId = PasswordTestUtils.createPassword(
                Long.toString(System.currentTimeMillis()), admin);
        // Authorised as a subadministrator with history access enabled, but
        // deliberately given NO access control on the password.
        User subadmin = createSubadmin(admin, "sub");
        ConfigurationDAO.getInstance().set(
                ConfigurationOption.SUBADMINS_HAVE_HISTORY_ACCESS, "Y");

        stubLoggedInUser(subadmin);
        stubPasswordId(passwordId);

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doGet(request, response));

        assertEquals(WRAPPER_MESSAGE, thrown.getMessage());
        assertInstanceOf(GeneralSecurityException.class, thrown.getCause());
        assertEquals(NO_ACCESS_CONTROL_MESSAGE, thrown.getCause().getMessage());
        verify(request, never()).getRequestDispatcher(anyString());
    }

    @Test
    public void missingPasswordIsRejected() throws Exception {
        User admin = adminUser();
        String runId = Long.toString(System.currentTimeMillis());
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        // Delete the password row but leave the access controls behind: the
        // servlet resolves the access control first, then fails to find the
        // password itself.
        Password password = PasswordDAO.getInstance().getById(admin, passwordId);
        PasswordDAO.getInstance().delete(admin, password);

        stubLoggedInUser(admin);
        stubPasswordId(passwordId);

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doGet(request, response));

        assertEquals(WRAPPER_MESSAGE, thrown.getMessage());
        assertInstanceOf(GeneralSecurityException.class, thrown.getCause());
        assertEquals(PASSWORD_NOT_FOUND_MESSAGE, thrown.getCause().getMessage());
        verify(request, never()).getRequestDispatcher(anyString());
    }

    @Test
    public void invalidDateComponentsFallBackToToday() throws Exception {
        User admin = adminUser();
        String passwordId = PasswordTestUtils.createPassword(
                Long.toString(System.currentTimeMillis()), admin);

        stubLoggedInUser(admin);
        stubPasswordId(passwordId);
        // No start_*/end_* parameters at all: DateFormatter.combineDate
        // returns a negative sentinel and the servlet falls back to today.
        when(request.getRequestDispatcher("/system/view_object_events.jsp"))
                .thenReturn(dispatcher);

        servlet.doGet(request, response);

        Calendar today = Calendar.getInstance();
        today.setTimeInMillis(DateFormatter.getToday());
        verify(request).setAttribute("start_day", today.get(Calendar.DAY_OF_MONTH));
        verify(request).setAttribute("start_month", today.get(Calendar.MONTH));
        verify(request).setAttribute("start_year", today.get(Calendar.YEAR));
        verify(request).setAttribute("end_day", today.get(Calendar.DAY_OF_MONTH));
        verify(request).setAttribute("end_month", today.get(Calendar.MONTH));
        verify(request).setAttribute("end_year", today.get(Calendar.YEAR));
        verify(dispatcher).forward(request, response);
    }

    // ---------------------------------------------------------------------
    // Proposal 5: infrastructure failures are wrapped in the servlet error
    // path and never forward to the page.
    // ---------------------------------------------------------------------

    @Test
    public void configurationFailureIsWrappedWithoutForward() throws Exception {
        User admin = adminUser();
        String passwordId = PasswordTestUtils.createPassword(
                Long.toString(System.currentTimeMillis()), admin);
        User subadmin = createSubadmin(admin, "sub");
        stubLoggedInUser(subadmin);
        stubPasswordId(passwordId);

        SQLException failure = new SQLException("the configuration store went away");
        try (MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class)) {
            configuration.when(() -> ConfigurationDAO.getValue(
                            ConfigurationOption.SUBADMINS_HAVE_HISTORY_ACCESS))
                    .thenThrow(failure);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doGet(request, response));

            assertEquals(WRAPPER_MESSAGE, thrown.getMessage());
            assertSame(failure, thrown.getCause());
        }

        verify(request, never()).getRequestDispatcher(anyString());
        verify(request, never()).setAttribute(eq("events"), any());
    }

    @Test
    public void auditLogFailureIsWrappedWithoutForward() throws Exception {
        User admin = adminUser();
        String passwordId = PasswordTestUtils.createPassword(
                Long.toString(System.currentTimeMillis()), admin);

        stubLoggedInUser(admin);
        stubPasswordId(passwordId);

        TamperproofEventLogDAO failingEventLog = mock(TamperproofEventLogDAO.class);
        SQLException failure = new SQLException("the event log went away");
        when(failingEventLog.getEventsForDateRange(anyLong(), anyLong(), any(), any(),
                any(), anyBoolean(), anyBoolean())).thenThrow(failure);

        try (MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class)) {
            eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(failingEventLog);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doGet(request, response));

            assertEquals(WRAPPER_MESSAGE, thrown.getMessage());
            assertSame(failure, thrown.getCause());
        }

        verify(request, never()).getRequestDispatcher(anyString());
        verify(request, never()).setAttribute(eq("events"), any());
    }

    // ---------------------------------------------------------------------
    // Fixtures and helpers.
    // ---------------------------------------------------------------------

    private User adminUser() throws Exception {
        User admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");
        return admin;
    }

    /**
     * Creates an ordinary (non-privileged) user and returns a decrypted copy
     * of it, the shape a logged-in session would hold.
     */
    private User createOrdinaryUser(final User admin, final String prefix) throws Exception {
        String runId = Long.toString(System.currentTimeMillis());
        String userName = prefix + runId;
        String loginPassword = prefix + "password";
        UserDAO.getInstance().createUser(admin, userName, "Test " + prefix,
                loginPassword, userName + "@example.com");

        User sessionUser = UserDAO.getInstance().getByName(userName);
        sessionUser.decryptAccessKey(loginPassword);
        return sessionUser;
    }

    /**
     * Creates an ordinary user and promotes them to subadministrator through
     * the production privilege transitioner, returning a decrypted copy for
     * the session.
     */
    private User createSubadmin(final User admin, final String prefix) throws Exception {
        String runId = Long.toString(System.currentTimeMillis());
        String userName = prefix + runId;
        String loginPassword = prefix + "password";
        User created = UserDAO.getInstance().createUser(admin, userName,
                "Test " + prefix, loginPassword, userName + "@example.com");

        new UserPriviledgeTransitioner().makeSubadmin(admin, created);

        User sessionUser = UserDAO.getInstance().getByName(userName);
        sessionUser.decryptAccessKey(loginPassword);
        return sessionUser;
    }

    /**
     * Grants the user an explicit user access control on a password created
     * by the admin, so AccessControlDAO can resolve one for them.
     */
    private void grantPasswordAccess(final User grantee, final String passwordId)
            throws Exception {
        Password password = PasswordDAO.getInstance().getById(adminUser(), passwordId);
        UserAccessControlDAO.getInstance().create(grantee, password, PasswordPermission.MODIFY);
    }

    private void insertEvent(final long dateTime, final String userId,
            final String itemId, final String event) throws Exception {
        try (PreparedStatement ps =
                     BOMFactory.getCurrentConntection().prepareStatement(INSERT_EVENT_SQL)) {
            ps.setLong(1, dateTime);
            ps.setString(2, itemId);
            ps.setString(3, event);
            ps.setString(4, userId);
            ps.setNull(5, Types.BLOB);
            ps.executeUpdate();
        }
    }

    private static long localTimestamp(final int year, final int month,
            final int day, final int hour) {
        Calendar calendar = Calendar.getInstance();
        calendar.clear();
        calendar.set(year, month, day, hour, 0, 0);
        return calendar.getTimeInMillis();
    }

    private void stubLoggedInUser(final User user) {
        when(request.getSession(false)).thenReturn(session);
        when(session.getAttribute(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE))
                .thenReturn(user);
    }

    private void stubPasswordId(final String passwordId) {
        when(request.getParameter(SharedParameterNames.PASSWORD_ID_PARAMETER))
                .thenReturn(passwordId);
    }

    /**
     * Stubs the six date parameters. Months are zero-based, matching the
     * servlet's use of Calendar.MONTH and DateFormatter.combineDate.
     */
    private void stubDateRange(final String startDay, final String startMonth,
            final String startYear, final String endDay, final String endMonth,
            final String endYear) {
        when(request.getParameter("start_day")).thenReturn(startDay);
        when(request.getParameter("start_month")).thenReturn(startMonth);
        when(request.getParameter("start_year")).thenReturn(startYear);
        when(request.getParameter("end_day")).thenReturn(endDay);
        when(request.getParameter("end_month")).thenReturn(endMonth);
        when(request.getParameter("end_year")).thenReturn(endYear);
    }

    /**
     * Asserts the "events" attribute holds exactly one day — the day of the
     * month the fixture event was inserted on — carrying a single event.
     */
    private void assertSingleEventForDay(final int expectedEventDayOfMonth,
            final String expectedMessage) {
        ArgumentCaptor<Object> eventsCaptor = ArgumentCaptor.forClass(Object.class);
        verify(request).setAttribute(eq("events"), eventsCaptor.capture());
        List<?> days = (List<?>) eventsCaptor.getValue();
        assertEquals(1, days.size(), "Exactly one day of events expected: " + days);

        EventsForDay day = (EventsForDay) days.get(0);
        // The day key is rendered in dd-MMM-yyyy format.
        assertTrue(day.getHumanReadableDate().startsWith(expectedEventDayOfMonth + "-"),
                "Unexpected event day: " + day.getHumanReadableDate());
        assertEquals(1, day.getEvents().size(),
                "Exactly one event expected for the day: " + day.getEvents());
        assertEquals(expectedMessage, day.getEvents().get(0).getHumanReadableMessage());
    }
}