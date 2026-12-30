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
import com.enterprisepasswordsafe.database.ConfigurationOption;
import com.enterprisepasswordsafe.database.TamperproofEventLogDAO;
import com.enterprisepasswordsafe.database.TamperproofEventLogDAO.EventsForDay;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;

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

import java.security.GeneralSecurityException;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Types;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link ViewEvents}: the GET entry point, the POST date
 * normalisation and limit handling, the exact arguments handed to the
 * tamperproof event log, the CSV export branch (report separator plus the
 * CSV page) and the ServletException wrapping around audit and configuration
 * failures.
 *
 * <p>The event lookup and the report separator run against a real embedded
 * Derby database (booted per class, events written straight into the
 * {@code event_log} table as {@code TamperproofEventLogDAOTests} does). The
 * argument-pinning and failure-path tests static-mock
 * {@link TamperproofEventLogDAO} / {@link ConfigurationDAO} so the servlet's
 * own wrapping code is exercised without needing a real database failure.
 *
 * <p>Request parameters and session attributes are served by answer-based
 * stubs over a map, so lookups the servlet makes for values a test does not
 * supply (e.g. the session fallback in
 * {@code ServletUtils.getParameterValue}) return null instead of tripping
 * strict stubbing.
 */
@ExtendWith(MockitoExtension.class)
public class ViewEventsTests {

    private static final String HTML_PAGE = "/admin/view_events.jsp";
    private static final String CSV_PAGE = "/admin/export_events_csv.jsp";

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
    @Mock
    User sessionUser;

    /** Parameters served to the servlet; anything absent reads as null. */
    private final Map<String, String> requestParameters = new HashMap<>();

    private final ViewEvents servlet = new ViewEvents();

    /** The real admin user, used by the database-backed tests. */
    private static User admin;

    @BeforeAll
    public static void initialise() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();

        admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");

        // Fixture events for the date-range queries. Only the two inside the
        // 15 June 2026 window should ever be visible to the tests.
        insertEvent(timestamp(2026, 6, 15, 10, 0), admin.getId(), "ITEM_A", "Admin event inside the range");
        insertEvent(timestamp(2026, 6, 15, 11, 0), "OTHER_USER_ID", "ITEM_B", "Other user event inside the range");
        insertEvent(timestamp(2026, 6, 14, 23, 0), admin.getId(), "ITEM_A", "Admin event before the range");
        insertEvent(timestamp(2026, 6, 16, 1, 0), admin.getId(), "ITEM_A", "Admin event after the range");
    }

    @BeforeEach
    void serveParametersFromTheMap() {
        // Lenient: doGet never reads a parameter, and some POST tests
        // supply none at all.
        lenient().when(request.getParameter(anyString())).thenAnswer(invocation ->
                requestParameters.get(invocation.getArgument(0, String.class)));
    }

    @Test
    public void doGetMarksTheRequestAsNotAQueryAndForwardsToTheHtmlPage() throws Exception {
        when(request.getRequestDispatcher(HTML_PAGE)).thenReturn(dispatcher);

        servlet.doGet(request, response);

        verify(request).setAttribute("isNotQuery", Boolean.TRUE);
        verify(request).getRequestDispatcher(HTML_PAGE);
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void doPostPinsTheExactDateUserAndPasswordArgumentsHandedToTheAuditDao() throws Exception {
        Calendar startDay = calendarFor(2026, 6, 15, 0, 0, 0, 0);
        Calendar endDay = calendarFor(2026, 6, 20, 23, 59, 59, 999);
        String startParam = formatDate(startDay);
        String endParam = formatDate(endDay);

        stubLoggedInSession(sessionUser);
        requestParameters.put("startdate", startParam);
        requestParameters.put("enddate", endParam);
        requestParameters.put("ulimit", "user-42");
        requestParameters.put("id", "pass-7");
        when(request.getRequestDispatcher(HTML_PAGE)).thenReturn(dispatcher);

        List<EventsForDay> events = new ArrayList<>();
        TamperproofEventLogDAO dao = stubAuditDaoReturning(events);

        try (MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class)) {
            eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(dao);

            servlet.doPost(request, response);
        }

        // The DAO receives the start of the start day and the end of the end
        // day (23:59:59.999), the raw user/password limits, the logged-in
        // user instance, and the includePersonal=false /
        // validateTamperstamp=true flags the view needs.
        verify(dao).getEventsForDateRange(startDay.getTimeInMillis(), endDay.getTimeInMillis(),
                "user-42", "pass-7", sessionUser, false, true);

        verify(request).setAttribute("viewing.user", sessionUser);
        verify(request).setAttribute("startdate", startParam);
        verify(request).setAttribute("enddate", endParam);
        verify(request).setAttribute("ulimit", "user-42");
        verify(request).setAttribute("id", "pass-7");
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void doPostConvertsMinusOneLimitsToNullAndOmitsTheirAttributes() throws Exception {
        stubLoggedInSession(sessionUser);
        requestParameters.put("ulimit", "-1");
        requestParameters.put("id", "-1");
        when(request.getRequestDispatcher(HTML_PAGE)).thenReturn(dispatcher);

        List<EventsForDay> events = new ArrayList<>();
        TamperproofEventLogDAO dao = stubAuditDaoReturning(events);

        try (MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class)) {
            eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(dao);

            servlet.doPost(request, response);
        }

        // -1 means "no limit": the DAO gets nulls and no request attributes
        // are stored for the two parameters.
        verify(dao).getEventsForDateRange(anyLong(), anyLong(), isNull(), isNull(), same(sessionUser),
                eq(false), eq(true));
        verify(request, never()).setAttribute(eq("ulimit"), any());
        verify(request, never()).setAttribute(eq("id"), any());

        ArgumentCaptor<Object> eventsCaptor = ArgumentCaptor.forClass(Object.class);
        verify(request).setAttribute(eq("events"), eventsCaptor.capture());
        assertSame(events, eventsCaptor.getValue());
    }

    @Test
    public void doPostDefaultsEmptyAndInvalidDatesToTheCurrentDay() throws Exception {
        stubLoggedInSession(sessionUser);
        requestParameters.put("startdate", "");
        requestParameters.put("enddate", "not-a-date");
        when(request.getRequestDispatcher(HTML_PAGE)).thenReturn(dispatcher);

        TamperproofEventLogDAO dao = stubAuditDaoReturning(new ArrayList<>());

        long startOfDayBefore = startOfDay(Calendar.getInstance());
        long endOfDayBefore = endOfDay(Calendar.getInstance());

        try (MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class)) {
            eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(dao);

            servlet.doPost(request, response);
        }

        long startOfDayAfter = startOfDay(Calendar.getInstance());
        long endOfDayAfter = endOfDay(Calendar.getInstance());

        ArgumentCaptor<Long> startCaptor = ArgumentCaptor.forClass(Long.class);
        ArgumentCaptor<Long> endCaptor = ArgumentCaptor.forClass(Long.class);
        verify(dao).getEventsForDateRange(startCaptor.capture(), endCaptor.capture(), isNull(), isNull(),
                same(sessionUser), eq(false), eq(true));

        // An empty start date and an unparseable end date both fall back to
        // "now", pinned to the start and the end of the current day. The
        // window tolerates a run straddling midnight.
        assertTrue(startCaptor.getValue() >= startOfDayBefore && startCaptor.getValue() <= startOfDayAfter,
                "Start should default to the beginning of today, was " + startCaptor.getValue());
        assertTrue(endCaptor.getValue() >= endOfDayBefore && endCaptor.getValue() <= endOfDayAfter,
                "End should default to the end of today, was " + endCaptor.getValue());
        assertDayBoundary(startCaptor.getValue(), 0, 0, 0, 0);
        assertDayBoundary(endCaptor.getValue(), 23, 59, 59, 999);
    }

    @Test
    public void doPostLoadsTheDaysEventsFromTheAuditLogAndForwardsToTheHtmlPage() throws Exception {
        stubLoggedInSession(admin);
        stubSingleDayRange();
        when(request.getRequestDispatcher(HTML_PAGE)).thenReturn(dispatcher);

        servlet.doPost(request, response);

        // No user/password limits were supplied, so both events inside the
        // 15 June window come back, earliest first, and the events on the
        // surrounding days are excluded. The events landing in the request
        // attribute also proves the end date was normalised to the end of
        // the day: both events happen during 15 June, so a midnight end
        // date would have returned nothing.
        List<EventsForDay> days = capturedEvents();
        assertEquals(1, days.size());
        assertEquals(2, days.get(0).getEvents().size());
        assertEquals(timestamp(2026, 6, 15, 10, 0), days.get(0).getEvents().get(0).getDateTime());
        assertEquals("ITEM_A", days.get(0).getEvents().get(0).getItemId());
        assertEquals(timestamp(2026, 6, 15, 11, 0), days.get(0).getEvents().get(1).getDateTime());
        assertEquals("ITEM_B", days.get(0).getEvents().get(1).getItemId());

        verify(request).setAttribute("viewing.user", admin);
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void doPostAppliesTheUserLimitToTheAuditQuery() throws Exception {
        stubLoggedInSession(admin);
        stubSingleDayRange();
        requestParameters.put("ulimit", admin.getId());
        when(request.getRequestDispatcher(HTML_PAGE)).thenReturn(dispatcher);

        servlet.doPost(request, response);

        // Only the admin's own event survives the user limit.
        List<EventsForDay> days = capturedEvents();
        assertEquals(1, days.size());
        assertEquals(1, days.get(0).getEvents().size());
        assertEquals(timestamp(2026, 6, 15, 10, 0), days.get(0).getEvents().get(0).getDateTime());
        assertEquals("ITEM_A", days.get(0).getEvents().get(0).getItemId());

        verify(request).setAttribute("ulimit", admin.getId());
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void doPostAppliesThePasswordLimitToTheAuditQuery() throws Exception {
        stubLoggedInSession(admin);
        stubSingleDayRange();
        requestParameters.put("id", "ITEM_B");
        when(request.getRequestDispatcher(HTML_PAGE)).thenReturn(dispatcher);

        servlet.doPost(request, response);

        // Only the event on ITEM_B survives the password limit, even though
        // it belongs to another user.
        List<EventsForDay> days = capturedEvents();
        assertEquals(1, days.size());
        assertEquals(1, days.get(0).getEvents().size());
        assertEquals(timestamp(2026, 6, 15, 11, 0), days.get(0).getEvents().get(0).getDateTime());
        assertEquals("ITEM_B", days.get(0).getEvents().get(0).getItemId());

        verify(request).setAttribute("id", "ITEM_B");
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void doPostWithExportYLoadsTheReportSeparatorAndForwardsToTheCsvPage() throws Exception {
        ConfigurationDAO.getInstance().set(ConfigurationOption.REPORT_SEPARATOR, ";");

        stubLoggedInSession(admin);
        stubSingleDayRange();
        requestParameters.put("export", "Y");
        when(request.getRequestDispatcher(CSV_PAGE)).thenReturn(dispatcher);

        servlet.doPost(request, response);

        // The configured separator is loaded into the request and the CSV
        // page is forwarded to instead of the HTML view.
        verify(request).setAttribute("delimiter", ";");
        verify(request).getRequestDispatcher(CSV_PAGE);
        verify(request, never()).getRequestDispatcher(HTML_PAGE);
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void doPostWithoutAnExportFlagKeepsTheHtmlPage() throws Exception {
        stubLoggedInSession(admin);
        stubSingleDayRange();
        requestParameters.put("export", "N");
        when(request.getRequestDispatcher(HTML_PAGE)).thenReturn(dispatcher);

        servlet.doPost(request, response);

        verify(request, never()).setAttribute(eq("delimiter"), any());
        verify(request).getRequestDispatcher(HTML_PAGE);
        verify(dispatcher).forward(request, response);

        // An empty export flag is not an export either.
        requestParameters.put("export", "");
        servlet.doPost(request, response);

        verify(request, times(2)).getRequestDispatcher(HTML_PAGE);
        verify(dispatcher, times(2)).forward(request, response);
        verify(request, never()).setAttribute(eq("delimiter"), any());
    }

    @Test
    public void doPostWrapsAnAuditLogSqlFailureInAServletExceptionWithoutForwarding() throws Exception {
        stubLoggedInSession(sessionUser);
        SQLException failure = new SQLException("Audit log unavailable");

        TamperproofEventLogDAO dao = mock(TamperproofEventLogDAO.class);
        when(dao.getEventsForDateRange(anyLong(), anyLong(), any(), any(), any(), anyBoolean(), anyBoolean()))
                .thenThrow(failure);

        try (MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class)) {
            eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(dao);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertSame(failure, thrown.getCause());
        }

        verify(request).setAttribute("viewing.user", sessionUser);
        verify(request, never()).getRequestDispatcher(anyString());
    }

    @Test
    public void doPostWrapsAnAuditLogSecurityFailureInAServletExceptionWithoutForwarding() throws Exception {
        stubLoggedInSession(sessionUser);
        GeneralSecurityException failure = new GeneralSecurityException("Tamperstamp validation failed");

        TamperproofEventLogDAO dao = mock(TamperproofEventLogDAO.class);
        when(dao.getEventsForDateRange(anyLong(), anyLong(), any(), any(), any(), anyBoolean(), anyBoolean()))
                .thenThrow(failure);

        try (MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class)) {
            eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(dao);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertSame(failure, thrown.getCause());
        }

        verify(request, never()).getRequestDispatcher(anyString());
    }

    @Test
    public void doPostWrapsAReportSeparatorFailureInAServletExceptionWithoutForwarding() throws Exception {
        stubLoggedInSession(sessionUser);
        requestParameters.put("export", "Y");

        TamperproofEventLogDAO auditDao = stubAuditDaoReturning(new ArrayList<>());
        ConfigurationDAO configuration = mock(ConfigurationDAO.class);
        SQLException failure = new SQLException("Configuration unavailable");
        when(configuration.get(ConfigurationOption.REPORT_SEPARATOR)).thenThrow(failure);

        try (MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class);
                MockedStatic<ConfigurationDAO> config = mockStatic(ConfigurationDAO.class)) {
            eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(auditDao);
            config.when(ConfigurationDAO::getInstance).thenReturn(configuration);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertSame(failure, thrown.getCause());
        }

        verify(request, never()).getRequestDispatcher(anyString());
        verify(request, never()).setAttribute(eq("delimiter"), any());
    }

    @Test
    public void doPostWithoutALoggedInUserFailsWithAServletException() throws Exception {
        when(request.getSession(false)).thenReturn(session);

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doPost(request, response));

        assertEquals("Please log in again to continue using the EPS", thrown.getMessage());
        verify(request, never()).getRequestDispatcher(anyString());
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /**
     * The session only ever holds the logged-in user; every other attribute
     * lookup (the session fallback in ServletUtils.getParameterValue, for
     * example) must return null.
     */
    private void stubLoggedInSession(final User loggedUser) {
        when(request.getSession(false)).thenReturn(session);
        when(session.getAttribute(anyString())).thenAnswer(invocation ->
                LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE.equals(invocation.getArgument(0, String.class))
                        ? loggedUser
                        : null);
    }

    private TamperproofEventLogDAO stubAuditDaoReturning(final List<EventsForDay> events) throws Exception {
        TamperproofEventLogDAO dao = mock(TamperproofEventLogDAO.class);
        when(dao.getEventsForDateRange(anyLong(), anyLong(), any(), any(), any(), anyBoolean(), anyBoolean()))
                .thenReturn(events);
        return dao;
    }

    /** Stubs startdate/enddate so the query covers 15 June 2026 only. */
    private void stubSingleDayRange() {
        String day = formatDate(calendarFor(2026, 6, 15, 0, 0, 0, 0));
        requestParameters.put("startdate", day);
        requestParameters.put("enddate", day);
    }

    @SuppressWarnings("unchecked")
    private List<EventsForDay> capturedEvents() {
        ArgumentCaptor<Object> eventsCaptor = ArgumentCaptor.forClass(Object.class);
        verify(request).setAttribute(eq("events"), eventsCaptor.capture());
        return (List<EventsForDay>) eventsCaptor.getValue();
    }

    private static String formatDate(final Calendar calendar) {
        return new SimpleDateFormat("dd-MMM-yyyy").format(calendar.getTime());
    }

    private static Calendar calendarFor(final int year, final int month, final int day,
            final int hour, final int minute, final int second, final int millis) {
        Calendar calendar = Calendar.getInstance();
        calendar.clear();
        calendar.set(year, month - 1, day, hour, minute, second);
        calendar.set(Calendar.MILLISECOND, millis);
        return calendar;
    }

    private static long timestamp(final int year, final int month, final int day,
            final int hour, final int minute) {
        return calendarFor(year, month, day, hour, minute, 0, 0).getTimeInMillis();
    }

    private static long startOfDay(final Calendar calendar) {
        Calendar day = (Calendar) calendar.clone();
        day.set(Calendar.HOUR_OF_DAY, 0);
        day.set(Calendar.MINUTE, 0);
        day.set(Calendar.SECOND, 0);
        day.set(Calendar.MILLISECOND, 0);
        return day.getTimeInMillis();
    }

    private static long endOfDay(final Calendar calendar) {
        Calendar day = (Calendar) calendar.clone();
        day.set(Calendar.HOUR_OF_DAY, 23);
        day.set(Calendar.MINUTE, 59);
        day.set(Calendar.SECOND, 59);
        day.set(Calendar.MILLISECOND, 999);
        return day.getTimeInMillis();
    }

    private static void assertDayBoundary(final long millis, final int hour, final int minute,
            final int second, final int millisField) {
        Calendar calendar = Calendar.getInstance();
        calendar.setTimeInMillis(millis);
        assertEquals(hour, calendar.get(Calendar.HOUR_OF_DAY));
        assertEquals(minute, calendar.get(Calendar.MINUTE));
        assertEquals(second, calendar.get(Calendar.SECOND));
        assertEquals(millisField, calendar.get(Calendar.MILLISECOND));
    }

    private static void insertEvent(final long dateTime, final String userId, final String itemId,
            final String event) throws Exception {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(INSERT_EVENT_SQL)) {
            ps.setLong(1, dateTime);
            ps.setString(2, itemId);
            ps.setString(3, event);
            ps.setString(4, userId);
            ps.setNull(5, Types.BLOB);
            ps.executeUpdate();
        }
    }
}