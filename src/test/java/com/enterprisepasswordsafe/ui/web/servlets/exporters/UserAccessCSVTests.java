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

package com.enterprisepasswordsafe.ui.web.servlets.exporters;

import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.ConfigurationOption;
import com.enterprisepasswordsafe.database.TamperproofEventLog;
import com.enterprisepasswordsafe.database.TamperproofEventLogDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.engine.reports.AccessReport;
import com.enterprisepasswordsafe.ui.web.utils.SecurityUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.sql.SQLException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link UserAccessCSV}: the download headers, the report audit
 * event, the CSV header row, delegation to {@link AccessReport} and the
 * ServletException wrapping around report failures.
 */
@ExtendWith(MockitoExtension.class)
public class UserAccessCSVTests {

    private static final String SEPARATOR = ";";
    private static final String HEADER_ROW = "User;Password;Group;Access";

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    User user;

    private final UserAccessCSV servlet = new UserAccessCSV();

    /**
     * Wires the response with a string-backed writer and stubs the remote
     * user, the report separator, the event log DAO and the access report.
     */
    private StringWriter prepareExport(final TamperproofEventLogDAO eventLogDAO,
            final AccessReport accessReport) throws IOException, ServletException {
        StringWriter output = new StringWriter();
        when(response.getWriter()).thenReturn(new PrintWriter(output));

        try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class);
                MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class);
                MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class);
                MockedStatic<AccessReport> reports = mockStatic(AccessReport.class)) {
            securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(user);
            eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(eventLogDAO);
            configuration.when(() -> ConfigurationDAO.getValue(ConfigurationOption.REPORT_SEPARATOR))
                    .thenReturn(SEPARATOR);
            reports.when(AccessReport::getInstance).thenReturn(accessReport);

            servlet.doGet(request, response);
        }

        return output;
    }

    @Test
    public void doGetSetsDownloadHeadersAndWritesHeaderRow()
            throws Exception {
        TamperproofEventLogDAO eventLogDAO = mock(TamperproofEventLogDAO.class);
        AccessReport accessReport = mock(AccessReport.class);

        StringWriter output = prepareExport(eventLogDAO, accessReport);

        verify(response).setContentType("text/csv");
        verify(response).setHeader("Content-Disposition",
                "attachment; filename=\"UserAccess.csv\"");
        assertTrue(output.toString().startsWith(HEADER_ROW),
                "The header row should use the configured separator: " + output);
    }

    @Test
    public void doGetRecordsTheReportAuditEvent()
            throws Exception {
        TamperproofEventLogDAO eventLogDAO = mock(TamperproofEventLogDAO.class);
        AccessReport accessReport = mock(AccessReport.class);

        prepareExport(eventLogDAO, accessReport);

        verify(eventLogDAO).create(
                TamperproofEventLog.LOG_LEVEL_REPORTS,
                user,
                null,
                "Exported all the access rules using the CSV Report",
                true);
    }

    @Test
    public void doGetDelegatesToAccessReportAndWritesItsOutput()
            throws Exception {
        TamperproofEventLogDAO eventLogDAO = mock(TamperproofEventLogDAO.class);
        AccessReport accessReport = mock(AccessReport.class);
        doAnswer(invocation -> {
            PrintWriter reportWriter = invocation.getArgument(1);
            reportWriter.println("alice;secret password;admins;read");
            return null;
        }).when(accessReport).generateReport(eq(user), any(PrintWriter.class), eq(SEPARATOR));

        StringWriter output = new StringWriter();
        PrintWriter writer = new PrintWriter(output);
        when(response.getWriter()).thenReturn(writer);

        try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class);
                MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class);
                MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class);
                MockedStatic<AccessReport> reports = mockStatic(AccessReport.class)) {
            securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(user);
            eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(eventLogDAO);
            configuration.when(() -> ConfigurationDAO.getValue(ConfigurationOption.REPORT_SEPARATOR))
                    .thenReturn(SEPARATOR);
            reports.when(AccessReport::getInstance).thenReturn(accessReport);

            servlet.doGet(request, response);
        }
        writer.flush();

        verify(accessReport).generateReport(eq(user), any(PrintWriter.class), eq(SEPARATOR));
        String report = output.toString();
        assertTrue(report.startsWith(HEADER_ROW), "The CSV header row should come first: " + report);
        assertTrue(report.contains("alice;secret password;admins;read"),
                "The report rows should reach the response writer: " + report);
    }

    @Test
    public void doGetWritesOnlyTheHeaderForAnEmptyReport()
            throws Exception {
        TamperproofEventLogDAO eventLogDAO = mock(TamperproofEventLogDAO.class);
        AccessReport accessReport = mock(AccessReport.class);

        String report = prepareExport(eventLogDAO, accessReport).toString();
        assertTrue(report.startsWith(HEADER_ROW));
        assertEquals(1, report.trim().lines().count(),
                "An empty report should produce only the header row: " + report);
    }

    @Test
    public void doGetWrapsReportFailuresInServletException()
            throws Exception {
        TamperproofEventLogDAO eventLogDAO = mock(TamperproofEventLogDAO.class);
        AccessReport accessReport = mock(AccessReport.class);
        SQLException failure = new SQLException("the database went away");
        doThrow(failure).when(accessReport).generateReport(any(User.class), any(PrintWriter.class), any());

        when(response.getWriter()).thenReturn(new PrintWriter(new StringWriter()));

        ServletException thrown = assertThrows(ServletException.class, () -> {
            try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class);
                    MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class);
                    MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class);
                    MockedStatic<AccessReport> reports = mockStatic(AccessReport.class)) {
                securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(user);
                eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(eventLogDAO);
                configuration.when(() -> ConfigurationDAO.getValue(ConfigurationOption.REPORT_SEPARATOR))
                        .thenReturn(SEPARATOR);
                reports.when(AccessReport::getInstance).thenReturn(accessReport);

                servlet.doGet(request, response);
            }
        });

        assertEquals("The access controls could not be exported due to an error.", thrown.getMessage());
        assertEquals(failure, thrown.getCause());
    }

    @Test
    public void getServletInfoReturnsTheExportDescription() {
        assertEquals("Exports the user access information", servlet.getServletInfo());
    }
}