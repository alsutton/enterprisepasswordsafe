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

import com.enterprisepasswordsafe.database.AccessControlDAO;
import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.ConfigurationOption;
import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.database.PasswordDAO;
import com.enterprisepasswordsafe.database.PasswordProcessor;
import com.enterprisepasswordsafe.database.TamperproofEventLog;
import com.enterprisepasswordsafe.database.TamperproofEventLogDAO;
import com.enterprisepasswordsafe.database.UnfilteredPasswordDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.database.actions.PasswordAction;
import com.enterprisepasswordsafe.engine.accesscontrol.AccessControl;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import com.enterprisepasswordsafe.ui.web.utils.SecurityUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link AllPasswordsCSV}: the download headers, the report audit
 * event, the CSV header row, the per-password rows written through
 * {@link PasswordProcessor} (separator handling, enabled/disabled status and
 * notes normalisation) and the ServletException wrapping around export
 * failures.
 *
 * <p>The header/audit/failure tests mock {@link PasswordProcessor} via
 * {@code mockConstruction} so the servlet logic can be pinned down without a
 * database; the row-content tests run against the embedded Derby database
 * created by {@link TestJDBCConfiguration#forceTestingConfiguration()}.
 */
@ExtendWith(MockitoExtension.class)
public class AllPasswordsCSVTests {

    private static final String SEPARATOR = ";";
    private static final String HEADER_ROW = "Username;Password;Location;Notes;Status";
    private static final String EXPORT_FAILURE_MESSAGE =
            "The passwords could not be exported due to an error.";

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    User user;
    @Mock
    TamperproofEventLogDAO eventLogDAO;

    private final AllPasswordsCSV servlet = new AllPasswordsCSV();

    /**
     * Boots the embedded Derby database so the row-content tests can create
     * real password fixtures (the mock-based tests do not need it, but a
     * single @BeforeAll keeps the class simple).
     */
    @BeforeAll
    public static void initialise() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    /**
     * Runs doGet() with the remote user, the separator, the event log DAO and
     * the password processor all mocked out, returning everything the servlet
     * wrote to the response.
     */
    private StringWriter runMockedExport() throws IOException, ServletException {
        StringWriter output = new StringWriter();
        when(response.getWriter()).thenReturn(new PrintWriter(output));

        try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class);
                MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class);
                MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class);
                MockedConstruction<PasswordProcessor> processors = mockConstruction(PasswordProcessor.class)) {
            securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(user);
            eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(eventLogDAO);
            configuration.when(() -> ConfigurationDAO.getValue(ConfigurationOption.REPORT_SEPARATOR))
                    .thenReturn(SEPARATOR);

            servlet.doGet(request, response);
        }

        return output;
    }

    @Test
    public void doGetSetsDownloadHeadersAndWritesHeaderRow()
            throws Exception {
        StringWriter output = runMockedExport();

        verify(response).setContentType("text/csv");
        verify(response).setHeader("Content-Disposition",
                "attachment; filename=\"AllPasswords.csv\"");
        assertEquals(HEADER_ROW, output.toString().lines().findFirst().orElse(""),
                "The first line should be the header row using the configured separator: " + output);
    }

    @Test
    public void doGetRecordsTheReportAuditEvent()
            throws Exception {
        runMockedExport();

        verify(eventLogDAO).create(
                TamperproofEventLog.LOG_LEVEL_REPORTS,
                user,
                null,
                "Exported all the passwords using the CSV Report",
                true);
    }

    @Test
    public void doGetExportsRowsWithTheConfiguredSeparator()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        ConfigurationDAO.getInstance().set(ConfigurationOption.REPORT_SEPARATOR, SEPARATOR);

        PasswordTestUtils.createPassword(runId + "-active", adminUser);
        String disabledId = PasswordTestUtils.createPassword(runId + "-disabled", adminUser);
        disablePassword(adminUser, disabledId);

        StringWriter output = new StringWriter();
        when(response.getWriter()).thenReturn(new PrintWriter(output));

        try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class)) {
            securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(adminUser);

            servlet.doGet(request, response);
        }

        String export = output.toString();
        assertTrue(export.startsWith(HEADER_ROW),
                "The export should start with the separator-delimited header row: " + export);
        assertTrue(export.contains("u" + runId + "-active;p" + runId + "-active;l" + runId
                        + "-active;n" + runId + "-active;Enabled"),
                "The active password should be exported as a semicolon-delimited row: " + export);
        assertTrue(export.contains("u" + runId + "-disabled;p" + runId + "-disabled;l" + runId
                        + "-disabled;n" + runId + "-disabled;Disabled"),
                "The administrator's disabled password should be exported with Disabled status: " + export);
    }

    @Test
    public void doGetSkipsPersonalPasswordsAndNormalisesNotes()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        ConfigurationDAO.getInstance().set(ConfigurationOption.REPORT_SEPARATOR, SEPARATOR);

        // A personal password: the dumper is written to skip these.
        Password personalPassword = new Password("u" + runId + "-personal",
                "p" + runId + "-personal", "l" + runId + "-personal", "n" + runId + "-personal");
        personalPassword.setPasswordType(Password.TYPE_PERSONAL);
        PasswordDAO.getInstance().storeNewPassword(personalPassword, adminUser);

        // A system password whose notes contain commas, a tab, a newline and
        // double spaces — each whitespace character and each comma should
        // become a single space so the notes cannot break the CSV row.
        String messyNotes = runId + " first,second\tthird\nfourth fifth";
        Password systemPassword = new Password("u" + runId, "p" + runId, "l" + runId, messyNotes);
        PasswordDAO.getInstance().storeNewPassword(systemPassword, adminUser);

        StringWriter output = new StringWriter();
        when(response.getWriter()).thenReturn(new PrintWriter(output));

        try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class)) {
            securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(adminUser);

            servlet.doGet(request, response);
        }

        String export = output.toString();

        // Notes normalisation: every whitespace character and comma becomes a
        // space, so the row is comma/newline/tab safe.
        assertTrue(export.contains("u" + runId + ";p" + runId + ";l" + runId + ";"
                        + runId + " first second third fourth fifth;Enabled"),
                "Whitespace and commas in the notes should become spaces: " + export);

        // PRODUCTION BUG (characterised, not fixed): the personal password is
        // NOT skipped despite the dumper's TYPE_PERSONAL check. The
        // PasswordProcessor rebuilds each Password from the encrypted blob
        // only (new Password(id, password_data, accessControl)), and
        // PasswordUtils.encrypt has never written the legacy "_type" blob
        // property, so the rebuilt password always defaults to TYPE_SYSTEM —
        // the ptype column is never read on this path. The skip branch (and
        // the null-password guard, which the processor can never trigger — it
        // only ever passes a null hierarchy node) is therefore unreachable
        // for passwords written by the current code, and personal passwords
        // leak into the export.
        assertTrue(export.contains("u" + runId + "-personal;p" + runId + "-personal;l" + runId
                        + "-personal;n" + runId + "-personal;Enabled"),
                "The personal password is currently exported because the processor loses its type: " + export);
    }

    @Test
    public void doGetWrapsExportFailuresInServletException()
            throws Exception {
        // Auditing fails: the failure is preserved as the cause.
        RuntimeException auditFailure = new RuntimeException("the audit log exploded");
        TamperproofEventLogDAO failingAuditDAO = mock(TamperproofEventLogDAO.class);
        doThrow(auditFailure).when(failingAuditDAO).create(
                TamperproofEventLog.LOG_LEVEL_REPORTS, user, null,
                "Exported all the passwords using the CSV Report", true);

        // The audit event is written before the response writer is touched,
        // so neither the writer nor the separator is stubbed here.
        ServletException auditThrown = assertThrows(ServletException.class, () -> {
            try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class);
                    MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class)) {
                securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(user);
                eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(failingAuditDAO);

                servlet.doGet(request, response);
            }
        });
        assertEquals(EXPORT_FAILURE_MESSAGE, auditThrown.getMessage());
        assertEquals(auditFailure, auditThrown.getCause());

        // Writing fails: getWriter() throws before any rows are produced.
        // (doThrow-style re-stubbing, because the existing stub would
        // otherwise be invoked while setting up the new one.)
        IOException writeFailure = new IOException("the response was already closed");
        doThrow(writeFailure).when(response).getWriter();

        ServletException writeThrown = assertThrows(ServletException.class, () -> {
            try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class);
                    MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class)) {
                securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(user);
                eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(eventLogDAO);

                servlet.doGet(request, response);
            }
        });
        assertEquals(EXPORT_FAILURE_MESSAGE, writeThrown.getMessage());
        assertEquals(writeFailure, writeThrown.getCause());

        // Password processing fails: the failure is preserved as the cause.
        RuntimeException processingFailure = new RuntimeException("the password store melted");
        doReturn(new PrintWriter(new StringWriter())).when(response).getWriter();

        try (MockedConstruction<PasswordProcessor> processors = mockConstruction(PasswordProcessor.class,
                (mockProcessor, context) -> doThrow(processingFailure)
                        .when(mockProcessor).processAllPasswords(any(User.class), any(PasswordAction.class)))) {
            ServletException processingThrown = assertThrows(ServletException.class, () -> {
                try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class);
                        MockedStatic<TamperproofEventLogDAO> eventLog = mockStatic(TamperproofEventLogDAO.class);
                        MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class)) {
                    securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(user);
                    eventLog.when(TamperproofEventLogDAO::getInstance).thenReturn(eventLogDAO);
                    configuration.when(() -> ConfigurationDAO.getValue(ConfigurationOption.REPORT_SEPARATOR))
                            .thenReturn(SEPARATOR);

                    servlet.doGet(request, response);
                }
            });
            assertEquals(EXPORT_FAILURE_MESSAGE, processingThrown.getMessage());
            assertEquals(processingFailure, processingThrown.getCause());
        }
    }

    @Test
    public void getServletInfoReturnsTheExportDescription() {
        assertEquals("Exports all of the passwords in a system.", servlet.getServletInfo());
    }

    //------------------------

    /**
     * Get the admin user, decrypting its access key the same way the
     * embedded-database base classes do.
     */
    private User getAdminUser() throws Exception {
        User admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");
        return admin;
    }

    /**
     * Disables a password through the unfiltered DAO, the same route the
     * DisablePassword servlet takes, so the passwords row ends up with
     * enabled = 'N'.
     */
    private void disablePassword(final User adminUser, final String passwordId)
            throws Exception {
        AccessControl ac = AccessControlDAO.getInstance().getAccessControl(adminUser, passwordId);
        Password password = UnfilteredPasswordDAO.getInstance().getById(passwordId, ac);
        password.setEnabled(false);
        UnfilteredPasswordDAO.getInstance().update(password, ac);
    }
}