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

import com.enterprisepasswordsafe.database.HierarchyNode;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import org.apache.commons.csv.CSVRecord;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.RequestDispatcher;
import javax.servlet.ServletConfig;
import javax.servlet.ServletContext;
import javax.servlet.ServletInputStream;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link ImporterServlet}: the failure handling it provides
 * around import preparation (if {@code setImportAttributes} fails, the
 * user is shown the importer's own failure message and landed on the
 * import results page, instead of the exception escaping to the
 * container), and the multipart import flow itself — form fields vs.
 * file parts, per-entry error numbering, upload/I/O failure handling and
 * the result attributes published for the results page — including an
 * end-to-end run through the real {@link ImportPasswords} servlet
 * against the embedded Derby database.
 */
@ExtendWith(MockitoExtension.class)
public class ImporterServletTests {

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;

    private static final String RESULTS_PAGE = "/system/import_results.jsp";
    private static final String BOUNDARY = "----EPSBoundary1234567890";

    /**
     * A minimal importer: {@code importEntry} is never reached by these
     * tests, and {@code setImportAttributes} fails on demand.
     */
    private static class TestImporter extends ImporterServlet {

        private RuntimeException setupFailure;

        private final List<String> loggedMessages = new ArrayList<>();

        @Override
        public void importEntry(final HttpServletRequest request, final User importingUser,
                final String parentNode, final CSVRecord csvRecord) {
            throw new UnsupportedOperationException("These tests never import entries.");
        }

        @Override
        protected void setImportAttributes(final HttpServletRequest request) {
            if (setupFailure != null) {
                throw setupFailure;
            }
        }

        @Override
        protected String getImportFailureMessage() {
            return "Group import failed.";
        }

        @Override
        public void log(final String message, final Throwable t) {
            loggedMessages.add(message);
        }
    }

    @Test
    public void setupFailureRedirectsToTheImportResultsPageWithError() throws Exception {
        TestImporter importer = new TestImporter();
        importer.setupFailure = new RuntimeException("DB exploded");

        when(request.getSession(true)).thenReturn(session);
        when(request.getContextPath()).thenReturn("/eps");

        importer.doPost(request, response);

        verify(response).sendRedirect("/eps/system/import_results.jsp");
        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "Group import failed.\n(DB exploded).");
        assertEquals(1, importer.loggedMessages.size());
        // The import itself must not have been attempted.
        verify(request, never()).getRequestDispatcher(anyString());
    }

    // ------------------------------------------------------------------
    // Multipart import behaviour: everything below drives the real
    // commons-fileupload parser through a mocked HttpServletRequest, so
    // the form-field/file discrimination, the per-entry error numbering
    // and the result attributes are all exercised end to end.
    // ------------------------------------------------------------------

    /**
     * A {@link ServletInputStream} backed by a byte array, optionally
     * failing its very first read with an {@link IOException} (used to
     * simulate an I/O failure while the upload is being read).
     */
    private static class ByteArrayServletInputStream extends ServletInputStream {

        private final ByteArrayInputStream in;
        private final IOException failure;

        ByteArrayServletInputStream(final byte[] bytes) {
            this(bytes, null);
        }

        ByteArrayServletInputStream(final byte[] bytes, final IOException failure) {
            this.in = new ByteArrayInputStream(bytes);
            this.failure = failure;
        }

        @Override
        public int read() throws IOException {
            if (failure != null) {
                throw failure;
            }
            return in.read();
        }

        @Override
        public int read(final byte[] b, final int off, final int len) throws IOException {
            if (failure != null) {
                throw failure;
            }
            return in.read(b, off, len);
        }

        @Override
        public boolean isFinished() {
            return in.available() == 0;
        }

        @Override
        public boolean isReady() {
            return true;
        }

        @Override
        public void setReadListener(final javax.servlet.ReadListener readListener) {
            // Not used by the upload parser.
        }
    }

    /**
     * Builds a multipart/form-data body containing one plain form field
     * followed by one file part whose content is {@code fileContent}.
     */
    private static byte[] multipartBody(final String fileContent) {
        StringBuilder sb = new StringBuilder();
        sb.append("--").append(BOUNDARY).append("\r\n");
        sb.append("Content-Disposition: form-data; name=\"comment\"\r\n");
        sb.append("\r\n");
        sb.append("this form field must not be imported\r\n");
        sb.append("--").append(BOUNDARY).append("\r\n");
        sb.append("Content-Disposition: form-data; name=\"importfile\"; filename=\"import.csv\"\r\n");
        sb.append("Content-Type: text/csv\r\n");
        sb.append("\r\n");
        sb.append(fileContent).append("\r\n");
        sb.append("--").append(BOUNDARY).append("--\r\n");
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    /**
     * One entry handed to {@link RecordingImporter#importEntry}: the
     * importing user, the parent node and the CSV record values.
     */
    private record ImportedEntry(User importingUser, String parentNode, List<String> values) {
    }

    /**
     * An importer that records every entry it is asked to import and can
     * be told to fail on given record values (by first column), so the
     * per-entry error handling of {@link ImporterServlet} can be
     * exercised without a database.
     */
    private static class RecordingImporter extends ImporterServlet {

        private final List<ImportedEntry> entries = new ArrayList<>();
        private final List<String> failOnUsernames = new ArrayList<>();
        private final List<String> loggedMessages = new ArrayList<>();

        @Override
        public void importEntry(final HttpServletRequest request, final User importingUser,
                final String parentNode, final CSVRecord csvRecord) throws Exception {
            List<String> values = new ArrayList<>();
            for (int i = 0; i < csvRecord.size(); i++) {
                values.add(csvRecord.get(i));
            }
            entries.add(new ImportedEntry(importingUser, parentNode, values));
            // Records are "location,username,password": fail by username.
            if (values.size() > 1 && failOnUsernames.contains(values.get(1))) {
                throw new RuntimeException("import exploded for " + values.get(1));
            }
        }

        @Override
        protected void setImportAttributes(final HttpServletRequest request) {
            // Nothing to prepare for these tests.
        }

        @Override
        protected String getImportFailureMessage() {
            return "Import failed.";
        }

        @Override
        public void log(final String message, final Throwable t) {
            loggedMessages.add(message);
        }
    }

    /**
     * Stubs the request so that {@link ImporterServlet#doPost} sees a
     * logged-in user importing into node {@code "0"}, and the multipart
     * body built by {@link #multipartBody} is served as the upload.
     */
    private void stubMultipartRequest(final byte[] body, final User importingUser) throws IOException {
        when(request.getContentType()).thenReturn("multipart/form-data; boundary=" + BOUNDARY);
        when(request.getCharacterEncoding()).thenReturn("UTF-8");
        when(request.getContentLength()).thenReturn(body.length);
        when(request.getInputStream()).thenReturn(new ByteArrayServletInputStream(body));
        when(request.getSession(false)).thenReturn(session);
        when(session.getAttribute(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE))
                .thenReturn(importingUser);
        when(request.getParameter("nodeId")).thenReturn(HierarchyNode.ROOT_NODE_ID);
    }

    /**
     * Stubs the forward to the import results page and returns the
     * dispatcher so tests can verify the forward happened.
     */
    private RequestDispatcher stubResultsForward() throws Exception {
        RequestDispatcher dispatcher = mock(RequestDispatcher.class);
        when(request.getRequestDispatcher(RESULTS_PAGE)).thenReturn(dispatcher);
        return dispatcher;
    }

    /**
     * Initialises the importer the way a servlet container would, with a
     * mocked {@link ServletConfig}/{@link ServletContext}, and returns
     * the context so tests can verify what was logged.
     *
     * <p>This matters for tests where {@code importEntry} fails:
     * {@code ImporterServlet.importFile} reports the failure through
     * {@code super.log(...)}, which resolves to {@code
     * GenericServlet.log} (bypassing any override on the test importer)
     * and would otherwise hit the uninitialised servlet config with a
     * {@code NullPointerException}.</p>
     */
    private ServletContext initImporterWithContainerLogging(final ImporterServlet importer)
            throws Exception {
        ServletContext servletContext = mock(ServletContext.class);
        ServletConfig config = mock(ServletConfig.class);
        // Lenient: only tests where a record actually fails reach the
        // container logger.
        lenient().when(config.getServletContext()).thenReturn(servletContext);
        importer.init(config);
        return servletContext;
    }

    @SuppressWarnings("unchecked")
    private static List<String> capturedErrorList(final HttpServletRequest request) {
        ArgumentCaptor<List<String>> captor = ArgumentCaptor.forClass(List.class);
        verify(request).setAttribute(eq(BaseServlet.ERROR_TEXT_LIST), captor.capture());
        return captor.getValue();
    }

    /**
     * Issue test 1: a multipart request carrying form fields plus one
     * file must import only the file, and every CSV record must be
     * handed to {@code importEntry} together with the importing user
     * and the parent node.
     */
    @Test
    public void multipartRequestWithFormFieldsAndFileImportsOnlyTheFilePassingUserAndParentNodeToEachEntry()
            throws Exception {
        User importingUser = mock(User.class);
        RecordingImporter importer = new RecordingImporter();
        stubMultipartRequest(multipartBody("500,alice,secret\n700,bob,hunter2"), importingUser);
        RequestDispatcher dispatcher = stubResultsForward();

        importer.doPost(request, response);

        // Only the file part is imported: the form field must not have
        // produced an entry (which would have failed CSV parsing or
        // shown up as an extra entry).
        assertEquals(2, importer.entries.size());
        for (ImportedEntry entry : importer.entries) {
            assertEquals(importingUser, entry.importingUser());
            assertEquals(HierarchyNode.ROOT_NODE_ID, entry.parentNode());
        }
        assertEquals(List.of("500", "alice", "secret"), importer.entries.get(0).values());
        assertEquals(List.of("700", "bob", "hunter2"), importer.entries.get(1).values());

        verify(request).setAttribute(BaseServlet.COUNT, 2);
        assertTrue(capturedErrorList(request).isEmpty());
        verify(request).setAttribute("errorCount", "0");
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * Issue test 2: a single failing entry is recorded against its entry
     * number and the records after it are still imported. Note the entry
     * number counts successfully imported entries, not record positions
     * (see {@code ImporterServlet.getErrorMessage}).
     */
    @Test
    public void failingEntryIsRecordedWithItsEntryNumberWhileLaterRecordsContinueImporting()
            throws Exception {
        User importingUser = mock(User.class);
        RecordingImporter importer = new RecordingImporter();
        importer.failOnUsernames.add("baduser");
        stubMultipartRequest(multipartBody("500,alice,secret\n500,baduser,boom\n700,carol,other"),
                importingUser);
        RequestDispatcher dispatcher = stubResultsForward();
        ServletContext servletContext = initImporterWithContainerLogging(importer);

        importer.doPost(request, response);

        assertEquals(3, importer.entries.size());
        verify(request).setAttribute(BaseServlet.COUNT, 2);
        List<String> errors = capturedErrorList(request);
        assertEquals(1, errors.size());
        assertEquals("Error on entry #1: import exploded for baduser", errors.get(0));
        verify(request).setAttribute("errorCount", "1");
        // The failure was also logged through the container logger.
        verify(servletContext).log(
                contains("Error on entry #1: import exploded for baduser"), any(Throwable.class));
        verify(dispatcher).forward(request, response);
    }

    /**
     * Issue test 3a: an upload that is not multipart at all is rejected
     * by commons-fileupload; the failure is recorded as an import error
     * and the user is still forwarded to the results page.
     */
    @Test
    public void nonMultipartUploadFailureAddsAnErrorAndStillForwardsToTheResultsPage()
            throws Exception {
        User importingUser = mock(User.class);
        RecordingImporter importer = new RecordingImporter();
        when(request.getContentType()).thenReturn("application/x-www-form-urlencoded");
        when(request.getSession(false)).thenReturn(session);
        when(session.getAttribute(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE))
                .thenReturn(importingUser);
        when(request.getParameter("nodeId")).thenReturn(HierarchyNode.ROOT_NODE_ID);
        RequestDispatcher dispatcher = stubResultsForward();

        importer.doPost(request, response);

        verify(request).setAttribute(BaseServlet.COUNT, 0);
        List<String> errors = capturedErrorList(request);
        assertEquals(1, errors.size());
        assertEquals("the request doesn't contain a multipart/form-data or multipart/mixed "
                + "stream, content type header is application/x-www-form-urlencoded", errors.get(0));
        verify(request).setAttribute("errorCount", "1");
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * Issue test 3b: an I/O failure while reading the uploaded stream is
     * recorded as an import error and the user is still forwarded to the
     * results page.
     */
    @Test
    public void ioFailureWhileReadingTheUploadAddsAnErrorAndStillForwardsToTheResultsPage()
            throws Exception {
        User importingUser = mock(User.class);
        RecordingImporter importer = new RecordingImporter();
        when(request.getContentType()).thenReturn("multipart/form-data; boundary=" + BOUNDARY);
        when(request.getCharacterEncoding()).thenReturn("UTF-8");
        when(request.getContentLength()).thenReturn(100);
        // The stream fails on its very first read.
        when(request.getInputStream())
                .thenReturn(new ByteArrayServletInputStream(new byte[0], new IOException("disk on fire")));
        when(request.getSession(false)).thenReturn(session);
        when(session.getAttribute(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE))
                .thenReturn(importingUser);
        when(request.getParameter("nodeId")).thenReturn(HierarchyNode.ROOT_NODE_ID);
        RequestDispatcher dispatcher = stubResultsForward();

        importer.doPost(request, response);

        verify(request).setAttribute(BaseServlet.COUNT, 0);
        List<String> errors = capturedErrorList(request);
        assertEquals(1, errors.size());
        assertEquals("disk on fire", errors.get(0));
        verify(request).setAttribute("errorCount", "1");
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * Regression coverage for issue #379: malformed CSV used to escape the
     * error handling — commons-csv throws an unchecked
     * {@link IllegalStateException} while the parser is being iterated,
     * which bypassed both the per-entry error handling in
     * {@code ImporterServlet.importFile} and the
     * {@code FileUploadException | IOException} catch around the upload
     * loop, so neither an error was recorded nor the results page reached
     * (in production {@code BaseServlet.service}'s catch-all turned this
     * into a redirect carrying only a session error message, losing the
     * import statistics). The parser loop is now wrapped: the failure is
     * recorded as an import error and the results page is reached.
     */
    @Test
    public void malformedCsvIsRecordedAsAnErrorAndTheResultsPageIsReached()
            throws Exception {
        User importingUser = mock(User.class);
        RecordingImporter importer = new RecordingImporter();
        // An unterminated quoted field: the CSV parser cannot recover.
        stubMultipartRequest(multipartBody("500,alice,\"unterminated\n700,bob,other"), importingUser);
        RequestDispatcher dispatcher = stubResultsForward();
        ServletContext servletContext = initImporterWithContainerLogging(importer);

        importer.doPost(request, response);

        // The parser failure was recorded against the import...
        List<String> errors = capturedErrorList(request);
        assertEquals(1, errors.size());
        assertTrue(errors.get(0).startsWith("Error on entry #0: "),
                "The recorded error should name the entry, got: " + errors.get(0));
        assertTrue(errors.get(0).contains("EOF reached before encapsulated token finished"),
                "The parser failure should be named in the recorded error, got: "
                        + errors.get(0));
        verify(request).setAttribute(BaseServlet.COUNT, 0);
        verify(request).setAttribute("errorCount", "1");
        // ...and it was logged through the container logger.
        verify(servletContext).log(contains("Error on entry #0: "), any(Throwable.class));
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * Regression coverage for issue #379: records parsed before the
     * malformed one must still be counted in the import report — they used
     * to be silently lost when the unchecked exception escaped the
     * iteration.
     */
    @Test
    public void malformedCsvStillCountsRecordsParsedBeforeIt()
            throws Exception {
        User importingUser = mock(User.class);
        RecordingImporter importer = new RecordingImporter();
        // The first record is well-formed; the second opens a quoted
        // field that is never closed.
        stubMultipartRequest(multipartBody("500,alice,secret\n700,bob,\"unterminated\n"),
                importingUser);
        RequestDispatcher dispatcher = stubResultsForward();
        initImporterWithContainerLogging(importer);

        importer.doPost(request, response);

        // The record before the malformed one was imported and counted...
        assertEquals(1, importer.entries.size());
        verify(request).setAttribute(BaseServlet.COUNT, 1);

        // ...and the parse failure was recorded against the import.
        List<String> errors = capturedErrorList(request);
        assertEquals(1, errors.size());
        assertTrue(errors.get(0).startsWith("Error on entry #1: "),
                "The recorded error should name the entry, got: " + errors.get(0));
        verify(request).setAttribute("errorCount", "1");
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * Issue test 4a: when every record fails, nothing is imported and
     * every failure is recorded. Because the entry number counts
     * successful imports, both errors are reported against entry #0.
     */
    @Test
    public void allRecordsFailingReportsZeroImportsWithOneErrorPerRecord() throws Exception {
        User importingUser = mock(User.class);
        RecordingImporter importer = new RecordingImporter();
        importer.failOnUsernames.add("baduser");
        stubMultipartRequest(multipartBody("500,baduser,one\n500,baduser,two"), importingUser);
        RequestDispatcher dispatcher = stubResultsForward();
        ServletContext servletContext = initImporterWithContainerLogging(importer);

        importer.doPost(request, response);

        assertEquals(2, importer.entries.size());
        verify(request).setAttribute(BaseServlet.COUNT, 0);
        List<String> errors = capturedErrorList(request);
        assertEquals(List.of(
                "Error on entry #0: import exploded for baduser",
                "Error on entry #0: import exploded for baduser"), errors);
        verify(request).setAttribute("errorCount", "2");
        // Both failures were logged through the container logger.
        verify(servletContext, times(2)).log(
                contains("Error on entry #0: import exploded for baduser"), any(Throwable.class));
        verify(dispatcher).forward(request, response);
    }

    /**
     * Issue test 4b: an empty file contains no records at all, so the
     * import reports zero imports and zero errors.
     */
    @Test
    public void emptyFileReportsZeroImportsAndZeroErrors() throws Exception {
        User importingUser = mock(User.class);
        RecordingImporter importer = new RecordingImporter();
        stubMultipartRequest(multipartBody(""), importingUser);
        RequestDispatcher dispatcher = stubResultsForward();

        importer.doPost(request, response);

        assertTrue(importer.entries.isEmpty());
        verify(request).setAttribute(BaseServlet.COUNT, 0);
        assertTrue(capturedErrorList(request).isEmpty());
        verify(request).setAttribute("errorCount", "0");
        verify(dispatcher).forward(request, response);
    }

    /**
     * Issue test 5: a fully successful multi-record import reports the
     * exact number of imported records and an empty error list.
     */
    @Test
    public void successfulMultiRecordImportReportsExactCountAndEmptyErrorList() throws Exception {
        User importingUser = mock(User.class);
        RecordingImporter importer = new RecordingImporter();
        stubMultipartRequest(multipartBody("500,alice,secret\n700,bob,hunter2\n900,carol,third"),
                importingUser);
        RequestDispatcher dispatcher = stubResultsForward();

        importer.doPost(request, response);

        assertEquals(3, importer.entries.size());
        verify(request).setAttribute(BaseServlet.COUNT, 3);
        assertTrue(capturedErrorList(request).isEmpty());
        verify(request).setAttribute("errorCount", "0");
        verify(dispatcher).forward(request, response);
    }

    // ------------------------------------------------------------------
    // End-to-end import through the real ImportPasswords servlet against
    // the embedded Derby database: proves the servlet wiring (import
    // attributes, importing user, parent node, result attributes) works
    // with a real importer that really writes to the database.
    // ------------------------------------------------------------------

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    /**
     * The real {@link ImportPasswords} servlet imports a multipart CSV
     * of password records into the database: each record is created via
     * {@code PasswordImporter} (which would throw — and so be recorded
     * as an import error — if anything went wrong), and the results page
     * attributes reflect exactly what was imported.
     */
    @Test
    public void realPasswordImportViaImportPasswordsPersistsRecordsAndReportsTheCount()
            throws Exception {
        User admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");

        // Back the mocked request with a real attribute map so that the
        // attributes setImportAttributes publishes (adminGroup, node,
        // node_parents) are visible to importEntry, exactly as in a real
        // container.
        Map<String, Object> attributes = new HashMap<>();
        lenient().when(request.getAttribute(anyString()))
                .thenAnswer(invocation -> attributes.get(invocation.<String>getArgument(0)));
        lenient().doAnswer(invocation -> {
            attributes.put(invocation.getArgument(0), invocation.getArgument(1));
            return null;
        }).when(request).setAttribute(anyString(), any());

        when(request.getContentType()).thenReturn("multipart/form-data; boundary=" + BOUNDARY);
        when(request.getCharacterEncoding()).thenReturn("UTF-8");
        when(request.getContentLength()).thenReturn(1000);
        // PasswordImporter treats every record as data (no header row):
        // location, username, password.
        when(request.getInputStream()).thenReturn(new ByteArrayServletInputStream(
                multipartBody("500,dbimportuser1,secret1\n500,dbimportuser2,secret2")));
        when(request.getSession(false)).thenReturn(session);
        when(session.getAttribute(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE))
                .thenReturn(admin);
        when(request.getParameter("nodeId")).thenReturn(HierarchyNode.ROOT_NODE_ID);
        RequestDispatcher dispatcher = stubResultsForward();
        ImportPasswords importer = new ImportPasswords();
        // Container-style logging in case a record fails, so the real
        // error (not an NPE from the uninitialised servlet config) is
        // what the assertions report.
        initImporterWithContainerLogging(importer);

        importer.doPost(request, response);

        // Both records imported without error.
        verify(request).setAttribute(BaseServlet.COUNT, 2);
        assertTrue(capturedErrorList(request).isEmpty());
        verify(request).setAttribute("errorCount", "0");
        verify(dispatcher).forward(request, response);

        // setImportAttributes resolved the real hierarchy node and the
        // admin group for the importing user.
        assertNotNull(attributes.get(BaseServlet.NODE));
        assertNotNull(attributes.get(BaseServlet.NODE_PARENTAGE));
        assertNotNull(attributes.get("adminGroup"));
    }
}