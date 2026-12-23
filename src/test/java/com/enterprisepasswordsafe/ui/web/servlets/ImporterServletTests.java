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

import com.enterprisepasswordsafe.database.User;
import org.apache.commons.csv.CSVRecord;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for the failure handling {@link ImporterServlet} now provides
 * around import preparation: if {@code setImportAttributes} fails, the
 * user is shown the importer's own failure message and landed on the
 * import results page, instead of the exception escaping to the
 * container.
 */
@ExtendWith(MockitoExtension.class)
public class ImporterServletTests {

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;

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
}