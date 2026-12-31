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
import com.enterprisepasswordsafe.ui.web.utils.SecurityUtils;
import com.enterprisepasswordsafe.ui.web.utils.ServletUtils;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;
import org.apache.commons.fileupload.FileItem;
import org.apache.commons.fileupload.FileItemFactory;
import org.apache.commons.fileupload.FileUploadException;
import org.apache.commons.fileupload.disk.DiskFileItemFactory;
import org.apache.commons.fileupload.servlet.ServletFileUpload;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.List;


public abstract class ImporterServlet extends BaseServlet {

    /**
     * The page showing how many entries were imported and listing any
     * errors; also the page users are landed on if the import cannot be
     * prepared at all.
     */
    private static final String IMPORT_RESULTS_PAGE = "/system/import_results.jsp";

    @Override
	protected String getErrorPage(final HttpServletRequest request) {
        return IMPORT_RESULTS_PAGE;
    }

    /**
     * The message shown to the user if the import could not be prepared
     * (for instance because the attributes the import needs could not be
     * loaded). Declared once per importer instead of being re-implemented
     * as a try/catch in every subclass's {@link #setImportAttributes}.
     */
    protected abstract String getImportFailureMessage();

    @Override
	protected final void doPost(final HttpServletRequest request, final HttpServletResponse response)
            throws ServletException, IOException {
        try {
            setImportAttributes(request);
        } catch (Exception ex) {
            log("There was a problem preparing the import.", ex);
            ServletUtils.getInstance().generateErrorMessage(request, getImportFailureMessage(), ex);
            redirectTo(request, response, IMPORT_RESULTS_PAGE);
            return;
        }

        User importingUser = SecurityUtils.getRemoteUser(request);
        String parentNode = ServletUtils.getInstance().getNodeId(request);

        FileItemFactory factory = new DiskFileItemFactory();
        ServletFileUpload upload = new ServletFileUpload(factory);

        ImportStatus importStatus = new ImportStatus();
        try {
            for (FileItem fi : upload.parseRequest(request)) {
                if (!fi.isFormField()) {
                    importFile(request, importingUser, parentNode, importStatus, fi);
                }
            }
        } catch (FileUploadException | IOException ex) {
            importStatus.addError( ex.getMessage() );
        }

        request.setAttribute(BaseServlet.COUNT, importStatus.getImportCount());
        request.setAttribute(BaseServlet.ERROR_TEXT_LIST, importStatus.getErrors());
        request.setAttribute("errorCount", Integer.toString(importStatus.getErrorCount()));

        forwardTo(request, response, IMPORT_RESULTS_PAGE);
    }

    private void importFile(HttpServletRequest request, User importingUser, String parentNode,
                             ImportStatus importStatus, FileItem fileItem)
        throws IOException {
        String data = new String(fileItem.get());

        try (StringReader reader = new StringReader(data)) {
            try (CSVParser parser = new CSVParser(reader, CSVFormat.RFC4180.withEscape('\\'))) {
                try {
                    for (CSVRecord record : parser) {
                        try {
                            importEntry(request, importingUser, parentNode, record);
                            importStatus.increaseImportCount();
                        } catch (Exception ex) {
                            String errorText = getErrorMessage(importStatus, ex);
                            super.log(errorText, ex);
                            importStatus.addError(errorText);
                        }
                    }
                } catch (RuntimeException ex) {
                    // Malformed CSV (for instance an unterminated
                    // quote) makes commons-csv throw unchecked
                    // exceptions mid-iteration. Record the failure
                    // against the import so the results page still
                    // reports everything imported before it, instead
                    // of the exception escaping the error handling and
                    // losing the whole import report (issue #379).
                    String errorText = getErrorMessage(importStatus, ex);
                    super.log(errorText, ex);
                    importStatus.addError(errorText);
                }
            }
        }
    }

    private String getErrorMessage(final ImportStatus status, final Exception ex) {
        final String message = ex.getMessage();
        return "Error on entry #" + status.importCount + ": "
                + (message != null ? message : ex.toString());
    }

    /**
     * Imports a single CSV entry. Implementations should not wrap
     * exceptions: the per-entry error handling in {@link #importFile}
     * already records the failure against the entry, and wrapping would
     * replace the real cause with a generic message.
     */
    public abstract void importEntry(HttpServletRequest request, User importingUser, String parentNode,
                                    CSVRecord csvRecord)
		throws Exception;

    /**
     * Sets the request attributes the import needs (e.g. the admin group).
     * Implementations should not wrap exceptions — the base class turns
     * anything thrown here into an error message built from
     * {@link #getImportFailureMessage()} and lands the user on the import
     * results page.
     */
    protected abstract void setImportAttributes(final HttpServletRequest request)
    	throws Exception;

    private static class ImportStatus {
        private int importCount = 0;
        private final List<String> errors = new ArrayList<>();

        void increaseImportCount() {
            importCount++;
        }

        int getImportCount() {
            return importCount;
        }

        void addError(final String error) {
            errors.add(error);
        }

        int getErrorCount() {
            return errors.size();
        }

        List<String> getErrors() {
            return errors;
        }
    }
}
