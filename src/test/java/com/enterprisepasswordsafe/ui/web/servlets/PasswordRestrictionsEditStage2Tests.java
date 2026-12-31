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

import com.enterprisepasswordsafe.database.PasswordRestriction;
import com.enterprisepasswordsafe.database.PasswordRestrictionDAO;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;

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

import java.sql.SQLException;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link PasswordRestrictionsEditStage2}: the edit-form handler
 * that applies a set of password-restriction parameters to an existing
 * restriction row. The happy paths run against the real embedded Derby
 * database (restrictions seeded through {@link PasswordRestrictionDAO}),
 * the DAO failure paths pin the wrapping of {@link SQLException}s in the
 * generic servlet error, and the error-page contract is pinned both on
 * {@code getErrorPage} and through the catch-all in
 * {@link BaseServlet#service}.
 *
 * <p>Invalid names, negative numeric values and inverted length bounds are
 * rejected before persistence. Missing and unknown ids produce a controlled
 * ServletException. Zero remains valid, and the valid-edit and DAO-failure
 * tests below retain their original contracts.
 */
@ExtendWith(MockitoExtension.class)
public class PasswordRestrictionsEditStage2Tests {

    /**
     * One integer form parameter the servlet parses, in the order the servlet
     * reads them, with the exact field-specific error message it produces
     * when the value is missing or not an integer.
     */
    private record NumericField(String parameter, String errorMessage) {
    }

    // The servlet reads the parameters in this order, throwing a
    // field-specific ServletException at the first one that does not parse
    // (the literal "size_max" used by the servlet equals the add-stage
    // MAX_SIZE_PARAMETER constant).
    private static final List<NumericField> NUMERIC_FIELDS = List.of(
            new NumericField(PasswordRestrictionsAddStage2.SPECIAL_COUNT_PARAMETER,
                    "The minimum number of special characters must be an integer value."),
            new NumericField(PasswordRestrictionsAddStage2.NUMERIC_COUNT_PARAMETER,
                    "The minimum number of numeric characters must be an integer value."),
            new NumericField(PasswordRestrictionsAddStage2.UPPER_COUNT_PARAMETER,
                    "The minimum number of upper case characters must be an integer value."),
            new NumericField(PasswordRestrictionsAddStage2.LOWER_COUNT_PARAMETER,
                    "The minimum number of lower case characters must be an integer value."),
            new NumericField(PasswordRestrictionsAddStage2.MIN_SIZE_PARAMETER,
                    "The minimum length must be an integer value."),
            new NumericField(PasswordRestrictionsAddStage2.MAX_SIZE_PARAMETER,
                    "The maximum length must be an integer value."),
            new NumericField(PasswordRestrictionsEditStage2.LIFETIME_PARAMETER,
                    "The default validity must be an integer value."));

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;

    private PasswordRestrictionDAO dao;

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    /**
     * The embedded database is shared by every test method in this class, so
     * each test starts from an empty password_restrictions table (this also
     * removes the login restriction seeded by the schema) to keep the
     * getAll() assertions deterministic. The wipe goes through the DAO
     * itself, so no hand-written SQL is needed.
     */
    @BeforeEach
    public void clearRestrictionTable() throws SQLException {
        dao = PasswordRestrictionDAO.getInstance();
        for (PasswordRestriction.Summary summary : dao.getAll()) {
            dao.delete(summary.getId());
        }
    }

    //------------------------
    // Helpers.
    //------------------------

    /**
     * Seeds one restriction with easily distinguishable values: name "Seed
     * restriction", minLower=1, minUpper=2, minNumeric=3, minSpecial=4,
     * minLength=5, maxLength=50, special="old#$", lifetime=100.
     */
    private PasswordRestriction seedRestriction() throws SQLException {
        return dao.create("Seed restriction", 1, 2, 3, 4, 5, 50, "old#$", 100);
    }

    /**
     * A fresh request mock stubbed with all ten form parameters the servlet
     * reads on a fully populated edit. Every stub is consumed when the
     * request gets as far as the DAO update.
     */
    private HttpServletRequest newEditRequest(final String id, final String specialMin,
            final String numericMin, final String upperMin, final String lowerMin,
            final String sizeMin, final String sizeMax, final String lifetime,
            final String specialCharacters, final String name) {
        HttpServletRequest editRequest = mock(HttpServletRequest.class);
        when(editRequest.getParameter(PasswordRestrictionsEditStage2.ID_PARAMETER))
                .thenReturn(id);
        when(editRequest.getParameter(PasswordRestrictionsAddStage2.SPECIAL_COUNT_PARAMETER))
                .thenReturn(specialMin);
        when(editRequest.getParameter(PasswordRestrictionsAddStage2.NUMERIC_COUNT_PARAMETER))
                .thenReturn(numericMin);
        when(editRequest.getParameter(PasswordRestrictionsAddStage2.UPPER_COUNT_PARAMETER))
                .thenReturn(upperMin);
        when(editRequest.getParameter(PasswordRestrictionsAddStage2.LOWER_COUNT_PARAMETER))
                .thenReturn(lowerMin);
        when(editRequest.getParameter(PasswordRestrictionsAddStage2.MIN_SIZE_PARAMETER))
                .thenReturn(sizeMin);
        when(editRequest.getParameter(PasswordRestrictionsAddStage2.MAX_SIZE_PARAMETER))
                .thenReturn(sizeMax);
        when(editRequest.getParameter(PasswordRestrictionsEditStage2.LIFETIME_PARAMETER))
                .thenReturn(lifetime);
        when(editRequest.getParameter(PasswordRestrictionsAddStage2.SPECIAL_CHARACTERS_PARAMETER))
                .thenReturn(specialCharacters);
        when(editRequest.getParameter(PasswordRestrictionsEditStage2.NAME_PARAMETER))
                .thenReturn(name);
        return editRequest;
    }

    /**
     * Stubs the two context lookups used after a successful update: the
     * context path prefix for the redirect and the session that carries the
     * success message.
     */
    private void stubNavigation(final HttpServletRequest editRequest) {
        when(editRequest.getContextPath()).thenReturn("/eps");
        when(editRequest.getSession(true)).thenReturn(session);
    }

    /**
     * Asserts the table still holds exactly the seeded row with every field
     * intact — used to prove nothing was written on the failure paths.
     */
    private void assertRestrictionUnchanged(final PasswordRestriction expected)
            throws SQLException {
        assertEquals(1, dao.getAll().size(),
                "The restriction table must be untouched");
        PasswordRestriction actual = dao.getById(expected.getId());
        assertNotNull(actual, "The seeded restriction must still exist");
        assertEquals(expected.getId(), actual.getId());
        assertEquals(expected.getName(), actual.getName());
        assertEquals(expected.getMinSpecial(), actual.getMinSpecial());
        assertEquals(expected.getMinNumeric(), actual.getMinNumeric());
        assertEquals(expected.getMinUpper(), actual.getMinUpper());
        assertEquals(expected.getMinLower(), actual.getMinLower());
        assertEquals(expected.getMinLength(), actual.getMinLength());
        assertEquals(expected.getMaxLength(), actual.getMaxLength());
        assertEquals(expected.getSpecialCharacters(), actual.getSpecialCharacters());
        assertEquals(expected.getLifetime(), actual.getLifetime());
    }

    //------------------------
    // Missing/unknown id: controlled errors and no update.
    //------------------------

    @Test
    public void unknownIdProducesControlledServletErrorWithoutUpdating() throws Exception {
        PasswordRestriction seeded = seedRestriction();

        HttpServletRequest unknownIdRequest = mock(HttpServletRequest.class);
        when(unknownIdRequest.getParameter(PasswordRestrictionsEditStage2.ID_PARAMETER))
                .thenReturn("no-such-id");

        ServletException thrown = assertThrows(ServletException.class,
                () -> new PasswordRestrictionsEditStage2()
                        .doPost(unknownIdRequest, response));

        assertEquals("The restriction could not be found.", thrown.getMessage());
        assertRestrictionUnchanged(seeded);
        verify(response, never()).sendRedirect(anyString());
        verify(session, never()).setAttribute(anyString(), any());
    }

    @Test
    public void missingOrBlankIdProducesControlledServletErrorWithoutUpdating() throws Exception {
        PasswordRestriction seeded = seedRestriction();

        for (String id : new String[] { null, "", "   " }) {
            HttpServletRequest emptyRequest = mock(HttpServletRequest.class);
            when(emptyRequest.getParameter(PasswordRestrictionsEditStage2.ID_PARAMETER))
                    .thenReturn(id);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> new PasswordRestrictionsEditStage2()
                            .doPost(emptyRequest, response));

            assertEquals("The restriction could not be found.", thrown.getMessage());
            assertRestrictionUnchanged(seeded);
            verify(response, never()).sendRedirect(anyString());
        }
        verify(session, never()).setAttribute(anyString(), any());
    }

    //------------------------
    // Field-specific integer validation.
    //------------------------

    /**
     * Each of the seven integer parameters, when missing (the mock returns
     * null and Integer.parseInt(null) throws), must produce its own error
     * message and must not update anything. Only the parameters read before
     * the failing one are stubbed: the servlet stops at the first
     * unparseable value.
     */
    @Test
    public void missingNumericParametersProduceFieldSpecificErrorsWithoutUpdating()
            throws Exception {
        PasswordRestriction seeded = seedRestriction();

        for (int index = 0; index < NUMERIC_FIELDS.size(); index++) {
            NumericField failing = NUMERIC_FIELDS.get(index);
            HttpServletRequest fieldRequest = mock(HttpServletRequest.class);
            when(fieldRequest.getParameter(PasswordRestrictionsEditStage2.ID_PARAMETER))
                    .thenReturn(seeded.getId());
            for (int earlier = 0; earlier < index; earlier++) {
                when(fieldRequest.getParameter(NUMERIC_FIELDS.get(earlier).parameter()))
                        .thenReturn("1");
            }
            // The failing parameter is deliberately left unstubbed, so
            // getParameter() returns null and parseInt(null) throws.

            ServletException thrown = assertThrows(ServletException.class,
                    () -> new PasswordRestrictionsEditStage2()
                            .doPost(fieldRequest, response),
                    "A missing " + failing.parameter()
                            + " must produce a field-specific error");

            assertEquals(failing.errorMessage(), thrown.getMessage(),
                    "Wrong error message for missing " + failing.parameter());
            verify(response, never()).sendRedirect(anyString());
        }

        verify(session, never()).setAttribute(anyString(), any());
        assertRestrictionUnchanged(seeded);
    }

    /**
     * As above, but each parameter is present and non-numeric ("not-a-number"
     * is not parseable as an int), which must hit the same field-specific
     * error and the same no-write guarantee.
     */
    @Test
    public void nonNumericParametersProduceFieldSpecificErrorsWithoutUpdating()
            throws Exception {
        PasswordRestriction seeded = seedRestriction();

        for (int index = 0; index < NUMERIC_FIELDS.size(); index++) {
            NumericField failing = NUMERIC_FIELDS.get(index);
            HttpServletRequest fieldRequest = mock(HttpServletRequest.class);
            when(fieldRequest.getParameter(PasswordRestrictionsEditStage2.ID_PARAMETER))
                    .thenReturn(seeded.getId());
            for (int earlier = 0; earlier < index; earlier++) {
                when(fieldRequest.getParameter(NUMERIC_FIELDS.get(earlier).parameter()))
                        .thenReturn("1");
            }
            when(fieldRequest.getParameter(failing.parameter()))
                    .thenReturn("not-a-number");

            ServletException thrown = assertThrows(ServletException.class,
                    () -> new PasswordRestrictionsEditStage2()
                            .doPost(fieldRequest, response),
                    "A non-numeric " + failing.parameter()
                            + " must produce a field-specific error");

            assertEquals(failing.errorMessage(), thrown.getMessage(),
                    "Wrong error message for non-numeric " + failing.parameter());
            verify(response, never()).sendRedirect(anyString());
        }

        verify(session, never()).setAttribute(anyString(), any());
        assertRestrictionUnchanged(seeded);
    }

    //------------------------
    // Semantic form validation: invalid values are not persisted.
    //------------------------

    @Test
    public void negativeNumericValuesAreRejectedWithoutUpdating() throws Exception {
        PasswordRestriction seeded = seedRestriction();
        List<String> errors = List.of(
                "The minimum number of special characters must not be negative.",
                "The minimum number of numeric characters must not be negative.",
                "The minimum number of upper case characters must not be negative.",
                "The minimum number of lower case characters must not be negative.",
                "The minimum length must not be negative.",
                "The maximum length must not be negative.",
                "The default validity must not be negative.");

        for (int index = 0; index < NUMERIC_FIELDS.size(); index++) {
            String[] values = { "1", "1", "1", "1", "5", "50", "100" };
            values[index] = "-1";
            HttpServletRequest invalidRequest = newEditRequest(seeded.getId(),
                    values[0], values[1], values[2], values[3], values[4], values[5],
                    values[6], "old#$", "Negative policy");

            ServletException thrown = assertThrows(ServletException.class,
                    () -> new PasswordRestrictionsEditStage2()
                            .doPost(invalidRequest, response));

            assertEquals(errors.get(index), thrown.getMessage());
            assertRestrictionUnchanged(seeded);
            verify(response, never()).sendRedirect(anyString());
        }
        verify(session, never()).setAttribute(anyString(), any());
    }

    @Test
    public void minLengthGreaterThanMaxLengthIsRejectedWithoutUpdating() throws Exception {
        PasswordRestriction seeded = seedRestriction();
        HttpServletRequest invalidRequest = newEditRequest(seeded.getId(),
                "1", "0", "0", "0", "100", "10", "0", "", "Inverted bounds");

        ServletException thrown = assertThrows(ServletException.class,
                () -> new PasswordRestrictionsEditStage2()
                        .doPost(invalidRequest, response));

        assertEquals("The minimum length must not be greater than the maximum length.",
                thrown.getMessage());
        assertRestrictionUnchanged(seeded);
        verify(response, never()).sendRedirect(anyString());
        verify(session, never()).setAttribute(anyString(), any());
    }

    @Test
    public void blankNamesAreRejectedWithoutUpdating() throws Exception {
        PasswordRestriction seeded = seedRestriction();

        for (String blankName : new String[] { null, "", "   " }) {
            HttpServletRequest invalidRequest = newEditRequest(seeded.getId(),
                    "1", "1", "1", "1", "8", "32", "90", "!@#", blankName);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> new PasswordRestrictionsEditStage2()
                            .doPost(invalidRequest, response));

            assertEquals("The name must not be blank.", thrown.getMessage());
            assertRestrictionUnchanged(seeded);
            verify(response, never()).sendRedirect(anyString());
        }
        verify(session, never()).setAttribute(anyString(), any());
    }

    @Test
    public void zeroValuesAreAcceptedAndUpdateRestriction() throws Exception {
        PasswordRestriction seeded = seedRestriction();
        HttpServletRequest editRequest = newEditRequest(seeded.getId(),
                "0", "0", "0", "0", "0", "0", "0", "", "Zero policy");
        stubNavigation(editRequest);

        new PasswordRestrictionsEditStage2().doPost(editRequest, response);

        PasswordRestriction updated = dao.getById(seeded.getId());
        assertNotNull(updated);
        assertEquals("Zero policy", updated.getName());
        assertEquals(0, updated.getMinSpecial());
        assertEquals(0, updated.getMinLength());
        assertEquals(0, updated.getMaxLength());
        assertEquals(0, updated.getLifetime());
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "Zero policy has been updated.");
        verify(response).sendRedirect("/eps/admin/PasswordRestrictions");
    }

    //------------------------
    // Happy path.
    //------------------------

    /**
     * A fully valid edit updates every restriction field on the seeded row
     * in place (same id, still exactly one row), stores the success message
     * in the session and redirects to /admin/PasswordRestrictions.
     */
    @Test
    public void validEditUpdatesEveryFieldInPlaceWithSuccessMessageAndRedirect()
            throws Exception {
        PasswordRestriction seeded = seedRestriction();

        HttpServletRequest editRequest = newEditRequest(seeded.getId(),
                "6", "5", "4", "3", "12", "64", "900", "!@%", "Renamed policy");
        stubNavigation(editRequest);

        new PasswordRestrictionsEditStage2().doPost(editRequest, response);

        assertEquals(1, dao.getAll().size(),
                "An edit must not create a second restriction");
        PasswordRestriction updated = dao.getById(seeded.getId());
        assertNotNull(updated);
        assertEquals(seeded.getId(), updated.getId(),
                "The same row must be updated in place");
        assertEquals("Renamed policy", updated.getName());
        assertEquals(6, updated.getMinSpecial());
        assertEquals(5, updated.getMinNumeric());
        assertEquals(4, updated.getMinUpper());
        assertEquals(3, updated.getMinLower());
        assertEquals(12, updated.getMinLength());
        assertEquals(64, updated.getMaxLength());
        assertEquals("!@%", updated.getSpecialCharacters());
        assertEquals(900, updated.getLifetime());

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "Renamed policy has been updated.");
        verify(response).sendRedirect("/eps/admin/PasswordRestrictions");
    }

    /**
     * The DAO-boundary view of the happy path: the servlet loads the
     * restriction once and calls update() exactly once with the fully
     * mutated restriction — never store() or create() — and the success
     * message plus redirect still follow.
     */
    @Test
    public void validEditInvokesTheDaoUpdateExactlyOnce() throws Exception {
        PasswordRestriction restriction =
                new PasswordRestriction("Old name", 1, 2, 3, 4, 5, 50, "old#$", 100);

        try (MockedStatic<PasswordRestrictionDAO> restrictionDaos =
                mockStatic(PasswordRestrictionDAO.class)) {
            PasswordRestrictionDAO countingDao = mock(PasswordRestrictionDAO.class);
            when(countingDao.getById(restriction.getId())).thenReturn(restriction);
            restrictionDaos.when(PasswordRestrictionDAO::getInstance)
                    .thenReturn(countingDao);

            HttpServletRequest editRequest = newEditRequest(restriction.getId(),
                    "6", "5", "4", "3", "12", "64", "900", "!@%", "Renamed policy");
            stubNavigation(editRequest);

            new PasswordRestrictionsEditStage2().doPost(editRequest, response);

            verify(countingDao, times(1)).getById(restriction.getId());
            verify(countingDao, times(1)).update(restriction);
            verify(countingDao, never()).store(any(PasswordRestriction.class));
            verify(countingDao, never()).create(anyString(), anyInt(), anyInt(),
                    anyInt(), anyInt(), anyInt(), anyInt(), anyString(), anyInt());

            // The single update call carried every new value.
            assertEquals("Renamed policy", restriction.getName());
            assertEquals(6, restriction.getMinSpecial());
            assertEquals(5, restriction.getMinNumeric());
            assertEquals(4, restriction.getMinUpper());
            assertEquals(3, restriction.getMinLower());
            assertEquals(12, restriction.getMinLength());
            assertEquals(64, restriction.getMaxLength());
            assertEquals("!@%", restriction.getSpecialCharacters());
            assertEquals(900, restriction.getLifetime());
        }
    }

    //------------------------
    // SQLException wrapping and the Stage 1 error page.
    //------------------------

    /**
     * A failure of the DAO read is wrapped in the generic servlet error,
     * keeping the SQLException as the cause. No redirect and no message are
     * produced.
     */
    @Test
    public void readSqlExceptionIsWrappedInGenericServletErrorWithoutRedirect()
            throws Exception {
        SQLException dbFailure = new SQLException("password restrictions unavailable");

        try (MockedStatic<PasswordRestrictionDAO> restrictionDaos =
                mockStatic(PasswordRestrictionDAO.class)) {
            PasswordRestrictionDAO failingDao = mock(PasswordRestrictionDAO.class);
            when(failingDao.getById("1")).thenThrow(dbFailure);
            restrictionDaos.when(PasswordRestrictionDAO::getInstance)
                    .thenReturn(failingDao);

            when(request.getParameter(PasswordRestrictionsEditStage2.ID_PARAMETER))
                    .thenReturn("1");

            ServletException thrown = assertThrows(ServletException.class,
                    () -> new PasswordRestrictionsEditStage2()
                            .doPost(request, response));

            assertEquals("The restriction could not be added.", thrown.getMessage());
            assertSame(dbFailure, thrown.getCause());
        }

        verify(response, never()).sendRedirect(anyString());
        verify(session, never()).setAttribute(anyString(), any());
    }

    /**
     * A failure of the DAO update is wrapped the same way, and the stored
     * row is left alone because the failing update never reaches the
     * database.
     */
    @Test
    public void updateSqlExceptionIsWrappedInGenericServletErrorAndLeavesTheStoredRowAlone()
            throws Exception {
        PasswordRestriction seeded = seedRestriction();
        SQLException dbFailure = new SQLException("update failed");

        try (MockedStatic<PasswordRestrictionDAO> restrictionDaos =
                mockStatic(PasswordRestrictionDAO.class)) {
            PasswordRestrictionDAO failingDao = mock(PasswordRestrictionDAO.class);
            PasswordRestriction loaded =
                    new PasswordRestriction("Loaded name", 0, 0, 0, 0, 0, 16, "", 0);
            when(failingDao.getById(seeded.getId())).thenReturn(loaded);
            doThrow(dbFailure).when(failingDao).update(loaded);
            restrictionDaos.when(PasswordRestrictionDAO::getInstance)
                    .thenReturn(failingDao);

            // All ten form parameters are consumed before the update runs,
            // but the post-update navigation helpers are never reached, so
            // they are deliberately not stubbed.
            HttpServletRequest editRequest = newEditRequest(seeded.getId(),
                    "6", "5", "4", "3", "12", "64", "900", "!@%", "Renamed policy");

            ServletException thrown = assertThrows(ServletException.class,
                    () -> new PasswordRestrictionsEditStage2()
                            .doPost(editRequest, response));

            assertEquals("The restriction could not be added.", thrown.getMessage());
            assertSame(dbFailure, thrown.getCause());
        }

        assertRestrictionUnchanged(seeded);
        verify(response, never()).sendRedirect(anyString());
        verify(session, never()).setAttribute(anyString(), any());
    }

    /**
     * End-to-end error-page contract: when the wrapped ServletException
     * escapes doPost(), the catch-all in BaseServlet.service() publishes the
     * servlet's error page (the Stage 1 edit page), stores the generic
     * message in the session and redirects there — prefixed with the
     * context path.
     */
    @Test
    public void readFailureIsServicedToTheStage1ErrorPageWithAGenericErrorMessage()
            throws Exception {
        SQLException dbFailure = new SQLException("password restrictions unavailable");

        try (MockedStatic<PasswordRestrictionDAO> restrictionDaos =
                mockStatic(PasswordRestrictionDAO.class)) {
            PasswordRestrictionDAO failingDao = mock(PasswordRestrictionDAO.class);
            when(failingDao.getById("1")).thenThrow(dbFailure);
            restrictionDaos.when(PasswordRestrictionDAO::getInstance)
                    .thenReturn(failingDao);

            when(request.getMethod()).thenReturn("POST");
            when(request.getParameter(PasswordRestrictionsEditStage2.ID_PARAMETER))
                    .thenReturn("1");
            when(request.getSession(true)).thenReturn(session);
            when(request.getContextPath()).thenReturn("/eps");

            PasswordRestrictionsEditStage2 servlet =
                    new PasswordRestrictionsEditStage2();
            // service() logs through GenericServlet, which needs an
            // initialised config; the mocked context absorbs the log call.
            ServletConfig servletConfig = mock(ServletConfig.class);
            when(servletConfig.getServletContext())
                    .thenReturn(mock(ServletContext.class));
            servlet.init(servletConfig);

            servlet.service(request, response);

            verify(request).setAttribute("error_page",
                    "/admin/PasswordRestrictionsEditStage1");
            verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                    "The restriction could not be added.");
            verify(response).sendRedirect("/eps/admin/PasswordRestrictionsEditStage1");
        }
    }

    //------------------------
    // Static metadata.
    //------------------------

    @Test
    public void servletInfoAndErrorPageArePinned() {
        PasswordRestrictionsEditStage2 servlet =
                new PasswordRestrictionsEditStage2();

        assertEquals("Adds a password restriction to the system.",
                servlet.getServletInfo());
        // The Stage 1 error page contract, asserted directly in addition to
        // the service()-level test above.
        assertEquals("/admin/PasswordRestrictionsEditStage1",
                servlet.getErrorPage(request));
    }
}