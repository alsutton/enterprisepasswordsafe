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

import javax.servlet.ServletConfig;
import javax.servlet.ServletContext;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import java.sql.SQLException;
import java.util.List;
import java.util.function.ToIntFunction;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link PasswordRestrictionsAddStage2}: the POST handler that
 * creates a {@link PasswordRestriction} from the "add restriction" form
 * (pr_add.jsp via WEB-INF/includes/password_restriction_fields.jsp).
 *
 * <p>
 * The happy paths run against a real embedded Derby database, so the seven
 * numeric parameters, the name and the special-character set are asserted on
 * the rows actually stored (read back through the DAO), and the failure
 * paths assert both the exact {@link ServletException} message and that no
 * row was written. The table is seeded with five default restrictions when
 * the schema is created, so every test starts from a cleared table.
 * </p>
 *
 * <p>
 * Characterisations of actual (if imperfect) behaviour, pinned so that any
 * change is a deliberate one:
 * <ul>
 * <li>A non-numeric {@code size_max} reuses the <em>minimum</em> length
 * error message ("The minimum length must be an integer value.") — a
 * copy-paste in production; the sibling {@link PasswordRestrictionsEditStage2}
 * correctly says "The maximum length must be an integer value.".</li>
 * <li>Issue #285 expected blank names, negative counts and a minimum length
 * greater than the maximum length to be rejected before persistence. They
 * are not: neither the servlet nor the DAO validates anything, so all three
 * are stored verbatim (and a blank name degenerates the success message to
 * " has been created."). The tests below pin the actual behaviour; adding
 * validation later must be a deliberate change.</li>
 * <li>A missing parameter and a non-numeric one are indistinguishable: both
 * reach {@code Integer.parseInt(null|value)} and produce the same
 * field-specific error.</li>
 * </ul>
 * </p>
 */
@ExtendWith(MockitoExtension.class)
public class PasswordRestrictionsAddStage2Tests {

    /**
     * The seven numeric form parameters, in the order the servlet parses
     * them. Literal wire names (as posted by
     * WEB-INF/includes/password_restriction_fields.jsp) are used on purpose:
     * they pin the form/servlet contract independently of the constants.
     */
    private static final String[] NUMERIC_PARAMETERS = {
        "special_min", "numeric_min", "upper_min", "lower_min",
        "size_min", "size_max", "lifetime"
    };

    /** Valid values aligned with {@link #NUMERIC_PARAMETERS}. */
    private static final String[] VALID_NUMERIC_VALUES = {
        "2", "3", "1", "4", "8", "64", "90"
    };

    /** The exact error message each parameter produces when it cannot be parsed. */
    private static final String[] PARSE_ERROR_MESSAGES = {
        "The minimum number of special characters must be an integer value.",
        "The minimum number of numeric characters must be an integer value.",
        "The minimum number of upper case characters must be an integer value.",
        "The minimum number of lower case characters must be an integer value.",
        "The minimum length must be an integer value.",
        // Characterisation: size_max reuses the minimum-length message.
        "The minimum length must be an integer value.",
        "The default validity must be an integer value."
    };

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
     * The embedded database is shared by every test method in this class and
     * the password_restrictions table is seeded with five default
     * restrictions, so each test starts from a cleared table to keep the
     * create assertions deterministic. The wipe goes through the DAO itself,
     * so no hand-written SQL is needed.
     */
    @BeforeEach
    public void clearRestrictionTable() throws SQLException {
        dao = PasswordRestrictionDAO.getInstance();
        clearTable();
    }

    //------------------------
    // Form validation: the seven numeric parameters.
    //------------------------

    /**
     * A missing (null) numeric parameter is indistinguishable from a
     * non-numeric one for Integer.parseInt, so every parameter produces its
     * own field-specific ServletException before anything is persisted.
     */
    @Test
    public void missingNumericParametersProduceFieldSpecificErrorsAndCreateNothing() throws Exception {
        for (int i = 0; i < NUMERIC_PARAMETERS.length; i++) {
            final int index = i;
            HttpServletRequest req = mock(HttpServletRequest.class);
            HttpServletResponse resp = mock(HttpServletResponse.class);
            stubNumericParametersUpTo(req, index);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> new PasswordRestrictionsAddStage2().doPost(req, resp),
                    () -> "A missing " + NUMERIC_PARAMETERS[index] + " must be rejected");

            assertEquals(PARSE_ERROR_MESSAGES[index], thrown.getMessage(),
                    "A missing " + NUMERIC_PARAMETERS[index] + " must produce the field-specific error");
            assertTrue(dao.getAll().isEmpty(),
                    "No restriction must be created when " + NUMERIC_PARAMETERS[index] + " is missing");
            verify(resp, never()).sendRedirect(anyString());
        }
    }

    @Test
    public void nonNumericParametersProduceFieldSpecificErrorsAndCreateNothing() throws Exception {
        for (int i = 0; i < NUMERIC_PARAMETERS.length; i++) {
            final int index = i;
            HttpServletRequest req = mock(HttpServletRequest.class);
            HttpServletResponse resp = mock(HttpServletResponse.class);
            stubNumericParametersUpTo(req, index);
            when(req.getParameter(NUMERIC_PARAMETERS[index])).thenReturn("not-a-number");

            ServletException thrown = assertThrows(ServletException.class,
                    () -> new PasswordRestrictionsAddStage2().doPost(req, resp),
                    () -> "A non-numeric " + NUMERIC_PARAMETERS[index] + " must be rejected");

            assertEquals(PARSE_ERROR_MESSAGES[index], thrown.getMessage(),
                    "A non-numeric " + NUMERIC_PARAMETERS[index] + " must produce the field-specific error");
            assertTrue(dao.getAll().isEmpty(),
                    "No restriction must be created when " + NUMERIC_PARAMETERS[index] + " is not numeric");
            verify(resp, never()).sendRedirect(anyString());
        }
    }

    //------------------------
    // Characterisations: values the issue expected to be rejected but that
    // the servlet (and the DAO) happily persists.
    //------------------------

    @Test
    public void blankNameIsPersistedInsteadOfRejected() throws Exception {
        stubNumericParameters(VALID_NUMERIC_VALUES);
        stubTextParameters("", "!@#$");
        when(request.getContextPath()).thenReturn("/eps");
        when(request.getSession(true)).thenReturn(session);

        new PasswordRestrictionsAddStage2().doPost(request, response);

        PasswordRestriction stored = onlyStoredRestriction();
        assertEquals("", stored.getName(),
                "Characterisation: a blank name is persisted as-is, not rejected");
        assertEquals(2, stored.getMinSpecial());
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, " has been created.");
        verify(response).sendRedirect("/eps/admin/PasswordRestrictions");
    }

    @Test
    public void negativeCountsArePersistedInsteadOfRejected() throws Exception {
        when(request.getContextPath()).thenReturn("/eps");
        when(request.getSession(true)).thenReturn(session);

        List<NegativeCountCase> cases = List.of(
                new NegativeCountCase(0, PasswordRestriction::getMinSpecial),
                new NegativeCountCase(1, PasswordRestriction::getMinNumeric),
                new NegativeCountCase(2, PasswordRestriction::getMinUpper),
                new NegativeCountCase(3, PasswordRestriction::getMinLower));

        for (NegativeCountCase testCase : cases) {
            String[] numericValues = VALID_NUMERIC_VALUES.clone();
            numericValues[testCase.parameterIndex()] = "-1";
            stubNumericParameters(numericValues);
            stubTextParameters("Negative Count " + testCase.parameterIndex(), "!@#$");

            new PasswordRestrictionsAddStage2().doPost(request, response);

            PasswordRestriction stored = onlyStoredRestriction();
            assertEquals(-1, testCase.persistedValue().applyAsInt(stored),
                    "Characterisation: a negative " + NUMERIC_PARAMETERS[testCase.parameterIndex()]
                            + " is persisted as-is, not rejected");
            clearTable();
        }
    }

    @Test
    public void minLengthGreaterThanMaxLengthIsPersistedInsteadOfRejected() throws Exception {
        stubNumericParameters(new String[] { "2", "3", "1", "4", "100", "10", "90" });
        stubTextParameters("Inverted Lengths", "!@#$");
        when(request.getContextPath()).thenReturn("/eps");
        when(request.getSession(true)).thenReturn(session);

        new PasswordRestrictionsAddStage2().doPost(request, response);

        PasswordRestriction stored = onlyStoredRestriction();
        assertEquals("Inverted Lengths", stored.getName());
        assertEquals(100, stored.getMinLength(),
                "Characterisation: an out-of-range size_min is persisted as-is");
        assertEquals(10, stored.getMaxLength(),
                "Characterisation: size_max < size_min is not validated");
        verify(response).sendRedirect("/eps/admin/PasswordRestrictions");
    }

    //------------------------
    // Happy path: real persistence, exact values, message and redirect.
    //------------------------

    @Test
    public void validRequestCreatesRestrictionWithExactFormValuesMessageAndRedirect() throws Exception {
        stubNumericParameters(VALID_NUMERIC_VALUES);
        stubTextParameters("Strict Policy", "!@#$%^");
        when(request.getContextPath()).thenReturn("/eps");
        when(request.getSession(true)).thenReturn(session);

        new PasswordRestrictionsAddStage2().doPost(request, response);

        PasswordRestriction stored = onlyStoredRestriction();
        assertEquals("Strict Policy", stored.getName());
        // Pin the full form-to-column mapping: special_min -> minSpecial,
        // numeric_min -> minNumeric, upper_min -> minUpper, lower_min ->
        // minLower, size_min/size_max -> the length bounds, lifetime ->
        // lifetime.
        assertEquals(2, stored.getMinSpecial());
        assertEquals(3, stored.getMinNumeric());
        assertEquals(1, stored.getMinUpper());
        assertEquals(4, stored.getMinLower());
        assertEquals(8, stored.getMinLength());
        assertEquals(64, stored.getMaxLength());
        assertEquals("!@#$%^", stored.getSpecialCharacters());
        assertEquals(90, stored.getLifetime());
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "Strict Policy has been created.");
        verify(response).sendRedirect("/eps/admin/PasswordRestrictions");
    }

    //------------------------
    // Failure path: a DAO SQLException.
    //------------------------

    @Test
    public void daoFailureIsWrappedInGenericCreationError() throws Exception {
        stubNumericParameters(VALID_NUMERIC_VALUES);
        stubTextParameters("Doomed Policy", "!@#$");

        SQLException failure = new SQLException("the password_restrictions table went away");
        PasswordRestrictionDAO failingDao = mock(PasswordRestrictionDAO.class);
        when(failingDao.create(anyString(), anyInt(), anyInt(), anyInt(), anyInt(),
                anyInt(), anyInt(), anyString(), anyInt())).thenThrow(failure);

        try (MockedStatic<PasswordRestrictionDAO> daoStatic = mockStatic(PasswordRestrictionDAO.class)) {
            daoStatic.when(PasswordRestrictionDAO::getInstance).thenReturn(failingDao);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> new PasswordRestrictionsAddStage2().doPost(request, response));

            assertEquals("The restriction could not be added.", thrown.getMessage());
            assertSame(failure, thrown.getCause(),
                    "The underlying SQLException must be attached as the cause");
        }

        assertTrue(dao.getAll().isEmpty(), "Nothing must be persisted when create fails");
        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * End-to-end through BaseServlet.service: the wrapped ServletException
     * is caught by the catch-all, published as the session error message and
     * the user is redirected to the Stage 1 error page (the error_page
     * attribute published by getErrorPage).
     */
    @Test
    public void daoFailureLandsOnTheStage1ErrorPageWithAnErrorMessage() throws Exception {
        stubNumericParameters(VALID_NUMERIC_VALUES);
        stubTextParameters("Doomed Policy", "!@#$");
        when(request.getMethod()).thenReturn("POST");
        when(request.getContextPath()).thenReturn("/eps");
        when(request.getSession(true)).thenReturn(session);

        SQLException failure = new SQLException("derby exploded");
        PasswordRestrictionDAO failingDao = mock(PasswordRestrictionDAO.class);
        when(failingDao.create(anyString(), anyInt(), anyInt(), anyInt(), anyInt(),
                anyInt(), anyInt(), anyString(), anyInt())).thenThrow(failure);

        PasswordRestrictionsAddStage2 servlet = new PasswordRestrictionsAddStage2();
        // Route the catch-all's log() at mocks: GenericServlet.log delegates
        // to the ServletContext, and there is no container in unit tests.
        ServletConfig config = mock(ServletConfig.class);
        when(config.getServletContext()).thenReturn(mock(ServletContext.class));
        servlet.init(config);

        try (MockedStatic<PasswordRestrictionDAO> daoStatic = mockStatic(PasswordRestrictionDAO.class)) {
            daoStatic.when(PasswordRestrictionDAO::getInstance).thenReturn(failingDao);

            servlet.service(request, response);
        }

        verify(request).setAttribute("error_page", "/admin/PasswordRestrictionsAddStage1");
        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE, "The restriction could not be added.");
        verify(response).sendRedirect("/eps/admin/PasswordRestrictionsAddStage1");
    }

    @Test
    public void errorPageHookPointsAtTheStage1Page() {
        assertEquals("/admin/PasswordRestrictionsAddStage1",
                new PasswordRestrictionsAddStage2().getErrorPage(request));
    }

    @Test
    public void servletInfoDescribesTheAddAction() {
        assertEquals("Adds a password restriction to the system.",
                new PasswordRestrictionsAddStage2().getServletInfo());
    }

    //------------------------
    // Helpers.
    //------------------------

    /**
     * One negative-count case: the index of the numeric form parameter in
     * the servlet's parse order, and the getter that reads the value back
     * from the stored restriction.
     */
    private record NegativeCountCase(int parameterIndex,
            ToIntFunction<PasswordRestriction> persistedValue) {
    }

    /** Stubs the first {@code count} numeric parameters with valid values. */
    private void stubNumericParametersUpTo(final HttpServletRequest req, final int count) {
        for (int j = 0; j < count; j++) {
            when(req.getParameter(NUMERIC_PARAMETERS[j])).thenReturn(VALID_NUMERIC_VALUES[j]);
        }
    }

    /** Stubs all seven numeric parameters on the class-level request mock. */
    private void stubNumericParameters(final String[] values) {
        when(request.getParameter(PasswordRestrictionsAddStage2.SPECIAL_COUNT_PARAMETER)).thenReturn(values[0]);
        when(request.getParameter(PasswordRestrictionsAddStage2.NUMERIC_COUNT_PARAMETER)).thenReturn(values[1]);
        when(request.getParameter(PasswordRestrictionsAddStage2.UPPER_COUNT_PARAMETER)).thenReturn(values[2]);
        when(request.getParameter(PasswordRestrictionsAddStage2.LOWER_COUNT_PARAMETER)).thenReturn(values[3]);
        when(request.getParameter(PasswordRestrictionsAddStage2.MIN_SIZE_PARAMETER)).thenReturn(values[4]);
        when(request.getParameter(PasswordRestrictionsAddStage2.MAX_SIZE_PARAMETER)).thenReturn(values[5]);
        when(request.getParameter(PasswordRestrictionsAddStage2.LIFETIME_PARAMETER)).thenReturn(values[6]);
    }

    private void stubTextParameters(final String name, final String specialCharacters) {
        when(request.getParameter(PasswordRestrictionsAddStage2.SPECIAL_CHARACTERS_PARAMETER)).thenReturn(specialCharacters);
        when(request.getParameter(PasswordRestrictionsAddStage2.NAME_PARAMETER)).thenReturn(name);
    }

    /** The one and only restriction in the (otherwise cleared) table. */
    private PasswordRestriction onlyStoredRestriction() throws SQLException {
        List<PasswordRestriction.Summary> all = dao.getAll();
        assertEquals(1, all.size(), "Exactly one restriction must exist");
        return dao.getById(all.get(0).id);
    }

    private void clearTable() throws SQLException {
        for (PasswordRestriction.Summary summary : dao.getAll()) {
            dao.delete(summary.id);
        }
    }
}