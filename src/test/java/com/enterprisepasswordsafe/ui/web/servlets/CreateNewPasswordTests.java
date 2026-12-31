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

import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.ConfigurationOption;
import com.enterprisepasswordsafe.database.HierarchyNode;
import com.enterprisepasswordsafe.database.HierarchyNodeDAO;
import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.database.PasswordDAO;
import com.enterprisepasswordsafe.database.PasswordRestriction;
import com.enterprisepasswordsafe.database.PasswordRestrictionDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.database.actions.PasswordSearchAction;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.hierarchy.HierarchyTools;
import com.enterprisepasswordsafe.engine.passwords.AuditingLevel;
import com.enterprisepasswordsafe.engine.utils.DateFormatter;
import com.enterprisepasswordsafe.ui.web.utils.ServletUtils;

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
import java.sql.SQLException;
import java.text.DateFormat;
import java.text.ParseException;
import java.util.Calendar;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link CreateNewPassword}: the validation gate in front of
 * {@code PasswordDAO.create}, the custom-field re-entry path, the
 * configuration-driven audit/history/expiry handling, the restricted-access
 * parameters, the personal-vs-system password type decided by the parent
 * node, and the redispatch of parse/SQL/security failures.
 *
 * <p>
 * The happy paths run against a real embedded Derby database (booted by
 * {@link TestJDBCConfiguration#forceTestingConfiguration()}), so the
 * created passwords are read back through the DAO and their persisted
 * settings asserted. The rejection paths mock {@link PasswordDAO}
 * statically and assert the servlet never touched it at all, which pins
 * "no {@code PasswordDAO.create}" directly.
 * </p>
 *
 * <p>
 * Request parameters are served from a {@link HashMap} through a lenient
 * stub: the servlet reads many parameters (custom-field probes included)
 * and per-argument strict stubbing would otherwise report spurious
 * argument mismatches.
 * </p>
 */
@ExtendWith(MockitoExtension.class)
public class CreateNewPasswordTests {

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;
    @Mock
    RequestDispatcher dispatcher;

    private final CreateNewPassword servlet = new CreateNewPassword();

    private final Map<String, String> parameters = new HashMap<>();
    private final Map<String, Object> sessionAttributes = new HashMap<>();

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    /**
     * Pin the four configuration options the servlet reads back to their
     * defaults before every test, so the tests are order-independent, and
     * wire the lenient parameter/attribute stubs.
     */
    @BeforeEach
    public void setUp() throws SQLException {
        ConfigurationDAO dao = ConfigurationDAO.getInstance();
        dao.set(ConfigurationOption.PASSWORD_AUDIT_LEVEL,
                ConfigurationOption.PASSWORD_AUDIT_LEVEL.getDefaultValue());
        dao.set(ConfigurationOption.STORE_PASSWORD_HISTORY,
                ConfigurationOption.STORE_PASSWORD_HISTORY.getDefaultValue());
        dao.set(ConfigurationOption.REJECT_HISTORICAL_EXPIRY_DATES,
                ConfigurationOption.REJECT_HISTORICAL_EXPIRY_DATES.getDefaultValue());
        dao.set(ConfigurationOption.MAX_FUTURE_EXPIRY_DISTANCE,
                ConfigurationOption.MAX_FUTURE_EXPIRY_DISTANCE.getDefaultValue());

        lenient().when(request.getParameter(anyString()))
                .thenAnswer(invocation -> parameters.get(invocation.getArgument(0, String.class)));
        lenient().when(session.getAttribute(anyString()))
                .thenAnswer(invocation -> sessionAttributes.get(invocation.getArgument(0, String.class)));
    }

    //------------------------
    // Servlet contract
    //------------------------

    @Test
    public void servletPublishesItsErrorPageAndInfo() {
        assertEquals("/system/CreatePassword", servlet.getErrorPage(request));
        assertEquals("Creates a new password", servlet.getServletInfo());
    }

    //------------------------
    // Parameter validation (issue item 1)
    //------------------------

    @Test
    public void mismatchedPasswordsAreRejectedWithoutCreatingAPassword()
            throws Exception {
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc124");

        try (MockedStatic<PasswordDAO> passwordDAO = mockStatic(PasswordDAO.class)) {
            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("The password has NOT been created because the passwords you typed did not match.",
                    thrown.getMessage());
            // The servlet must not have touched PasswordDAO at all, so
            // create() was certainly never called.
            passwordDAO.verifyNoInteractions();
        }

        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void nullUsernameIsRejectedWithoutCreatingAPassword()
            throws Exception {
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");
        // No username parameter: the request supplies none.

        try (MockedStatic<PasswordDAO> passwordDAO = mockStatic(PasswordDAO.class)) {
            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("The password has NOT been created because you did not specify a username.",
                    thrown.getMessage());
            passwordDAO.verifyNoInteractions();
        }

        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void emptyUsernameIsRejectedWithoutCreatingAPassword()
            throws Exception {
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");
        parameters.put("username", "");

        try (MockedStatic<PasswordDAO> passwordDAO = mockStatic(PasswordDAO.class)) {
            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("The password has NOT been created because you did not specify a username.",
                    thrown.getMessage());
            passwordDAO.verifyNoInteractions();
        }

        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * Regression coverage for issue #380: a null {@code password_1}
     * parameter used to make {@code password1.equals(password2)} throw a
     * {@link NullPointerException}, which — being unchecked — escaped the
     * {@code catch (ParseException | SQLException | GeneralSecurityException)}
     * redispatch handler in {@code doPost} raw. The parameter is now
     * validated before the comparison, so the request fails with the
     * servlet's friendly {@link ServletException} style and no password is
     * created.
     */
    @Test
    public void nullPasswordFieldIsRejectedWithAFriendlyErrorWithoutCreatingAPassword()
            throws Exception {
        // password_1 is deliberately absent: the request supplies null for
        // it, which is the regression case.
        parameters.put("password_2", "abc123");

        try (MockedStatic<PasswordDAO> passwordDAO = mockStatic(PasswordDAO.class)) {
            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertTrue(thrown.getMessage().contains("did not specify a password"),
                    "Unexpected message: " + thrown.getMessage());
            passwordDAO.verifyNoInteractions();
        }

        verify(response, never()).sendRedirect(anyString());
    }

    //------------------------
    // Password restriction (issue item 2)
    //------------------------

    @Test
    public void passwordViolatingARestrictionIsRejectedWithTheRestrictionDescription()
            throws Exception {
        PasswordRestriction restriction = PasswordRestrictionDAO.getInstance()
                .create("strict" + System.nanoTime(), 1, 0, 0, 0, 8, 64, "", 0);
        PasswordRestriction stored =
                PasswordRestrictionDAO.getInstance().getById(restriction.getId());
        assertNotNull(stored);

        parameters.put("password_1", "abc");
        parameters.put("password_2", "abc");
        parameters.put("username", uniqueUsername());
        parameters.put("restriction.id", restriction.getId());

        try (MockedStatic<PasswordDAO> passwordDAO = mockStatic(PasswordDAO.class)) {
            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("The password has NOT been created because the password does not meet"
                            + " the minimum requirements (" + stored.toString() + ").",
                    thrown.getMessage());
            passwordDAO.verifyNoInteractions();
        }

        verify(response, never()).sendRedirect(anyString());
    }

    //------------------------
    // Custom fields (issue item 3)
    //------------------------

    @Test
    public void newCustomFieldRequestForwardsToTheCreatePasswordPageWithTheCustomFields()
            throws Exception {
        parameters.put("newCF", "Add Field");
        parameters.put("cfok_0", "y");
        parameters.put("cfn_0", "colour");
        parameters.put("cfv_0", "red");
        when(request.getRequestDispatcher("/system/CreatePassword")).thenReturn(dispatcher);

        try (MockedStatic<PasswordDAO> passwordDAO = mockStatic(PasswordDAO.class)) {
            servlet.doPost(request, response);

            passwordDAO.verifyNoInteractions();
        }

        Map<String, String> expectedFields = new TreeMap<>();
        expectedFields.put("colour", "red");
        expectedFields.put("New Field 1", "");
        // The attribute is set once by addCustomFieldIfRequested and once
        // again by doPost before the forward.
        verify(request, times(2)).setAttribute("cfields", expectedFields);
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void deletedCustomFieldsAreSkippedWhenANewFieldIsAdded()
            throws Exception {
        parameters.put("newCF", "Add Field");
        parameters.put("cfok_0", "y");
        parameters.put("cfd_0", "y");
        when(request.getRequestDispatcher("/system/CreatePassword")).thenReturn(dispatcher);

        try (MockedStatic<PasswordDAO> passwordDAO = mockStatic(PasswordDAO.class)) {
            servlet.doPost(request, response);

            passwordDAO.verifyNoInteractions();
        }

        Map<String, String> expectedFields = new TreeMap<>();
        expectedFields.put("New Field 0", "");
        verify(request, times(2)).setAttribute("cfields", expectedFields);
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
    }

    //------------------------
    // Audit configuration (issue item 4)
    //------------------------

    @Test
    public void creatorChosenAuditLevelFromTheRequestIsStored()
            throws Exception {
        setConfiguration(ConfigurationOption.PASSWORD_AUDIT_LEVEL,
                AuditingLevel.CREATOR_CHOOSE.toString());
        User admin = adminUser();
        HierarchyNode parentNode = createNode("audit", HierarchyNode.CONTAINER_NODE);
        stubSuccessfulRequest(admin, parentNode);
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");
        parameters.put("audit", AuditingLevel.LOG_ONLY.toString());

        servlet.doPost(request, response);

        Password created = fetchPasswordCreatedByRedirect(admin);
        assertEquals(AuditingLevel.LOG_ONLY, created.getAuditLevel());
    }

    @Test
    public void creatorChosenWithoutAnAuditParameterDefaultsToFull()
            throws Exception {
        setConfiguration(ConfigurationOption.PASSWORD_AUDIT_LEVEL,
                AuditingLevel.CREATOR_CHOOSE.toString());
        User admin = adminUser();
        HierarchyNode parentNode = createNode("audit", HierarchyNode.CONTAINER_NODE);
        stubSuccessfulRequest(admin, parentNode);
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");

        servlet.doPost(request, response);

        Password created = fetchPasswordCreatedByRedirect(admin);
        assertEquals(AuditingLevel.FULL, created.getAuditLevel());
    }

    @Test
    public void configuredAuditLevelOverridesTheRequestChoice()
            throws Exception {
        setConfiguration(ConfigurationOption.PASSWORD_AUDIT_LEVEL,
                AuditingLevel.FULL.toString());
        User admin = adminUser();
        HierarchyNode parentNode = createNode("audit", HierarchyNode.CONTAINER_NODE);
        stubSuccessfulRequest(admin, parentNode);
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");
        // The request asks for log-only, but the system configuration
        // pins full auditing: the created password must be full.
        parameters.put("audit", AuditingLevel.LOG_ONLY.toString());

        servlet.doPost(request, response);

        Password created = fetchPasswordCreatedByRedirect(admin);
        assertEquals(AuditingLevel.FULL, created.getAuditLevel());
    }

    //------------------------
    // History configuration (issue item 4)
    //------------------------

    @Test
    public void systemHistorySettingForcesHistoryRecordingOn()
            throws Exception {
        setConfiguration(ConfigurationOption.STORE_PASSWORD_HISTORY,
                Password.SYSTEM_PASSWORD_RECORD);
        User admin = adminUser();
        HierarchyNode parentNode = createNode("history", HierarchyNode.CONTAINER_NODE);
        stubSuccessfulRequest(admin, parentNode);
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");
        // No history parameter: the system setting must win.

        servlet.doPost(request, response);

        Password created = fetchPasswordCreatedByRedirect(admin);
        assertTrue(created.isHistoryStored());
    }

    @Test
    public void systemDontRecordSettingForcesHistoryOffDespiteTheRequest()
            throws Exception {
        setConfiguration(ConfigurationOption.STORE_PASSWORD_HISTORY,
                Password.SYSTEM_PASSWORD_DONT_RECORD);
        User admin = adminUser();
        HierarchyNode parentNode = createNode("history", HierarchyNode.CONTAINER_NODE);
        stubSuccessfulRequest(admin, parentNode);
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");
        // The request asks for history, but the system setting forbids it.
        parameters.put("history", "y");

        servlet.doPost(request, response);

        Password created = fetchPasswordCreatedByRedirect(admin);
        assertEquals(false, created.isHistoryStored());
    }

    @Test
    public void creatorChooseHistorySettingUsesTheRequestFlag()
            throws Exception {
        setConfiguration(ConfigurationOption.STORE_PASSWORD_HISTORY,
                Password.SYSTEM_PASSWORD_CREATOR_CHOOSE);
        User admin = adminUser();
        HierarchyNode parentNode = createNode("history", HierarchyNode.CONTAINER_NODE);
        stubSuccessfulRequest(admin, parentNode);
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");
        parameters.put("history", "y");

        servlet.doPost(request, response);

        Password created = fetchPasswordCreatedByRedirect(admin);
        assertTrue(created.isHistoryStored());
    }

    //------------------------
    // Expiry handling (issue item 4)
    //------------------------

    @Test
    public void blankExpiryDateResultsInTheMaximumValue()
            throws Exception {
        User admin = adminUser();
        HierarchyNode parentNode = createNode("expiry", HierarchyNode.CONTAINER_NODE);
        stubSuccessfulRequest(admin, parentNode);
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");
        // No expiryDate parameter: the password must never expire.

        servlet.doPost(request, response);

        Password created = fetchPasswordCreatedByRedirect(admin);
        assertEquals(Long.MAX_VALUE, created.getExpiry());
    }

    @Test
    public void historicalExpiryDateIsRejectedWhenConfigured()
            throws Exception {
        setConfiguration(ConfigurationOption.REJECT_HISTORICAL_EXPIRY_DATES, "Y");
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");
        parameters.put("expiryDate",
                formatExpiry(DateFormatter.getDateInPast(5)));

        try (MockedStatic<PasswordDAO> passwordDAO = mockStatic(PasswordDAO.class)) {
            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("The expiry date must be in the future.", thrown.getMessage());
            passwordDAO.verifyNoInteractions();
        }

        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void expiryTooFarInTheFutureIsRejected()
            throws Exception {
        setConfiguration(ConfigurationOption.MAX_FUTURE_EXPIRY_DISTANCE, "30");
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");
        parameters.put("expiryDate",
                formatExpiry(DateFormatter.getDateInFuture(60)));

        try (MockedStatic<PasswordDAO> passwordDAO = mockStatic(PasswordDAO.class)) {
            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("The expiry date must be 30 days or less in the future.",
                    thrown.getMessage());
            passwordDAO.verifyNoInteractions();
        }

        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void expiryWithinTheConfiguredDistanceIsAccepted()
            throws Exception {
        setConfiguration(ConfigurationOption.MAX_FUTURE_EXPIRY_DISTANCE, "30");
        User admin = adminUser();
        HierarchyNode parentNode = createNode("expiry", HierarchyNode.CONTAINER_NODE);
        stubSuccessfulRequest(admin, parentNode);
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");

        String expiryString = formatExpiry(DateFormatter.getDateInFuture(10));
        parameters.put("expiryDate", expiryString);

        servlet.doPost(request, response);

        // The servlet parses with the default short date format and floors
        // the result to a calendar time; mirror that to compute the value
        // the stored password must carry.
        DateFormat dateFormatter = DateFormat.getDateInstance();
        Calendar cal = Calendar.getInstance();
        try {
            cal.setTime(dateFormatter.parse(expiryString));
        } catch (ParseException e) {
            throw new AssertionError("Test bug: formatted date will not parse", e);
        }

        Password created = fetchPasswordCreatedByRedirect(admin);
        assertEquals(cal.getTimeInMillis(), created.getExpiry());
    }

    //------------------------
    // Restricted access (issue item 5)
    //------------------------

    @Test
    public void restrictedAccessRequestStoresTheApproverAndBlockerCounts()
            throws Exception {
        User admin = adminUser();
        HierarchyNode parentNode = createNode("ra", HierarchyNode.CONTAINER_NODE);
        stubSuccessfulRequest(admin, parentNode);
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");
        parameters.put("ra_enabled", "true");
        parameters.put("ra_approvers", "2");
        parameters.put("ra_blockers", "3");

        servlet.doPost(request, response);

        Password created = fetchPasswordCreatedByRedirect(admin);
        assertTrue(created.isRaEnabled());
        assertEquals(2, created.getRaApprovers());
        assertEquals(3, created.getRaBlockers());
    }

    /**
     * Regression coverage for issue #380: the RA counts used to be parsed
     * with {@code Integer.parseInt}, whose {@link NumberFormatException}
     * is unchecked and so escaped the {@code doPost} redispatch handler
     * raw. A non-numeric value is now rejected with a friendly
     * {@link ServletException}; no password is created.
     */
    @Test
    public void nonNumericRaApproverValueIsRejectedWithAFriendlyError()
            throws Exception {
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");
        parameters.put("ra_enabled", "true");
        parameters.put("ra_approvers", "abc");

        try (MockedStatic<PasswordDAO> passwordDAO = mockStatic(PasswordDAO.class)) {
            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertTrue(thrown.getMessage().contains("must be a whole number"),
                    "Unexpected message: " + thrown.getMessage());
            assertTrue(thrown.getMessage().contains("number of approvers"),
                    "Unexpected message: " + thrown.getMessage());
            passwordDAO.verifyNoInteractions();
        }

        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * Regression coverage for issue #380, as above: a missing
     * {@code ra_approvers} parameter used to reach {@code
     * Integer.parseInt(null)} and escape as an unchecked {@link
     * NumberFormatException}; it is now rejected with a friendly
     * {@link ServletException}. Nothing is created.
     */
    @Test
    public void missingRaApproverParameterIsRejectedWithAFriendlyError()
            throws Exception {
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");
        parameters.put("ra_enabled", "true");
        // ra_approvers deliberately not supplied.

        try (MockedStatic<PasswordDAO> passwordDAO = mockStatic(PasswordDAO.class)) {
            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertTrue(thrown.getMessage().contains("did not specify the number of approvers"),
                    "Unexpected message: " + thrown.getMessage());
            passwordDAO.verifyNoInteractions();
        }

        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * Regression coverage for issue #380: a missing {@code ra_blockers}
     * parameter used to reach {@code Integer.parseInt(null)} and escape as
     * an unchecked {@link NumberFormatException}; it is now rejected with a
     * friendly {@link ServletException}. Nothing is created.
     */
    @Test
    public void missingRaBlockerParameterIsRejectedWithAFriendlyError()
            throws Exception {
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");
        parameters.put("ra_enabled", "true");
        parameters.put("ra_approvers", "2");
        // ra_blockers deliberately not supplied.

        try (MockedStatic<PasswordDAO> passwordDAO = mockStatic(PasswordDAO.class)) {
            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertTrue(thrown.getMessage().contains("did not specify the number of blockers"),
                    "Unexpected message: " + thrown.getMessage());
            passwordDAO.verifyNoInteractions();
        }

        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * Regression coverage for issue #380: a negative RA count is rejected
     * with a friendly {@link ServletException} rather than being stored;
     * nothing is created.
     */
    @Test
    public void negativeRaApproverValueIsRejectedWithAFriendlyError()
            throws Exception {
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");
        parameters.put("ra_enabled", "true");
        parameters.put("ra_approvers", "-1");
        parameters.put("ra_blockers", "1");

        try (MockedStatic<PasswordDAO> passwordDAO = mockStatic(PasswordDAO.class)) {
            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertTrue(thrown.getMessage().contains("cannot be negative"),
                    "Unexpected message: " + thrown.getMessage());
            passwordDAO.verifyNoInteractions();
        }

        verify(response, never()).sendRedirect(anyString());
    }

    //------------------------
    // Password type by parent node (issue item 5)
    //------------------------

    @Test
    public void passwordUnderAContainerNodeIsSystemAndRedirectsToAlterAccess()
            throws Exception {
        User admin = adminUser();
        HierarchyNode parentNode = createNode("system", HierarchyNode.CONTAINER_NODE);
        String username = uniqueUsername();
        stubSuccessfulRequest(admin, parentNode);
        parameters.put("username", username);
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");

        servlet.doPost(request, response);

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "The password was successfully created.");
        Password created = fetchPasswordCreatedByRedirect(admin);
        assertEquals(Password.TYPE_SYSTEM, created.getPasswordType());
        assertEquals(username, created.getUsername());
    }

    @Test
    public void passwordUnderAUserContainerNodeIsPersonalAndRedirectsToThePersonalFolder()
            throws Exception {
        User admin = adminUser();
        HierarchyNode parentNode =
                createNode("personal", HierarchyNode.USER_CONTAINER_NODE);
        String username = uniqueUsername();
        stubSuccessfulRequest(admin, parentNode);
        parameters.put("username", username);
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");

        servlet.doPost(request, response);

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "The password was successfully created.");
        // Personal passwords carry no id in the redirect: the user lands
        // on their personal folder.
        verify(response).sendRedirect("/system/ViewPersonalFolder");

        // The password node hangs off the user container node, which the
        // hierarchy search from the root does not traverse, so search
        // from the container node itself. The hierarchy-search read path
        // does not load the ptype column (it defaults to TYPE_SYSTEM), so
        // reload through the DAO, which does read the column.
        Password found = findPasswordUnderNode(admin, parentNode, username);
        assertNotNull(found);
        Password created = PasswordDAO.getInstance().getById(admin, found.getId());
        assertNotNull(created);
        assertEquals(Password.TYPE_PERSONAL, created.getPasswordType());
        assertEquals(username, created.getUsername());
    }

    //------------------------
    // Failure redispatch (issue item 6)
    //------------------------

    @Test
    public void unparseableExpiryDateIsRedispatchedAsAServletException()
            throws Exception {
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");
        parameters.put("expiryDate", "not-a-date");

        try (MockedStatic<PasswordDAO> passwordDAO = mockStatic(PasswordDAO.class)) {
            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertTrue(thrown.getCause() instanceof ParseException,
                    "Expected a ParseException cause but got " + thrown.getCause());
            assertEquals("The password could not be created due to an error ("
                            + thrown.getCause().getMessage() + ").",
                    thrown.getMessage());
            passwordDAO.verifyNoInteractions();
        }

        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void sqlFailureIsRedispatchedWithTheOriginalCause()
            throws Exception {
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");
        parameters.put(ServletUtils.NODE_ID_PARAMETER, "some-node");
        SQLException failure = new SQLException("simulated SQL failure");

        try (MockedStatic<HierarchyNodeDAO> nodeDAO = mockStatic(HierarchyNodeDAO.class)) {
            HierarchyNodeDAO dao = mock(HierarchyNodeDAO.class);
            nodeDAO.when(HierarchyNodeDAO::getInstance).thenReturn(dao);
            when(dao.getById(anyString())).thenThrow(failure);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("The password could not be created due to an error"
                    + " (simulated SQL failure).", thrown.getMessage());
            assertSame(failure, thrown.getCause());
        }

        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void securityFailureIsRedispatchedWithTheOriginalCause()
            throws Exception {
        User admin = adminUser();
        HierarchyNode parentNode = createNode("security", HierarchyNode.CONTAINER_NODE);
        stubSuccessfulRequest(admin, parentNode);
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");

        GeneralSecurityException failure =
                new GeneralSecurityException("You can not create new passwords.");

        try (MockedStatic<PasswordDAO> passwordDAO = mockStatic(PasswordDAO.class)) {
            PasswordDAO dao = mock(PasswordDAO.class);
            passwordDAO.when(PasswordDAO::getInstance).thenReturn(dao);
            when(dao.create(any(), any(), any(), any(), any(), any(), any(),
                    anyBoolean(), anyLong(), any(), any(),
                    anyBoolean(), anyInt(), anyInt(), anyInt(), any()))
                    .thenThrow(failure);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("The password could not be created due to an error"
                            + " (You can not create new passwords.).",
                    thrown.getMessage());
            assertSame(failure, thrown.getCause());
        }

        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void failureWithoutAMessageProducesABareRedispatchMessage()
            throws Exception {
        User admin = adminUser();
        HierarchyNode parentNode = createNode("security", HierarchyNode.CONTAINER_NODE);
        stubSuccessfulRequest(admin, parentNode);
        parameters.put("username", uniqueUsername());
        parameters.put("password_1", "abc123");
        parameters.put("password_2", "abc123");

        GeneralSecurityException failure = new GeneralSecurityException();

        try (MockedStatic<PasswordDAO> passwordDAO = mockStatic(PasswordDAO.class)) {
            PasswordDAO dao = mock(PasswordDAO.class);
            passwordDAO.when(PasswordDAO::getInstance).thenReturn(dao);
            when(dao.create(any(), any(), any(), any(), any(), any(), any(),
                    anyBoolean(), anyLong(), any(), any(),
                    anyBoolean(), anyInt(), anyInt(), anyInt(), any()))
                    .thenThrow(failure);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            // A null exception message means no parenthesised section at
            // all.
            assertEquals("The password could not be created due to an error.",
                    thrown.getMessage());
            assertSame(failure, thrown.getCause());
        }

        verify(response, never()).sendRedirect(anyString());
    }

    //------------------------
    // Helpers
    //------------------------

    private User adminUser() throws Exception {
        User admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");
        return admin;
    }

    private String uniqueUsername() {
        return "cnptest" + System.nanoTime();
    }

    private HierarchyNode createNode(final String namePrefix, final int type)
            throws SQLException {
        HierarchyNode node = new HierarchyNode(namePrefix + " " + System.nanoTime(),
                HierarchyNode.ROOT_NODE_ID, type);
        HierarchyNodeDAO.getInstance().store(node);
        return node;
    }

    private void setConfiguration(final ConfigurationOption option, final String value)
            throws SQLException {
        ConfigurationDAO.getInstance().set(option, value);
    }

    /**
     * Stub the request/response/session plumbing a request that gets as
     * far as creating a password needs: the logged-in session, the current
     * hierarchy node, the session the success message is stored in, and
     * the (empty) context path used to build redirects.
     */
    private void stubSuccessfulRequest(final User admin, final HierarchyNode parentNode) {
        sessionAttributes.put(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE, admin);
        parameters.put(ServletUtils.NODE_ID_PARAMETER, parentNode.getNodeId());
        // Lenient: failure tests that use this helper may not reach the
        // message store or the redirect, leaving some stubs unused.
        lenient().when(request.getSession(false)).thenReturn(session);
        lenient().when(request.getSession(true)).thenReturn(session);
        lenient().when(request.getContextPath()).thenReturn("");
    }

    /**
     * Capture the success redirect, pull the new password's id out of the
     * AlterAccess URL and load the persisted password.
     */
    private Password fetchPasswordCreatedByRedirect(final User admin) throws Exception {
        ArgumentCaptor<String> redirectCaptor = ArgumentCaptor.forClass(String.class);
        verify(response).sendRedirect(redirectCaptor.capture());
        String redirect = redirectCaptor.getValue();
        String prefix = "/subadmin/AlterAccess?id=";
        assertTrue(redirect.startsWith(prefix), "Unexpected redirect: " + redirect);
        return PasswordDAO.getInstance().getById(admin, redirect.substring(prefix.length()));
    }

    /**
     * Find a password by username under the given hierarchy node. Used for
     * personal passwords, whose hierarchy node hangs off a user container
     * node that the root-level search does not traverse. Note: the
     * hierarchy-search read path does not load the persisted password
     * settings (ptype and friends) — reload the result through
     * {@link PasswordDAO#getById(User, String)} to assert them.
     */
    private Password findPasswordUnderNode(final User admin, final HierarchyNode node,
            final String username) throws Exception {
        PasswordSearchAction search = new PasswordSearchAction(admin, List.of());
        new HierarchyTools().processObjectNodes(node, admin, search, true);
        for (List<Password> passwords : search.getResults().values()) {
            for (Password password : passwords) {
                if (username.equals(password.getUsername())) {
                    return password;
                }
            }
        }
        return null;
    }

    private String formatExpiry(final long millis) {
        return DateFormat.getDateInstance().format(new Date(millis));
    }
}