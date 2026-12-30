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
import com.enterprisepasswordsafe.database.ExpandedTamperproofEventLogEntry;
import com.enterprisepasswordsafe.database.Group;
import com.enterprisepasswordsafe.database.HistoricalPassword;
import com.enterprisepasswordsafe.database.HistoricalPasswordDAO;
import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.database.PasswordDAO;
import com.enterprisepasswordsafe.database.PasswordRestriction;
import com.enterprisepasswordsafe.database.PasswordRestrictionDAO;
import com.enterprisepasswordsafe.database.TamperproofEventLogDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserAccessControlDAO;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.accesscontrol.PasswordPermission;
import com.enterprisepasswordsafe.engine.accesscontrol.UserAccessControl;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.passwords.AuditingLevel;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.servlet.RequestDispatcher;
import javax.servlet.ServletConfig;
import javax.servlet.ServletContext;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.text.DateFormat;
import java.util.Calendar;
import java.util.List;
import java.util.Map;
import java.util.HashMap;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link ChangePassword}: the CSRF gate, the authorisation
 * checks around modifying a password, the field-validation error paths,
 * the history/expiry/RA settings handling, and the successful update
 * path (persistence, audit log, redirect and notification handling).
 *
 * <p>The servlet runs against a real embedded Derby database so the
 * access-control, history and audit-log behaviours are exercised for
 * real; only the servlet API objects are mocked.</p>
 */
public class ChangePasswordTests {

    private static final String CSRF_TOKEN = "csrf-token-value";
    private static final String NEXT_OTID = "otid-value";

    private final Map<String, String> parameters = new HashMap<>();
    private final Map<String, Object> sessionAttributes = new HashMap<>();
    private final Map<String, Object> requestAttributes = new HashMap<>();

    private final HttpServletRequest request = mock(HttpServletRequest.class);
    private final HttpServletResponse response = mock(HttpServletResponse.class);
    private final HttpSession session = mock(HttpSession.class);

    @BeforeAll
    public static void initialise() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @BeforeEach
    public void setUpMocks() {
        when(request.getParameter(anyString()))
                .thenAnswer(invocation -> parameters.get(invocation.getArgument(0)));
        when(request.getSession(true)).thenReturn(session);
        when(request.getSession(false)).thenReturn(session);
        when(request.getAttribute(anyString()))
                .thenAnswer(invocation -> requestAttributes.get(invocation.getArgument(0)));
        when(request.getContextPath()).thenReturn("/eps");
        when(session.getAttribute(anyString()))
                .thenAnswer(invocation -> sessionAttributes.get(invocation.getArgument(0)));
        doAnswer(invocation -> {
            sessionAttributes.put(invocation.getArgument(0), invocation.getArgument(1));
            return null;
        }).when(session).setAttribute(anyString(), any());

        // In production the AuthenticationFilter sets this attribute on
        // every request that reaches a servlet; ChangePassword reads it
        // after a successful update to build the redirect.
        requestAttributes.put("nextOtid", NEXT_OTID);
    }

    // ------------------------------------------------------------------
    // CSRF token handling
    // ------------------------------------------------------------------

    @Test
    public void testMissingCsrfTokenIsRejectedWithoutAnyDaoWork() throws Exception {
        User admin = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(newRunId(), admin);
        Password before = PasswordDAO.getInstance().getById(admin, passwordId);

        // A logged-in user with no token parameter at all.
        sessionAttributes.put(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE, admin);
        sessionAttributes.put("csrfToken", CSRF_TOKEN);

        ServletException thrown = assertThrows(ServletException.class,
                () -> newServlet().doPost(request, response));

        assertEquals("Permission Denied", thrown.getMessage());
        assertNull(thrown.getCause());
        // The CSRF check happens before any DAO work or navigation.
        Password after = PasswordDAO.getInstance().getById(admin, passwordId);
        assertEquals(before.getUsername(), after.getUsername());
        assertEquals(before.getPassword(), after.getPassword());
        verify(response, never()).sendRedirect(anyString());
        verify(request, never()).getRequestDispatcher(anyString());
        assertNull(sessionAttributes.get(BaseServlet.MESSAGE_ATTRIBUTE));
        assertNull(sessionAttributes.get(BaseServlet.ERROR_ATTRIBUTE));
    }

    @Test
    public void testMismatchedCsrfTokenIsRejected() throws Exception {
        User admin = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(newRunId(), admin);
        Password before = PasswordDAO.getInstance().getById(admin, passwordId);

        loginUser(admin);
        parameters.put("token", "some-other-token");
        parameters.put("id", passwordId);
        parameters.put("password_1", "attempted-value");
        parameters.put("password_2", "attempted-value");
        parameters.put("username", "attempted");

        ServletException thrown = assertThrows(ServletException.class,
                () -> newServlet().doPost(request, response));

        assertEquals("Permission Denied", thrown.getMessage());
        Password after = PasswordDAO.getInstance().getById(admin, passwordId);
        assertEquals(before.getUsername(), after.getUsername());
        assertEquals(before.getPassword(), after.getPassword());
        verify(response, never()).sendRedirect(anyString());
        verify(request, never()).getRequestDispatcher(anyString());
    }

    @Test
    public void testCsrfTokenIsRejectedWhenTheSessionHoldsNoToken() throws Exception {
        User admin = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(newRunId(), admin);

        // Logged in, but the session carries no csrfToken: the submitted
        // token is compared against null and must be rejected.
        sessionAttributes.put(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE, admin);
        parameters.put("token", CSRF_TOKEN);
        parameters.put("id", passwordId);
        parameters.put("password_1", "attempted-value");
        parameters.put("password_2", "attempted-value");
        parameters.put("username", "attempted");

        ServletException thrown = assertThrows(ServletException.class,
                () -> newServlet().doPost(request, response));

        assertEquals("Permission Denied", thrown.getMessage());
        verify(response, never()).sendRedirect(anyString());
    }

    // ------------------------------------------------------------------
    // Missing / empty id: the create-password path
    // ------------------------------------------------------------------

    @Test
    public void testMissingIdDoesNotFollowTheCreatePath() throws Exception {
        // Characterisation of a genuine production bug: getPasswordContext
        // guards the create path with `passwordId == null &&
        // passwordId.length() == 0`, which dereferences the null id instead
        // of short-circuiting (the operator should be `||`). A missing id
        // therefore fails with a NullPointerException wrapped by doPost
        // rather than creating a new password.
        User admin = getAdminUser();
        loginUser(admin);
        parameters.put("password_1", "new-password");
        parameters.put("password_2", "new-password");
        parameters.put("username", "some-username");

        ServletException thrown = assertThrows(ServletException.class,
                () -> newServlet().doPost(request, response));

        assertEquals("The password could not be updated due to an error.", thrown.getMessage());
        assertInstanceOf(NullPointerException.class, thrown.getCause());
        verify(response, never()).sendRedirect(anyString());
        verify(request, never()).getRequestDispatcher(anyString());
    }

    @Test
    public void testEmptyIdDoesNotFollowTheCreatePathEither() throws Exception {
        // The same broken guard means an empty id also skips the create
        // path: it falls into the access-control lookup, which finds
        // nothing for "", and the update is rejected. (The production
        // message misspells "password" as "passsword" - the exact string
        // is pinned here deliberately.)
        User admin = getAdminUser();
        loginUser(admin);
        parameters.put("id", "");
        parameters.put("password_1", "new-password");
        parameters.put("password_2", "new-password");
        parameters.put("username", "some-username");

        ServletException thrown = assertThrows(ServletException.class,
                () -> newServlet().doPost(request, response));

        assertEquals("The password could not be updated due to an error.", thrown.getMessage());
        assertEquals("You can not update the passsword.", thrown.getCause().getMessage());
        verify(response, never()).sendRedirect(anyString());
    }

    // ------------------------------------------------------------------
    // Field validation error paths
    // ------------------------------------------------------------------

    @Test
    public void testMismatchedPasswordFieldsAreRejectedWithoutUpdate() throws Exception {
        User admin = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(newRunId(), admin);
        Password before = PasswordDAO.getInstance().getById(admin, passwordId);

        loginUser(admin);
        parameters.put("id", passwordId);
        parameters.put("password_1", "first-value");
        parameters.put("password_2", "second-value");
        parameters.put("username", "some-username");

        ServletException thrown = assertThrows(ServletException.class,
                () -> newServlet().doPost(request, response));

        // The validation failure is wrapped by the doPost catch-all rather
        // than forwarded to the edit page (only navigation exceptions are).
        assertEquals("The password could not be updated due to an error.", thrown.getMessage());
        assertEquals("The password was not updated because the passwords typed did not match.",
                thrown.getCause().getMessage());
        Password after = PasswordDAO.getInstance().getById(admin, passwordId);
        assertEquals(before.getUsername(), after.getUsername());
        assertEquals(before.getPassword(), after.getPassword());
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void testBlankUsernameIsRejectedWithoutUpdate() throws Exception {
        User admin = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(newRunId(), admin);
        Password before = PasswordDAO.getInstance().getById(admin, passwordId);

        loginUser(admin);
        parameters.put("id", passwordId);
        parameters.put("password_1", "valid-password");
        parameters.put("password_2", "valid-password");
        parameters.put("username", "");

        ServletException thrown = assertThrows(ServletException.class,
                () -> newServlet().doPost(request, response));

        assertEquals("The password could not be updated due to an error.", thrown.getMessage());
        assertEquals("The password has NOT been updated because you did not specify a valid username.",
                thrown.getCause().getMessage());
        Password after = PasswordDAO.getInstance().getById(admin, passwordId);
        assertEquals(before.getUsername(), after.getUsername());
        assertEquals(before.getPassword(), after.getPassword());
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void testRestrictionViolationForwardsToEditPageWithError() throws Exception {
        User admin = getAdminUser();
        String runId = newRunId();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        Password before = PasswordDAO.getInstance().getById(admin, passwordId);

        // A restriction requiring at least one special character.
        PasswordRestriction restriction =
                new PasswordRestriction("pr_" + runId, 0, 0, 0, 1, 1, 100, "!@#$%", 0);
        PasswordRestrictionDAO.getInstance().store(restriction);

        loginUser(admin);
        parameters.put("id", passwordId);
        parameters.put("password_1", "nosepecialcharacters");
        parameters.put("password_2", "nosepecialcharacters");
        parameters.put("username", "some-username");
        parameters.put("restriction_id", restriction.getId());

        RequestDispatcher dispatcher = mock(RequestDispatcher.class);
        when(request.getRequestDispatcher("/system/EditPassword")).thenReturn(dispatcher);

        newServlet().doPost(request, response);

        // A restriction violation is a navigation exception: forward back
        // to the edit page carrying the error in the session.
        verify(request).getRequestDispatcher("/system/EditPassword");
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
        assertEquals("The password does not comply with the restrictions specified",
                sessionAttributes.get(BaseServlet.ERROR_ATTRIBUTE));
        assertNull(sessionAttributes.get(BaseServlet.MESSAGE_ATTRIBUTE));
        Password after = PasswordDAO.getInstance().getById(admin, passwordId);
        assertEquals(before.getUsername(), after.getUsername());
        assertEquals(before.getPassword(), after.getPassword());
    }

    // ------------------------------------------------------------------
    // Authorisation: modify access and privilege
    // ------------------------------------------------------------------

    @Test
    public void testUserWithoutAnyAccessCannotUpdate() throws Exception {
        User admin = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(newRunId(), admin);
        Password before = PasswordDAO.getInstance().getById(admin, passwordId);

        User outsider = createRegularUser("outsider-" + newRunId());
        loginUser(outsider);
        parameters.put("id", passwordId);
        parameters.put("password_1", "attempted-value");
        parameters.put("password_2", "attempted-value");
        parameters.put("username", "attempted");

        ServletException thrown = assertThrows(ServletException.class,
                () -> newServlet().doPost(request, response));

        assertEquals("The password could not be updated due to an error.", thrown.getMessage());
        // The production message misspells "password" as "passsword"; the
        // exact string is pinned deliberately.
        assertEquals("You can not update the passsword.", thrown.getCause().getMessage());
        Password after = PasswordDAO.getInstance().getById(admin, passwordId);
        assertEquals(before.getUsername(), after.getUsername());
        assertEquals(before.getPassword(), after.getPassword());
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void testReadOnlyAccessCannotUpdate() throws Exception {
        User admin = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(newRunId(), admin);
        Password password = PasswordDAO.getInstance().getById(admin, passwordId);

        // A user holding read-only access: the access control resolves but
        // carries no modify key, so the update must be rejected.
        User reader = createRegularUser("reader-" + newRunId());
        UserAccessControlDAO.getInstance().create(reader, password, PasswordPermission.READ);

        loginUser(reader);
        parameters.put("id", passwordId);
        parameters.put("password_1", "attempted-value");
        parameters.put("password_2", "attempted-value");
        parameters.put("username", "attempted");

        ServletException thrown = assertThrows(ServletException.class,
                () -> newServlet().doPost(request, response));

        assertEquals("The password could not be updated due to an error.", thrown.getMessage());
        assertEquals("You can not update the passsword.", thrown.getCause().getMessage());
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void testNonPrivilegedUserCannotChangeRestrictionOrRaFields() throws Exception {
        User admin = getAdminUser();
        String runId = newRunId();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        Password password = PasswordDAO.getInstance().getById(admin, passwordId);

        // A regular (non-admin, non-subadmin) user with modify access.
        User regularUser = createRegularUser("regular-" + runId);
        UserAccessControlDAO.getInstance().create(regularUser, password, PasswordPermission.MODIFY);

        // A permissive restriction: the submitted password complies with
        // it, so the update proceeds — the point of this test is that the
        // submitted restriction_id is then ignored for a non-privileged
        // user rather than applied to the password.
        PasswordRestriction restriction =
                new PasswordRestriction("pr_" + runId, 0, 0, 0, 0, 1, 100, "", 0);
        PasswordRestrictionDAO.getInstance().store(restriction);

        loginUser(regularUser);
        parameters.put("id", passwordId);
        parameters.put("password_1", "changed-by-regular");
        parameters.put("password_2", "changed-by-regular");
        parameters.put("username", "regular-user");
        parameters.put("notes", "regular-user-notes");
        parameters.put("enabled", "Y");
        parameters.put("restriction_id", restriction.getId());
        parameters.put("ra_enabled", "Y");
        parameters.put("ra_approvers", "3");
        parameters.put("ra_blockers", "2");

        newServlet().doPost(request, response);

        verify(response).sendRedirect("/eps/system/ViewPassword?id=" + passwordId
                + "&otid=" + NEXT_OTID);

        Password after = PasswordDAO.getInstance().getById(admin, passwordId);
        // The ordinary fields are updated...
        assertEquals("regular-user", after.getUsername());
        assertEquals("changed-by-regular", after.getPassword());
        // ...but the privileged-only fields are ignored: the submitted
        // restriction and RA settings must not be persisted.
        assertNull(after.getRestrictionId(),
                "Non-privileged users must not be able to set the password restriction");
        assertFalse(after.isRaEnabled(),
                "Non-privileged users must not be able to enable restricted access");
        assertEquals(0, after.getRaApprovers());
        assertEquals(0, after.getRaBlockers());
    }

    @Test
    public void testNonPrivilegedUserCannotReEnableADisabledPassword() throws Exception {
        // The enabled flag has no readable representation (the DAO decodes
        // both NULL and "N" as disabled), so this pins the storage encoding
        // directly: an update stores enabled=true as NULL and enabled=false
        // as "N" (see PasswordStoreManipulator.update).
        User admin = getAdminUser();
        String runId = newRunId();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        Password password = PasswordDAO.getInstance().getById(admin, passwordId);

        User regularUser = createRegularUser("regular-" + runId);
        UserAccessControlDAO.getInstance().create(regularUser, password, PasswordPermission.MODIFY);

        // Step 1: a privileged user disables the password.
        loginUser(admin);
        parameters.put("id", passwordId);
        parameters.put("password_1", "disabled-value");
        parameters.put("password_2", "disabled-value");
        parameters.put("username", "disabled-user");
        parameters.put("notes", "disabled-user-notes");
        parameters.put("enabled", "N");
        newServlet().doPost(request, response);
        assertEquals("N", readEnabledColumn(passwordId));
        assertNull(PasswordDAO.getInstance().getById(admin, passwordId),
                "A disabled password must be invisible to normal reads");

        // Step 2: the regular user tries to re-enable it - the submitted
        // enabled=Y must be ignored.
        loginUser(regularUser);
        parameters.put("enabled", "Y");
        newServlet().doPost(request, response);
        assertEquals("N", readEnabledColumn(passwordId),
                "Non-privileged users must not be able to change the enabled flag");

        // Step 3: a privileged user can enable it again.
        loginUser(admin);
        parameters.put("enabled", "Y");
        newServlet().doPost(request, response);
        assertNull(readEnabledColumn(passwordId),
                "A privileged user submitting enabled=Y must enable the password");
    }

    // ------------------------------------------------------------------
    // History recording
    // ------------------------------------------------------------------

    @Test
    public void testDisablingHistoryWritesANullHistoricalEntry() throws Exception {
        User admin = getAdminUser();
        String runId = newRunId();
        // A password that already stores history: the creation itself
        // writes one encrypted history entry.
        Password newPassword = new Password("u" + runId, "p" + runId, "l" + runId, "n" + runId,
                AuditingLevel.FULL, true, Long.MAX_VALUE);
        PasswordDAO.getInstance().storeNewPassword(newPassword, admin);
        String passwordId = newPassword.getId();

        loginUser(admin);
        parameters.put("id", passwordId);
        parameters.put("password_1", "updated-value");
        parameters.put("password_2", "updated-value");
        parameters.put("username", "updated-user");
        parameters.put("notes", "updated-user-notes");
        parameters.put("enabled", "Y");
        // No history parameter: with the system default (creator chooses)
        // history is switched off for this update.

        long beforeUpdate = System.currentTimeMillis();
        newServlet().doPost(request, response);

        verify(response).sendRedirect("/eps/system/ViewPassword?id=" + passwordId
                + "&otid=" + NEXT_OTID);

        // Switching history off must write a null entry (no password data)
        // for the update timestamp: the creation entry plus the new null
        // entry are the only rows.
        int totalRows = 0;
        int nullDataRows = 0;
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "SELECT dt_l, password_data FROM password_history WHERE password_id = ?")) {
            ps.setString(1, passwordId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    totalRows++;
                    if (rs.getBytes(2) == null) {
                        nullDataRows++;
                        assertTrue(rs.getLong(1) >= beforeUpdate,
                                "The null entry must carry the update timestamp");
                    }
                }
            }
        }
        assertEquals(2, totalRows, "Expected the creation entry plus the null entry");
        assertEquals(1, nullDataRows, "Disabling history must write exactly one null entry");

        Password after = PasswordDAO.getInstance().getById(admin, passwordId);
        assertFalse(after.isHistoryStored());
    }

    // ------------------------------------------------------------------
    // Expiry validation
    // ------------------------------------------------------------------

    @Test
    public void testHistoricalExpiryDateIsRejectedWhenConfigured() throws Exception {
        ConfigurationDAO.getInstance()
                .set(ConfigurationOption.REJECT_HISTORICAL_EXPIRY_DATES, "Y");
        try {
            User admin = getAdminUser();
            String passwordId = PasswordTestUtils.createPassword(newRunId(), admin);
            Password before = PasswordDAO.getInstance().getById(admin, passwordId);

            Calendar yesterday = Calendar.getInstance();
            yesterday.add(Calendar.DAY_OF_MONTH, -1);

            loginUser(admin);
            parameters.put("id", passwordId);
            parameters.put("password_1", "expiry-test-password");
            parameters.put("password_2", "expiry-test-password");
            parameters.put("username", "expiry-user");
            parameters.put("expiryDate", DateFormat.getDateInstance().format(yesterday.getTime()));

            ServletException thrown = assertThrows(ServletException.class,
                    () -> newServlet().doPost(request, response));

            assertEquals("The password could not be updated due to an error.", thrown.getMessage());
            assertEquals("The expiry date must be in the future.", thrown.getCause().getMessage());
            Password after = PasswordDAO.getInstance().getById(admin, passwordId);
            assertEquals(before.getUsername(), after.getUsername());
            assertEquals(before.getPassword(), after.getPassword());
            verify(response, never()).sendRedirect(anyString());
        } finally {
            ConfigurationDAO.getInstance().delete(ConfigurationOption.REJECT_HISTORICAL_EXPIRY_DATES);
        }
    }

    @Test
    public void testExcessiveFutureExpiryIsRejectedUnlessUnlimited() throws Exception {
        User admin = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(newRunId(), admin);
        Password before = PasswordDAO.getInstance().getById(admin, passwordId);

        Calendar thirtyDaysOut = Calendar.getInstance();
        thirtyDaysOut.add(Calendar.DAY_OF_MONTH, 30);
        String expiryString = DateFormat.getDateInstance().format(thirtyDaysOut.getTime());

        loginUser(admin);
        parameters.put("id", passwordId);
        parameters.put("password_1", "expiry-test-password");
        parameters.put("password_2", "expiry-test-password");
        parameters.put("username", "expiry-user");
        parameters.put("notes", "expiry-user-notes");
        parameters.put("expiryDate", expiryString);

        ConfigurationDAO.getInstance().set(ConfigurationOption.MAX_FUTURE_EXPIRY_DISTANCE, "5");
        try {
            ServletException thrown = assertThrows(ServletException.class,
                    () -> newServlet().doPost(request, response));

            assertEquals("The password could not be updated due to an error.", thrown.getMessage());
            assertEquals("The expiry date must be 5 days or less in the future.",
                    thrown.getCause().getMessage());
            Password after = PasswordDAO.getInstance().getById(admin, passwordId);
            assertEquals(before.getUsername(), after.getUsername());
            assertEquals(before.getPassword(), after.getPassword());
            verify(response, never()).sendRedirect(anyString());
        } finally {
            ConfigurationDAO.getInstance().delete(ConfigurationOption.MAX_FUTURE_EXPIRY_DISTANCE);
        }

        // The default distance of "0" means unlimited: the same date must
        // then be accepted and persisted verbatim.
        parameters.put("enabled", "Y");
        newServlet().doPost(request, response);

        Password after = PasswordDAO.getInstance().getById(admin, passwordId);
        assertEquals(DateFormat.getDateInstance().parse(expiryString).getTime(),
                after.getExpiry(),
                "With no maximum distance configured the expiry must be persisted as given");
    }

    // ------------------------------------------------------------------
    // Restricted access settings
    // ------------------------------------------------------------------

    @Test
    public void testMalformedRaApproverAndBlockerValuesAreRejected() throws Exception {
        User admin = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(newRunId(), admin);
        Password before = PasswordDAO.getInstance().getById(admin, passwordId);

        loginUser(admin);
        parameters.put("id", passwordId);
        parameters.put("password_1", "ra-test-password");
        parameters.put("password_2", "ra-test-password");
        parameters.put("username", "ra-user");
        parameters.put("ra_enabled", "Y");
        parameters.put("ra_approvers", "not-a-number");

        ServletException thrown = assertThrows(ServletException.class,
                () -> newServlet().doPost(request, response));

        assertEquals("The password could not be updated due to an error.", thrown.getMessage());
        assertInstanceOf(NumberFormatException.class, thrown.getCause());
        verify(response, never()).sendRedirect(anyString());

        // The same holds for a malformed blocker count.
        parameters.remove("ra_approvers");
        parameters.put("ra_blockers", "also-not-a-number");

        ServletException thrownBlockers = assertThrows(ServletException.class,
                () -> newServlet().doPost(request, response));

        assertEquals("The password could not be updated due to an error.",
                thrownBlockers.getMessage());
        assertInstanceOf(NumberFormatException.class, thrownBlockers.getCause());
        Password after = PasswordDAO.getInstance().getById(admin, passwordId);
        assertEquals(before.getUsername(), after.getUsername());
        assertEquals(before.getPassword(), after.getPassword());
        assertFalse(after.isRaEnabled());
    }

    // ------------------------------------------------------------------
    // Successful update
    // ------------------------------------------------------------------

    @Test
    public void testSuccessfulUpdatePersistsAuditsAndRedirects() throws Exception {
        User admin = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(newRunId(), admin);

        loginUser(admin);
        parameters.put("id", passwordId);
        parameters.put("password_1", "brand-new-password");
        parameters.put("password_2", "brand-new-password");
        parameters.put("username", "new-username");
        parameters.put("location_text", "new-location");
        parameters.put("notes", "new-notes");
        parameters.put("history", "y");
        parameters.put("enabled", "Y");

        newServlet().doPost(request, response);

        // Redirect back to the view page carrying the next OTID, and a
        // success message in the session.
        verify(response).sendRedirect("/eps/system/ViewPassword?id=" + passwordId
                + "&otid=" + NEXT_OTID);
        assertEquals("The password was successfully changed.",
                sessionAttributes.get(BaseServlet.MESSAGE_ATTRIBUTE));

        // The password itself is persisted.
        Password after = PasswordDAO.getInstance().getById(admin, passwordId);
        assertEquals("new-username", after.getUsername());
        assertEquals("brand-new-password", after.getPassword());
        assertEquals("new-location", after.getLocation());
        assertEquals("new-notes", after.getNotes());

        // History was requested, so an encrypted history entry exists.
        UserAccessControl ac = UserAccessControlDAO.getInstance().get(admin, passwordId);
        HistoricalPassword historical = HistoricalPasswordDAO.getInstance()
                .getByIdForTime(ac, passwordId, System.currentTimeMillis() + 1000);
        assertNotNull(historical, "An update with history enabled must write a history entry");
        assertEquals("new-username", historical.getUsername());

        // The update is recorded in the tamper-evident event log.
        List<TamperproofEventLogDAO.EventsForDay> events = TamperproofEventLogDAO.getInstance()
                .getEventsForDateRange(0L, System.currentTimeMillis() + 60000,
                        null, passwordId, admin, true, false);
        boolean foundChangedEvent = false;
        for (TamperproofEventLogDAO.EventsForDay day : events) {
            for (ExpandedTamperproofEventLogEntry entry : day.getEvents()) {
                if ("Changed the password".equals(entry.getHumanReadableMessage())) {
                    foundChangedEvent = true;
                    assertEquals(passwordId, entry.getItemId());
                }
            }
        }
        assertTrue(foundChangedEvent,
                "The update must be recorded in the tamper-evident event log");
    }

    @Test
    public void testSmtpNotificationFailureIsNotFatal() throws Exception {
        // SMTP enabled but with an unusable sender address: building the
        // EmailerThread (and the audit-log mail) fails with an
        // AddressException. The notification failure must not abort the
        // update: the password is still persisted, the success message set
        // and the redirect performed.
        ConfigurationDAO.getInstance().set(ConfigurationOption.SMTP_ENABLED, "Y");
        ConfigurationDAO.getInstance().set(ConfigurationOption.SMTP_FROM, "not an email");
        try {
            User admin = getAdminUser();
            String passwordId = PasswordTestUtils.createPassword(newRunId(), admin);

            loginUser(admin);
            parameters.put("id", passwordId);
            parameters.put("password_1", "smtp-test-password");
            parameters.put("password_2", "smtp-test-password");
            parameters.put("username", "smtp-user");
            parameters.put("notes", "smtp-user-notes");
            parameters.put("enabled", "Y");

            newServlet().doPost(request, response);

            verify(response).sendRedirect("/eps/system/ViewPassword?id=" + passwordId
                    + "&otid=" + NEXT_OTID);
            assertEquals("The password was successfully changed.",
                    sessionAttributes.get(BaseServlet.MESSAGE_ATTRIBUTE));
            Password after = PasswordDAO.getInstance().getById(admin, passwordId);
            assertEquals("smtp-user", after.getUsername());
        } finally {
            ConfigurationDAO.getInstance().delete(ConfigurationOption.SMTP_ENABLED);
            ConfigurationDAO.getInstance().delete(ConfigurationOption.SMTP_FROM);
        }
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private User getAdminUser() throws Exception {
        User admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");
        return admin;
    }

    /**
     * Logs a user into the mocked session and supplies a matching CSRF
     * token, mirroring what the login servlet and AuthenticationFilter
     * set up in production.
     */
    private void loginUser(final User user) {
        sessionAttributes.put(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE, user);
        sessionAttributes.put("csrfToken", CSRF_TOKEN);
        parameters.put("token", CSRF_TOKEN);
    }

    /**
     * A regular user (not an administrator or subadministrator) with a
     * usable access key, following the pattern used by the DAO tests.
     */
    private User createRegularUser(final String userName) throws Exception {
        User user = new User(userName, "password", "Test User", userName + "@example.com");
        Group adminGroup = new Group(Group.ADMIN_GROUP_ID, "Password Safe Administrators", true);
        UserDAO.getInstance().write(user, adminGroup, "password");
        return user;
    }

    /**
     * A container-initialised servlet: GenericServlet.log delegates to the
     * ServletContext, so the mocked config/context keep the notification
     * failure logging path working without a real container.
     */
    private ChangePassword newServlet() throws ServletException {
        ChangePassword servlet = new ChangePassword();
        ServletConfig config = mock(ServletConfig.class);
        when(config.getServletContext()).thenReturn(mock(ServletContext.class));
        when(config.getServletName()).thenReturn("ChangePassword");
        servlet.init(config);
        return servlet;
    }

    private String readEnabledColumn(final String passwordId) throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "SELECT enabled FROM passwords WHERE password_id = ?")) {
            ps.setString(1, passwordId);
            try (ResultSet rs = ps.executeQuery()) {
                assertTrue(rs.next(), "The password row must exist");
                return rs.getString(1);
            }
        }
    }

    private static String newRunId() {
        return UUID.randomUUID().toString();
    }
}