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
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.ui.web.servletfilter.AuthenticationFilter;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.security.auth.login.LoginException;
import javax.servlet.RequestDispatcher;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.security.GeneralSecurityException;
import java.sql.SQLException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link ProfileServlet} — the authenticated user self-service
 * password change. The tests run against a real embedded Derby database
 * (users are created through {@link UserDAO} and passwords are verified by
 * re-authenticating through {@link UserDAO#authenticateUser}), with the
 * request/response/session supplied as Mockito mocks, following the pattern
 * used by the other servlet tests in this package.
 */
@ExtendWith(MockitoExtension.class)
public class ProfileServletTests {

    /**
     * The session attribute LoginAuthenticationServlet uses to carry the
     * CSRF token, and the value the tests present to the servlet.
     */
    private static final String CSRF_TOKEN = "csrf-token-123";

    private static final String OLD_PASSWORD = "initialPassword1";
    private static final String NEW_PASSWORD = "newPassword42!";

    /**
     * A password with no numeric characters — used to fail the
     * numeric-character restriction below.
     */
    private static final String NON_NUMERIC_PASSWORD = "noDigitsInHere!";

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;
    @Mock
    RequestDispatcher dispatcher;

    private final ProfileServlet servlet = new ProfileServlet();

    private static User adminUser;

    @BeforeAll
    public static void initialiseDatabase()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();

        adminUser = UserDAO.getInstance().getByName("admin");
        adminUser.decryptAccessKey("admin");
    }

    @BeforeEach
    public void removeTheLoginRestriction()
            throws Exception {
        // Schema creation seeds a default login-password restriction under
        // id -1. Delete it so every test starts from a known state and the
        // tests that need a restriction install exactly the one they assert
        // against, whatever order JUnit runs them in.
        PasswordRestrictionDAO.getInstance()
                .delete(PasswordRestriction.LOGIN_PASSWORD_RESTRICTION_ID);
    }

    // ---------------------------------------------------------------- GET

    @Test
    public void testGetWithoutForcedChangeForwardsToTheNormalProfilePage()
            throws Exception {
        stubSessionAccess();
        when(request.getRequestDispatcher("/system/profile.jsp")).thenReturn(dispatcher);

        servlet.doGet(request, response);

        // No restriction is configured, so the control text is empty.
        verify(request).setAttribute(ProfileServlet.CONTROL_TEXT_ATTRIBUTE, "");
        verify(request).getRequestDispatcher("/system/profile.jsp");
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void testGetWithForcedChangeForwardsToTheForcedPasswordPage()
            throws Exception {
        stubSessionAccess();
        when(session.getAttribute(ProfileServlet.FORCED_CHANGE_PARAMETER)).thenReturn("true");
        when(request.getRequestDispatcher("/nomenu/forced_update_login_password.jsp")).thenReturn(dispatcher);

        servlet.doGet(request, response);

        verify(request).getRequestDispatcher("/nomenu/forced_update_login_password.jsp");
        verify(dispatcher).forward(request, response);
        verify(request, never()).getRequestDispatcher("/system/profile.jsp");
    }

    @Test
    public void testGetPublishesTheLoginRestrictionText()
            throws Exception {
        stubSessionAccess();
        storeLoginRestriction(0, 0, 1, 0, 0, 20, "");
        when(request.getRequestDispatcher("/system/profile.jsp")).thenReturn(dispatcher);

        servlet.doGet(request, response);

        verify(request).setAttribute(ProfileServlet.CONTROL_TEXT_ATTRIBUTE,
                "The password must have at least 1 numeric character at most 20 characters in total");
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void testGetWrapsRestrictionDaoFailures()
            throws Exception {
        stubSessionAccess();
        SQLException dbFailure = new SQLException("password restrictions unavailable");

        try (MockedStatic<PasswordRestrictionDAO> restrictionDaos = mockStatic(PasswordRestrictionDAO.class)) {
            PasswordRestrictionDAO failingDao = mock(PasswordRestrictionDAO.class);
            when(failingDao.getById(PasswordRestriction.LOGIN_PASSWORD_RESTRICTION_ID))
                    .thenThrow(dbFailure);
            restrictionDaos.when(PasswordRestrictionDAO::getInstance).thenReturn(failingDao);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doGet(request, response));

            assertEquals("You can not change your password at the current time.", thrown.getMessage());
            assertSame(dbFailure, thrown.getCause());
        }

        verify(request, never()).getRequestDispatcher(anyString());
        verify(request, never()).setAttribute(eq(ProfileServlet.CONTROL_TEXT_ATTRIBUTE), any());
    }

    // --------------------------------------------------------------- CSRF

    @Test
    public void testPostWithoutACsrfTokenIsDenied()
            throws Exception {
        User user = createTestUser("profile-no-token");
        stubSessionAccess();
        lenient().when(session.getAttribute(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE))
                .thenReturn(user);
        // No "token" request parameter is supplied.

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doPost(request, response));

        assertEquals("Permission Denied", thrown.getMessage());
        verify(response, never()).sendRedirect(anyString());
        assertPasswordUnchanged(user, OLD_PASSWORD);
    }

    @Test
    public void testPostWithAMismatchedCsrfTokenIsDenied()
            throws Exception {
        User user = createTestUser("profile-bad-token");
        stubSessionAccess();
        when(session.getAttribute("csrfToken")).thenReturn(CSRF_TOKEN);
        when(request.getParameter("token")).thenReturn("a-different-token");
        lenient().when(session.getAttribute(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE))
                .thenReturn(user);

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doPost(request, response));

        assertEquals("Permission Denied", thrown.getMessage());
        verify(response, never()).sendRedirect(anyString());
        assertPasswordUnchanged(user, OLD_PASSWORD);
    }

    @Test
    public void testPostWithoutATokenInTheSessionIsDenied()
            throws Exception {
        User user = createTestUser("profile-no-session-token");
        stubSessionAccess();
        when(request.getParameter("token")).thenReturn(CSRF_TOKEN);
        // The session carries no csrfToken attribute (the mock returns null).
        lenient().when(session.getAttribute(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE))
                .thenReturn(user);

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doPost(request, response));

        assertEquals("Permission Denied", thrown.getMessage());
        verify(response, never()).sendRedirect(anyString());
        assertPasswordUnchanged(user, OLD_PASSWORD);
    }

    // ------------------------------------------------------- POST failures

    @Test
    public void testPostWithAnIncorrectCurrentPasswordIsRejected()
            throws Exception {
        User user = authenticatedPostSetup("profile-wrong-current");
        when(request.getParameter("currentpassword")).thenReturn("definitely-wrong");

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doPost(request, response));

        assertEquals("The current password was not entered correctly.", thrown.getMessage());
        verify(response, never()).sendRedirect(anyString());
        assertPasswordUnchanged(user, OLD_PASSWORD);
    }

    @Test
    public void testPostWithoutACurrentPasswordIsRejected()
            throws Exception {
        User user = authenticatedPostSetup("profile-missing-current");
        // The "currentpassword" parameter is absent: checkPassword(null)
        // reports the password as incorrect.

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doPost(request, response));

        assertEquals("The current password was not entered correctly.", thrown.getMessage());
        verify(response, never()).sendRedirect(anyString());
        assertPasswordUnchanged(user, OLD_PASSWORD);
    }

    @Test
    public void testPostWithMismatchedNewPasswordsIsRejected()
            throws Exception {
        User user = authenticatedPostSetup("profile-mismatch");
        when(request.getParameter("currentpassword")).thenReturn(OLD_PASSWORD);
        when(request.getParameter("password1")).thenReturn(NEW_PASSWORD);
        when(request.getParameter("password2")).thenReturn("a-different-password");

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doPost(request, response));

        assertEquals("The passwords you entered were not the same.", thrown.getMessage());
        verify(response, never()).sendRedirect(anyString());
        assertPasswordUnchanged(user, OLD_PASSWORD);
    }

    @Test
    public void testPostWithoutASecondPasswordIsRejected()
            throws Exception {
        User user = authenticatedPostSetup("profile-missing-second");
        when(request.getParameter("currentpassword")).thenReturn(OLD_PASSWORD);
        when(request.getParameter("password1")).thenReturn(NEW_PASSWORD);
        // The "password2" parameter is absent.

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doPost(request, response));

        assertEquals("The passwords you entered were not the same.", thrown.getMessage());
        verify(response, never()).sendRedirect(anyString());
        assertPasswordUnchanged(user, OLD_PASSWORD);
    }

    @Test
    public void testPostWithoutANewPasswordParameterIsRejectedWithAFriendlyError()
            throws Exception {
        User user = authenticatedPostSetup("profile-missing-first");
        when(request.getParameter("currentpassword")).thenReturn(OLD_PASSWORD);
        // The "password1" parameter is absent from the request.
        when(request.getParameter("password1")).thenReturn(null);
        when(request.getParameter("password2")).thenReturn(NEW_PASSWORD);

        // Regression coverage for issue #378: the servlet used to
        // dereference the password1 parameter without a null check, so a
        // request that omitted it failed with an uncaught
        // NullPointerException instead of one of the friendly
        // ServletExceptions used for the other invalid inputs.
        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doPost(request, response));

        assertEquals("A new password must be specified.", thrown.getMessage());
        verify(response, never()).sendRedirect(anyString());
        assertPasswordUnchanged(user, OLD_PASSWORD);
    }

    @Test
    public void testPostReusingTheOldPasswordIsRejected()
            throws Exception {
        User user = authenticatedPostSetup("profile-reuse");
        when(request.getParameter("currentpassword")).thenReturn(OLD_PASSWORD);
        when(request.getParameter("password1")).thenReturn(OLD_PASSWORD);
        when(request.getParameter("password2")).thenReturn(OLD_PASSWORD);

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doPost(request, response));

        assertEquals("Your new password must not be the same as your old one.", thrown.getMessage());
        verify(response, never()).sendRedirect(anyString());
        assertPasswordUnchanged(user, OLD_PASSWORD);
    }

    @Test
    public void testPostWithAPasswordViolatingTheLoginRestrictionIsRejected()
            throws Exception {
        User user = authenticatedPostSetup("profile-restriction");
        storeLoginRestriction(0, 0, 2, 0, 0, 32, "");
        when(request.getParameter("currentpassword")).thenReturn(OLD_PASSWORD);
        when(request.getParameter("password1")).thenReturn(NON_NUMERIC_PASSWORD);
        when(request.getParameter("password2")).thenReturn(NON_NUMERIC_PASSWORD);

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doPost(request, response));

        assertEquals("Your password has NOT been updated because the new password does not meet the minimum requirements ("
                 + "The password must have at least 2 numeric characters at most 32 characters in total).",
                thrown.getMessage());
        verify(response, never()).sendRedirect(anyString());
        assertPasswordUnchanged(user, OLD_PASSWORD);
    }

    // ---------------------------------------------------------- POST success

    @Test
    public void testPostUpdatesThePasswordAndRedirects()
            throws Exception {
        User user = authenticatedPostSetup("profile-success");
        // Install the schema-default-style policy (no character requirements,
        // 32 character maximum) so the new password is verified against a
        // real login restriction before the update.
        storeLoginRestriction(0, 0, 0, 0, 0, 32, "'\"!$%^&*()[]-+=");
        when(request.getParameter("currentpassword")).thenReturn(OLD_PASSWORD);
        when(request.getParameter("password1")).thenReturn(NEW_PASSWORD);
        when(request.getParameter("password2")).thenReturn(NEW_PASSWORD);
        when(request.getContextPath()).thenReturn("");

        servlet.doPost(request, response);

        verify(response).sendRedirect("/system/Profile");
        verify(session).setAttribute(AuthenticationFilter.ACCESS_KEY_PARAMETER, user.getAccessKey());
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, "Your password was updated");
        verify(session).removeAttribute(ProfileServlet.FORCED_CHANGE_PARAMETER);

        String username = user.getUserName();
        User reloaded = UserDAO.getInstance().getByName(username);
        assertNotNull(reloaded);
        assertTrue(reloaded.checkPassword(NEW_PASSWORD));
        assertFalse(reloaded.checkPassword(OLD_PASSWORD));
        // The stored access key is encrypted with the new password: if the
        // login password had not been re-encrypted around it, decryption
        // would fail with a GeneralSecurityException.
        reloaded.decryptAccessKey(NEW_PASSWORD);

        // The refreshed credentials work end to end: the user can
        // re-authenticate with the new password, and the old password no
        // longer authenticates.
        UserDAO.getInstance().authenticateUser(reloaded, NEW_PASSWORD);
        assertThrows(LoginException.class,
                () -> UserDAO.getInstance().authenticateUser(reloaded, OLD_PASSWORD));
    }

    // ------------------------------------------------- POST update failures

    @Test
    public void testPostWrapsSqlExceptionFromThePasswordUpdate()
            throws Exception {
        User user = authenticatedPostSetup("profile-sql-error");
        when(request.getParameter("currentpassword")).thenReturn(OLD_PASSWORD);
        when(request.getParameter("password1")).thenReturn(NEW_PASSWORD);
        when(request.getParameter("password2")).thenReturn(NEW_PASSWORD);

        SQLException dbFailure = new SQLException("database unavailable");
        try (MockedStatic<UserDAO> userDaos = mockStatic(UserDAO.class)) {
            UserDAO failingDao = mock(UserDAO.class);
            doThrow(dbFailure).when(failingDao).updatePassword(eq(user), eq(NEW_PASSWORD));
            userDaos.when(UserDAO::getInstance).thenReturn(failingDao);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("The password could not be updated due to an error.", thrown.getMessage());
            assertSame(dbFailure, thrown.getCause());
        }

        verify(response, never()).sendRedirect(anyString());
        assertPasswordUnchanged(user, OLD_PASSWORD);
    }

    @Test
    public void testPostWrapsGeneralSecurityExceptionFromThePasswordUpdate()
            throws Exception {
        User user = authenticatedPostSetup("profile-crypto-error");
        when(request.getParameter("currentpassword")).thenReturn(OLD_PASSWORD);
        when(request.getParameter("password1")).thenReturn(NEW_PASSWORD);
        when(request.getParameter("password2")).thenReturn(NEW_PASSWORD);

        GeneralSecurityException keyFailure = new GeneralSecurityException("key encryption failed");
        try (MockedStatic<UserDAO> userDaos = mockStatic(UserDAO.class)) {
            UserDAO failingDao = mock(UserDAO.class);
            doThrow(keyFailure).when(failingDao).updatePassword(eq(user), eq(NEW_PASSWORD));
            userDaos.when(UserDAO::getInstance).thenReturn(failingDao);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("The password could not be updated due to an error.", thrown.getMessage());
            assertSame(keyFailure, thrown.getCause());
        }

        verify(response, never()).sendRedirect(anyString());
        assertPasswordUnchanged(user, OLD_PASSWORD);
    }

    // ------------------------------------------------------------- misc

    @Test
    public void testGetServletInfo() {
        assertEquals("Updates the users login password", servlet.getServletInfo());
    }

    // ------------------------------------------------------------ helpers

    /**
     * Stub all three session accessors used by the servlet (and by
     * {@link SecurityUtils#getRemoteUser}) to return the one mock session.
     * Lenient because GET uses only getSession(), while POST paths differ
     * in which of the three they reach.
     */
    private void stubSessionAccess() {
        lenient().when(request.getSession()).thenReturn(session);
        lenient().when(request.getSession(true)).thenReturn(session);
        lenient().when(request.getSession(false)).thenReturn(session);
    }

    /**
     * Create a real user through the DAO and wire the session so a POST
     * passes the CSRF check and resolves the remote user.
     */
    private User authenticatedPostSetup(final String baseName)
            throws Exception {
        User user = createTestUser(baseName);
        stubSessionAccess();
        when(session.getAttribute("csrfToken")).thenReturn(CSRF_TOKEN);
        when(request.getParameter("token")).thenReturn(CSRF_TOKEN);
        when(session.getAttribute(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE))
                .thenReturn(user);
        return user;
    }

    private static User createTestUser(final String baseName)
            throws Exception {
        String username = baseName + "-" + System.nanoTime();
        return UserDAO.getInstance().createUser(
                adminUser, username, "Test User " + username, OLD_PASSWORD, username + "@example.com");
    }

    private static void storeLoginRestriction(final int minLower, final int minUpper,
                                              final int minNumeric, final int minSpecial,
                                              final int minLength, final int maxLength,
                                              final String specialCharacters)
            throws SQLException {
        PasswordRestriction restriction = new PasswordRestriction(
                "Login policy", minLower, minUpper, minNumeric, minSpecial,
                minLength, maxLength, specialCharacters, 0);
        restriction.setId(PasswordRestriction.LOGIN_PASSWORD_RESTRICTION_ID);
        PasswordRestrictionDAO.getInstance().store(restriction);
    }

    private static void assertPasswordUnchanged(final User user, final String password)
            throws Exception {
        User reloaded = UserDAO.getInstance().getByName(user.getUserName());
        assertNotNull(reloaded);
        assertTrue(reloaded.checkPassword(password));
    }
}