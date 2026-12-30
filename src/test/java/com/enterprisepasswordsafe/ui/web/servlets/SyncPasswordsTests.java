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
import com.enterprisepasswordsafe.database.Group;
import com.enterprisepasswordsafe.database.GroupDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.utils.DateFormatter;
import com.enterprisepasswordsafe.ui.web.servletfilter.AuthenticationFilter;
import com.enterprisepasswordsafe.ui.web.utils.SecurityUtils;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.crypto.SecretKey;
import javax.security.auth.login.FailedLoginException;
import javax.servlet.RequestDispatcher;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link SyncPasswords}: the servlet that synchronises an
 * externally-authenticated user's EPS password with the password of the
 * authentication source they have just logged in with.
 *
 * <p>
 * <b>How the external credential check is driven.</b> The servlet delegates
 * it to {@code UserDAO.authenticateUser(user, externalPassword)}, which runs
 * a JAAS {@code LoginContext} for the user's
 * {@link com.enterprisepasswordsafe.database.AuthenticationSource}. The users
 * built here carry no explicit source, so they resolve to
 * {@code AuthenticationSource.DEFAULT_SOURCE} ("The EPS"), whose JAAS
 * configuration is {@code DatabaseLoginModule} — and that module verifies the
 * password against the {@code application_users} row. Every rejection path
 * therefore runs the real JAAS seam against the real embedded Derby
 * database.
 *
 * <p>
 * The one place the seam has to be mocked is the happy path: because the
 * database source checks the <em>stored EPS password</em>, an external
 * password that differs from it can never authenticate, so a genuine
 * "external password replaces the EPS password" synchronisation cannot be
 * expressed through it. {@link #successfulSynchronisationUpdatesPasswordStoresSessionAndRedirects()}
 * and {@link #failedLoginExceptionFromTheAuthenticationSourceIsReportedAsBadCredentials()}
 * stand in for "the external source accepted these credentials" by replacing
 * {@code UserDAO.getInstance()} — everything after the credential check (the
 * internal password check, access-key decryption, the password write, the
 * session and the redirect) still runs against the real database.
 *
 * <p>
 * Characterisations of actual behaviour, pinned so that any change is a
 * deliberate one:
 * <ul>
 * <li>An unknown or disabled user is rejected with the generic
 * "There was a problem authorising your details" message rather than the
 * friendlier "The details you entered are incorrect" one: {@code UserDAO}
 * throws {@code LoginException("User unknown")} before it reaches JAAS, and
 * only {@code FailedLoginException} maps to the friendly message.</li>
 * <li>A wrong external password never reaches the servlet as a
 * {@code FailedLoginException}: {@code DatabaseLoginModule} raises one
 * inside a {@code catch (GeneralSecurityException | SQLException)} block —
 * and {@code FailedLoginException extends LoginException extends
 * GeneralSecurityException} — so the module re-wraps its own exception into a
 * plain {@code LoginException} whose message is the exception's
 * {@code toString()}. The user is then shown the class name of the exception
 * that rejected them, and the servlet's {@code FailedLoginException} branch
 * is unreachable through the EPS database source. See
 * {@link #wrongExternalPasswordIsReportedAsAnAuthorisationProblem()}.</li>
 * <li>The generic error message reads "The was a problem attempting to
 * synchronize your passwords." — the production typo "The was" is pinned
 * verbatim, even though {@code doPost()} never surfaces it.</li>
 * </ul>
 */
@ExtendWith(MockitoExtension.class)
public class SyncPasswordsTests {

    /**
     * The page the servlet forwards errors to. Pinned as a literal rather
     * than read from the servlet: {@code ERROR_PAGE} is private.
     */
    private static final String ERROR_PAGE = "/Login";

    /**
     * The page a successful synchronisation redirects to. Pinned as a
     * literal: {@code NEXT_PAGE_REDIRECT} is private.
     */
    private static final String NEXT_PAGE_REDIRECT = "./system/Welcome";

    /**
     * The session attribute holding the CSRF token, written by
     * {@code LoginAuthenticationServlet.storeUserInformation}.
     */
    private static final String CSRF_TOKEN_ATTRIBUTE = "csrfToken";

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;
    @Mock
    RequestDispatcher dispatcher;

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    //------------------------
    // Missing request parameters.
    //------------------------

    @Test
    public void missingUserIdForwardsToLoginWithoutSynchronisingPassword() throws Exception {
        User user = createSyncUser("missing_user_id", "originalPassword");
        stubErrorSession();
        stubLoginDispatcher();

        // No parameters at all: the user ID is missing.
        new SyncPasswords().doPost(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "Unable to synchronize passwords. Please log in again.");
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
        assertNoSuccessSessionState();
        assertPasswordUntouched(user, "originalPassword");
    }

    @Test
    public void missingInternalPasswordForwardsToLoginWithoutSynchronisingPassword() throws Exception {
        User user = createSyncUser("missing_internal", "originalPassword");
        stubErrorSession();
        stubLoginDispatcher();
        postParameters(
                SecurityUtils.USER_ID_PARAMETER, user.getId(),
                SyncPasswords.EXTERNAL_PASSWORD_PARAMETER, "newExternalPassword");

        new SyncPasswords().doPost(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "Unable to synchronize passwords. Please log in again.");
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
        assertNoSuccessSessionState();
        assertPasswordUntouched(user, "originalPassword");
    }

    @Test
    public void missingExternalPasswordForwardsToLoginWithoutSynchronisingPassword() throws Exception {
        User user = createSyncUser("missing_external", "originalPassword");
        stubErrorSession();
        stubLoginDispatcher();
        postParameters(
                SecurityUtils.USER_ID_PARAMETER, user.getId(),
                SyncPasswords.INTERNAL_PASSWORD_PARAMETER, "originalPassword");

        new SyncPasswords().doPost(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "Unable to synchronize passwords. Please log in again.");
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
        assertNoSuccessSessionState();
        assertPasswordUntouched(user, "originalPassword");
    }

    //------------------------
    // Authentication rejections: the user is not found, is disabled, or
    // fails the external (JAAS) credential check.
    //------------------------

    /**
     * Characterisation: an unknown user ID produces
     * {@code LoginException("User unknown")} from {@code UserDAO}, which the
     * servlet reports with the generic authorisation message — not the
     * "The details you entered are incorrect" message used for bad
     * credentials. Either way nothing is updated and no session is granted.
     */
    @Test
    public void unknownUserIdForwardsToLoginWithoutSynchronisingPassword() throws Exception {
        stubErrorSession();
        stubLoginDispatcher();
        postParameters(
                SecurityUtils.USER_ID_PARAMETER, "no-such-user",
                SyncPasswords.INTERNAL_PASSWORD_PARAMETER, "originalPassword",
                SyncPasswords.EXTERNAL_PASSWORD_PARAMETER, "newExternalPassword");

        new SyncPasswords().doPost(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "There was a problem authorising your details\n(User unknown).");
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
        assertNoSuccessSessionState();
    }

    /**
     * A disabled user is looked up fine by ID (the by-ID query does not
     * filter on the disabled flag) but rejected by {@code UserDAO} as
     * unknown, so a disabled account can never synchronise its password —
     * and, because that rejection happens before the JAAS call, its
     * failed-login counter is not incremented either.
     */
    @Test
    public void disabledUserIsRejectedWithoutSynchronisingPassword() throws Exception {
        User user = createSyncUser("disabled_user", "originalPassword");
        user.setEnabled(false);
        UserDAO.getInstance().update(user);

        stubErrorSession();
        stubLoginDispatcher();
        postParameters(
                SecurityUtils.USER_ID_PARAMETER, user.getId(),
                SyncPasswords.INTERNAL_PASSWORD_PARAMETER, "originalPassword",
                SyncPasswords.EXTERNAL_PASSWORD_PARAMETER, "newExternalPassword");

        new SyncPasswords().doPost(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "There was a problem authorising your details\n(User unknown).");
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
        assertNoSuccessSessionState();
        assertPasswordUntouched(user, "originalPassword");
        assertEquals(0, UserDAO.getInstance().getFailedLoginAttempts(user),
                "A rejected user must not have its failed-login counter incremented");
    }

    /**
     * The external credential check runs first, so a wrong external password
     * is rejected before the internal one is even looked at.
     *
     * <p>
     * Characterisation: the user is <em>not</em> shown the friendly "The
     * details you entered are incorrect" message. {@code DatabaseLoginModule}
     * raises its {@code FailedLoginException} inside a
     * {@code catch (GeneralSecurityException | SQLException)} block, and
     * {@code FailedLoginException} is itself a {@code GeneralSecurityException}
     * (it extends {@code LoginException}), so the module catches its own
     * exception and rethrows a plain {@code LoginException} carrying the
     * exception's {@code toString()}. The servlet's
     * {@code FailedLoginException} branch is therefore unreachable through
     * the EPS database source, and the user is shown the fully-qualified
     * name of the exception that rejected them.
     */
    @Test
    public void wrongExternalPasswordIsReportedAsAnAuthorisationProblem() throws Exception {
        User user = createSyncUser("wrong_external", "externalPassword");
        stubErrorSession();
        stubLoginDispatcher();
        postParameters(
                SecurityUtils.USER_ID_PARAMETER, user.getId(),
                SyncPasswords.INTERNAL_PASSWORD_PARAMETER, "alsoWrongInternally",
                SyncPasswords.EXTERNAL_PASSWORD_PARAMETER, "wrongExternalPassword");

        new SyncPasswords().doPost(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "There was a problem authorising your details\n("
                        + "javax.security.auth.login.FailedLoginException: "
                        + "The details specified were not correct).");
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
        assertNoSuccessSessionState();
        assertPasswordUntouched(user, "externalPassword");
    }

    /**
     * The internal EPS password is checked after the external one but before
     * the access key is decrypted, so a wrong internal password is reported
     * as bad credentials rather than as an authorisation/decryption problem.
     * The stored access key must therefore still open with the original
     * password.
     */
    @Test
    public void wrongInternalPasswordIsRejectedBeforeAccessKeyDecryption() throws Exception {
        User user = createSyncUser("wrong_internal", "externalPassword");
        stubErrorSession();
        stubLoginDispatcher();
        postParameters(
                SecurityUtils.USER_ID_PARAMETER, user.getId(),
                SyncPasswords.INTERNAL_PASSWORD_PARAMETER, "wrongInternalPassword",
                SyncPasswords.EXTERNAL_PASSWORD_PARAMETER, "externalPassword");

        new SyncPasswords().doPost(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "The details you entered are incorrect");
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
        assertNoSuccessSessionState();
        assertPasswordUntouched(user, "externalPassword");
    }

    /**
     * The servlet's own {@code FailedLoginException} branch, driven by
     * standing in for an authentication source that rejects the credentials
     * with that exact exception (the EPS database source cannot produce one —
     * see {@link #wrongExternalPasswordIsReportedAsAnAuthorisationProblem()}).
     */
    @Test
    public void failedLoginExceptionFromTheAuthenticationSourceIsReportedAsBadCredentials() throws Exception {
        User user = createSyncUser("failed_login", "originalPassword");
        UserDAO rejectingDao = mock(UserDAO.class);
        when(rejectingDao.getById(user.getId())).thenReturn(user);
        doThrow(new FailedLoginException("The details specified were not correct"))
                .when(rejectingDao).authenticateUser(any(User.class), anyString());

        stubErrorSession();
        stubLoginDispatcher();
        postParameters(
                SecurityUtils.USER_ID_PARAMETER, user.getId(),
                SyncPasswords.INTERNAL_PASSWORD_PARAMETER, "originalPassword",
                SyncPasswords.EXTERNAL_PASSWORD_PARAMETER, "newExternalPassword");

        try (MockedStatic<UserDAO> mockedDao = mockStatic(UserDAO.class)) {
            mockedDao.when(UserDAO::getInstance).thenReturn(rejectingDao);

            new SyncPasswords().doPost(request, response);
        }

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "The details you entered are incorrect");
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
        assertNoSuccessSessionState();
        assertPasswordUntouched(user, "originalPassword");
    }

    //------------------------
    // Happy path.
    //------------------------

    /**
     * The full synchronisation, with the external credential check stood in
     * for (see the class javadoc): the internal password opens the access
     * key, the password is rewritten to the external one, the session is
     * populated as a logged-in normal user and the user is sent to the
     * welcome page.
     */
    @Test
    public void successfulSynchronisationUpdatesPasswordStoresSessionAndRedirects() throws Exception {
        User user = createSyncUser("syncing_user", "internalPassword");

        // The external source has accepted the credentials; the password
        // write itself still goes to the real database.
        UserDAO realDao = UserDAO.getInstance();
        UserDAO externallyAuthenticatedDao = mock(UserDAO.class);
        when(externallyAuthenticatedDao.getById(user.getId())).thenReturn(user);
        doAnswer(invocation -> {
            realDao.updatePassword(user, invocation.getArgument(1, String.class));
            return null;
        }).when(externallyAuthenticatedDao).updatePassword(any(User.class), anyString());

        when(request.getSession()).thenReturn(session);
        postParameters(
                SecurityUtils.USER_ID_PARAMETER, user.getId(),
                SyncPasswords.INTERNAL_PASSWORD_PARAMETER, "internalPassword",
                SyncPasswords.EXTERNAL_PASSWORD_PARAMETER, "newExternalPassword");

        try (MockedStatic<UserDAO> mockedDao = mockStatic(UserDAO.class)) {
            mockedDao.when(UserDAO::getInstance).thenReturn(externallyAuthenticatedDao);

            new SyncPasswords().doPost(request, response);
        }

        verify(response).sendRedirect(NEXT_PAGE_REDIRECT);
        verify(request, never()).getRequestDispatcher(anyString());
        verify(session, never()).setAttribute(eq(BaseServlet.ERROR_ATTRIBUTE), any());

        // The password really was rewritten, and the access key re-encrypted
        // with the new password: only the new password can open it now.
        User reloaded = UserDAO.getInstance().getById(user.getId());
        assertTrue(reloaded.checkPassword("newExternalPassword"),
                "The EPS password must be the externally-authenticated one");
        assertFalse(reloaded.checkPassword("internalPassword"),
                "The old EPS password must no longer work");
        assertDoesNotThrow(() -> reloaded.decryptAccessKey("newExternalPassword"),
                "The access key must be re-encrypted with the new password");

        // Session state for a normal (non-admin, non-sub-admin) user.
        verify(session).setAttribute(AuthenticationFilter.USER_TYPE_PARAMETER,
                AuthenticationFilter.NORMAL_USER);
        verify(session).removeAttribute(AuthenticationFilter.USER_IS_ADMIN);
        verify(session).removeAttribute(AuthenticationFilter.USER_IS_SUBADMIN);
        verify(session).setAttribute(AuthenticationFilter.USER_NAME_PARAMETER,
                "Sync User syncing_user");
        verify(session).setAttribute(SecurityUtils.USER_ID_PARAMETER, user.getId());

        ArgumentCaptor<Object> accessKey = ArgumentCaptor.forClass(Object.class);
        verify(session).setAttribute(eq(AuthenticationFilter.ACCESS_KEY_PARAMETER),
                accessKey.capture());
        assertInstanceOf(SecretKey.class, accessKey.getValue(),
                "The decrypted access key must be stored in the session");
        assertArrayEquals(reloaded.getAccessKey().getEncoded(),
                ((SecretKey) accessKey.getValue()).getEncoded(),
                "The session must hold the same access key the database now "
                        + "seals with the new password");

        ArgumentCaptor<Object> userObject = ArgumentCaptor.forClass(Object.class);
        verify(session).setAttribute(
                eq(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE),
                userObject.capture());
        assertInstanceOf(User.class, userObject.getValue());
        assertEquals(user.getId(), ((User) userObject.getValue()).getId());

        ArgumentCaptor<Object> csrfToken = ArgumentCaptor.forClass(Object.class);
        verify(session).setAttribute(eq(CSRF_TOKEN_ATTRIBUTE), csrfToken.capture());
        assertInstanceOf(String.class, csrfToken.getValue(),
                "A CSRF token must be issued with the new session");
        assertFalse(((String) csrfToken.getValue()).isEmpty(),
                "The issued CSRF token must not be empty");

        // The session timeout is configured in minutes and stored in seconds.
        int configuredMinutes = Integer.parseInt(
                ConfigurationDAO.getValue(ConfigurationOption.SESSION_TIMEOUT));
        verify(session).setMaxInactiveInterval(configuredMinutes * DateFormatter.SECONDS_IN_MINUTE);
    }

    //------------------------
    // Failure injection during decryption and update.
    //------------------------

    /**
     * A user whose stored password hash does not match the password its
     * access key was encrypted with — an inconsistent row that only the
     * decryption step can detect — must be forwarded to the login page with
     * the authorisation error, and must not be left with a half-written
     * session or password.
     */
    @Test
    public void accessKeyDecryptionFailureForwardsToLoginWithoutSuccessSessionState() throws Exception {
        User user = createSyncUser("decrypt_failure", "accessKeyPassword");

        // Persist a password hash for a different password while leaving the
        // access key encrypted with the original one. UserDAO.update()
        // rewrites user_pass_b but not akey, so production DAO code alone
        // produces the inconsistent row.
        user.setLoginPassword("storedPassword");
        UserDAO.getInstance().update(user);

        stubErrorSession();
        stubLoginDispatcher();
        postParameters(
                SecurityUtils.USER_ID_PARAMETER, user.getId(),
                SyncPasswords.INTERNAL_PASSWORD_PARAMETER, "storedPassword",
                SyncPasswords.EXTERNAL_PASSWORD_PARAMETER, "storedPassword");

        new SyncPasswords().doPost(request, response);

        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
        assertNoSuccessSessionState();

        ArgumentCaptor<Object> error = ArgumentCaptor.forClass(Object.class);
        verify(session).setAttribute(eq(BaseServlet.ERROR_ATTRIBUTE), error.capture());
        String message = (String) error.getValue();
        assertTrue(message.startsWith("There was a problem authorising your details\n(")
                        && message.endsWith(")."),
                "The decryption failure must be reported as an authorisation problem, got: "
                        + message);

        // Nothing was written: the stored password is still the mismatched
        // one and the access key is still sealed with the old password.
        User reloaded = UserDAO.getInstance().getById(user.getId());
        assertTrue(reloaded.checkPassword("storedPassword"));
        assertFalse(reloaded.checkPassword("accessKeyPassword"));
        assertThrows(GeneralSecurityException.class,
                () -> reloaded.decryptAccessKey("storedPassword"),
                "The access key must still be encrypted with the original password");
    }

    /**
     * A database failure while the new password is being written must be
     * reported as a synchronisation problem, forwarded to the login page and
     * leave no session state behind.
     */
    @Test
    public void sqlExceptionDuringPasswordUpdateForwardsToLoginWithoutSuccessSessionState() throws Exception {
        User user = createSyncUser("sql_failure", "originalPassword");
        SQLException sqlException = new SQLException("Simulated database failure");

        UserDAO failingDao = mock(UserDAO.class);
        when(failingDao.getById(user.getId())).thenReturn(user);
        doThrow(sqlException).when(failingDao).updatePassword(any(User.class), anyString());

        stubErrorSession();
        stubLoginDispatcher();
        postParameters(
                SecurityUtils.USER_ID_PARAMETER, user.getId(),
                SyncPasswords.INTERNAL_PASSWORD_PARAMETER, "originalPassword",
                SyncPasswords.EXTERNAL_PASSWORD_PARAMETER, "newExternalPassword");

        try (MockedStatic<UserDAO> mockedDao = mockStatic(UserDAO.class)) {
            mockedDao.when(UserDAO::getInstance).thenReturn(failingDao);

            new SyncPasswords().doPost(request, response);
        }

        ArgumentCaptor<Object> error = ArgumentCaptor.forClass(Object.class);
        verify(session).setAttribute(eq(BaseServlet.ERROR_ATTRIBUTE), error.capture());
        assertEquals("There was a problem synchronizing your password\n"
                + "(Simulated database failure).", error.getValue());
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
        assertNoSuccessSessionState();
        assertPasswordUntouched(user, "originalPassword");
    }

    //------------------------
    // Servlet metadata.
    //------------------------

    @Test
    public void getServletInfoDescribesTheServlet() {
        assertEquals("Handle synchronizing a users EPS and login source password",
                new SyncPasswords().getServletInfo());
    }

    /**
     * Characterisation: the generic message contains the production typo
     * "The was a problem..." — {@code doPost()} never surfaces it (it only
     * uses the three specific messages), but it is part of the servlet's
     * contract and is pinned here so a fix has to be deliberate.
     */
    @Test
    public void getGenericErrorMessageIsPinnedVerbatim() {
        SyncPasswords servlet = new SyncPasswords();
        assertEquals("The was a problem attempting to synchronize your passwords.",
                servlet.getGenericErrorMessage());
        assertEquals(ERROR_PAGE, servlet.getErrorPage());
    }

    //------------------------
    // Helpers.
    //------------------------

    /**
     * Post the given request parameters. Stubbing {@code getParameter} one
     * argument at a time trips Mockito's strict stubbing whenever the servlet
     * reads a parameter that was deliberately left out, so the whole
     * parameter map is answered from a single stub.
     */
    private void postParameters(final String... keyValues) {
        Map<String, String> parameters = new HashMap<>();
        for (int i = 0; i < keyValues.length; i += 2) {
            parameters.put(keyValues[i], keyValues[i + 1]);
        }
        when(request.getParameter(anyString())).thenAnswer(invocation
                -> parameters.get(invocation.getArgument(0)));
    }

    /**
     * The servlet stores the error in the session obtained with
     * {@code getSession(true)}, so error paths need that stubbed.
     */
    private void stubErrorSession() {
        when(request.getSession(true)).thenReturn(session);
    }

    private void stubLoginDispatcher() {
        when(request.getRequestDispatcher(ERROR_PAGE)).thenReturn(dispatcher);
    }

    /**
     * No test that ends in an error may leave logged-in state behind: the
     * user object, the access key, the identity attributes, the CSRF token
     * and the session timeout are all only written on the success path.
     */
    private void assertNoSuccessSessionState() {
        verify(session, never()).setAttribute(
                eq(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE), any());
        verify(session, never()).setAttribute(
                eq(AuthenticationFilter.USER_TYPE_PARAMETER), any());
        verify(session, never()).setAttribute(
                eq(AuthenticationFilter.USER_NAME_PARAMETER), any());
        verify(session, never()).setAttribute(
                eq(AuthenticationFilter.ACCESS_KEY_PARAMETER), any());
        verify(session, never()).setAttribute(
                eq(SecurityUtils.USER_ID_PARAMETER), any());
        verify(session, never()).setAttribute(eq(CSRF_TOKEN_ATTRIBUTE), any());
        verify(session, never()).removeAttribute(anyString());
        verify(session, never()).setMaxInactiveInterval(anyInt());
    }

    /**
     * Re-read the user from the database and prove the synchronisation did
     * not happen: the stored password hash and the sealed access key must
     * both still belong to the original password.
     */
    private static void assertPasswordUntouched(final User user, final String password)
            throws Exception {
        User reloaded = UserDAO.getInstance().getById(user.getId());
        assertTrue(reloaded.checkPassword(password),
                "The EPS password must not have changed");
        assertDoesNotThrow(() -> reloaded.decryptAccessKey(password),
                "The access key must not have been re-encrypted");
    }

    /**
     * Build a real EPS user through the production DAO write path. The user
     * is left without an explicit authentication source, so it resolves to
     * the EPS database source whose JAAS module checks the stored password —
     * the credential check the servlet performs before synchronising.
     */
    private static User createSyncUser(final String userName, final String password)
            throws Exception {
        User created = new User(userName, password, "Sync User " + userName,
                userName + "@example.com");
        UserDAO.getInstance().write(created, getDecryptedAdminGroup(), password);
        return created;
    }

    /**
     * The admin group with its access key decrypted, via the seeded admin
     * user (whose password is "admin"); {@code UserDAO.write} needs it to
     * seal the new user's access key for admin access.
     */
    private static Group getDecryptedAdminGroup()
            throws SQLException, GeneralSecurityException {
        User admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");
        return GroupDAO.getInstance().getAdminGroup(admin);
    }
}