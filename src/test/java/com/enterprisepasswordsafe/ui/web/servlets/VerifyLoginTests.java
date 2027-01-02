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

import com.enterprisepasswordsafe.database.AuthenticationSource;
import com.enterprisepasswordsafe.database.AuthenticationSourceDAO;
import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.ConfigurationOption;
import com.enterprisepasswordsafe.database.GroupDAO;
import com.enterprisepasswordsafe.database.IPZone;
import com.enterprisepasswordsafe.database.IPZoneDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.database.UserIPZoneRestriction;
import com.enterprisepasswordsafe.database.UserIPZoneRestrictionDAO;
import com.enterprisepasswordsafe.database.exceptions.DatabaseUnavailableException;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.jaas.EPSJAASConfiguration;
import com.enterprisepasswordsafe.engine.users.UserClassifier;
import com.enterprisepasswordsafe.ui.web.servletfilter.AuthenticationFilter;
import com.enterprisepasswordsafe.ui.web.utils.SecurityUtils;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.RequestDispatcher;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import java.security.GeneralSecurityException;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link VerifyLogin} — the login endpoint itself. The happy and
 * failure paths run against the real embedded Derby database and the real
 * JAAS seam: {@code UserDAO.authenticateUser} builds an
 * {@link EPSJAASConfiguration} from the user's authentication source and
 * delegates to a {@code LoginContext}, so local authentication exercises
 * the production {@code DatabaseLoginModule} password-hash check, and an
 * external authentication source with no configured URL makes the LDAP
 * login module fail immediately (a null provider URL is rejected by the
 * JNDI environment Hashtable) without any directory server being needed.
 * Audit entries, failed-login counters and IP-zone restrictions are all
 * asserted on the rows actually stored.
 *
 * <p>Characterisations of actual (if imperfect) behaviour, pinned so any
 * change is deliberate:
 * <ul>
 * <li>The login flow looks up disabled users only for its audit branch;
 * disabled and unknown users receive the same generic login error.</li>
 * <li>A failed external authentication increments the failed-login counter
 * <em>before</em> the servlet diverts a locally-matching password to
 * /passwordsync.jsp: the increment happens inside
 * {@code UserDAO.authenticateUser}'s LoginException handling, which does
 * not know about the password-sync path.</li>
 * <li>The seeded "admin" user carries the reserved master-admin ID ("0"),
 * so the master-admin exemption in {@code UserDAO.authenticateUser}
 * applies to the default administrator.</li>
 * <li>{@code VerifyLogin.getServletInfo()} returns "Servlet to delete a
 * group from the system" — a copy-and-paste leftover from another servlet.</li>
 * <li>The servlet verifies nothing itself once
 * {@code UserDAO.authenticateUser} has returned: that call is what proves the
 * submitted password and counts a failed attempt. It used to be followed by an
 * unreachable {@code checkPassword} guard, which issue #444 removed;
 * {@code aLocalLoginVerifiesTheSubmittedCredentialExactlyOnce} is what stops it
 * coming back.</li>
 * </ul>
 */
@ExtendWith(MockitoExtension.class)
public class VerifyLoginTests {

    private static final String GENERIC_LOGIN_ERROR = "There was a problem authorising your details";
    private static final String LOGIN_PAGE = "/Login";
    private static final String PASSWORD_SYNC_PAGE = "/passwordsync.jsp";
    private static final String REMOTE_HOST = "testhost";
    private static final String REMOTE_ADDRESS = "127.0.0.1";

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;
    @Mock
    RequestDispatcher dispatcher;

    private final VerifyLogin servlet = new VerifyLogin();

    /** The seeded admin user, used to create the test users. */
    private static User adminUser;

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();

        adminUser = UserDAO.getInstance().getByName("admin");
        adminUser.decryptAccessKey("admin");
    }

    @BeforeEach
    void serveRequestStubs() {
        // Lenient: not every path reads every one of these (e.g. the
        // missing-parameter rejection never looks up a remote address).
        lenient().when(request.getSession()).thenReturn(session);
        lenient().when(request.getSession(true)).thenReturn(session);
        lenient().when(request.getContextPath()).thenReturn("");
        lenient().when(request.getRemoteHost()).thenReturn(REMOTE_HOST);
        lenient().when(request.getRemoteAddr()).thenReturn(REMOTE_ADDRESS);
    }

    //------------------------
    // 1. Missing credentials, and clearing of stale authentication state.
    //------------------------

    @Test
    public void missingUsernameAndPasswordIsRejectedAndPriorAuthenticationAttributesAreCleared()
            throws Exception {
        // Both parameters absent: the servlet must clear the previous
        // authentication state before it validates the request, so a
        // half-finished login can never leave admin flags or an access key
        // in the session.
        when(request.getParameter("username")).thenReturn(null);
        when(request.getParameter("password")).thenReturn(null);

        ServletException ex = assertThrows(ServletException.class,
                () -> servlet.doPost(request, response));

        assertEquals("Please enter your username and password.", ex.getMessage());
        verify(session).removeAttribute(AuthenticationFilter.USER_IS_ADMIN);
        verify(session).removeAttribute(AuthenticationFilter.USER_IS_SUBADMIN);
        verify(session).removeAttribute(AuthenticationFilter.ACCESS_KEY_PARAMETER);
        verify(session).removeAttribute(AuthenticationFilter.USER_NAME_PARAMETER);
        verify(session).removeAttribute(SecurityUtils.USER_ID_PARAMETER);
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void missingPasswordIsRejectedAndPriorAuthenticationAttributesAreCleared()
            throws Exception {
        when(request.getParameter("username")).thenReturn("someuser");
        when(request.getParameter("password")).thenReturn(null);

        ServletException ex = assertThrows(ServletException.class,
                () -> servlet.doPost(request, response));

        assertEquals("Please enter your username and password.", ex.getMessage());
        verify(session).removeAttribute(AuthenticationFilter.USER_IS_ADMIN);
        verify(session).removeAttribute(AuthenticationFilter.USER_IS_SUBADMIN);
        verify(session).removeAttribute(AuthenticationFilter.ACCESS_KEY_PARAMETER);
        verify(session).removeAttribute(AuthenticationFilter.USER_NAME_PARAMETER);
        verify(session).removeAttribute(SecurityUtils.USER_ID_PARAMETER);
        verify(response, never()).sendRedirect(anyString());
    }

    //------------------------
    // 2. Unknown and disabled users.
    //------------------------

    @Test
    public void unknownUserIsAuditedAndRedirectedToLoginWithTheGenericError() throws Exception {
        when(request.getParameter("username")).thenReturn("ghostuser");
        when(request.getParameter("password")).thenReturn("doesnotmatter");

        servlet.doPost(request, response);

        verify(response).sendRedirect(LOGIN_PAGE);
        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE, GENERIC_LOGIN_ERROR);

        List<String> events = auditEventsLike("%non-existent user (ghostuser)%");
        assertEquals(1, events.size(), "Exactly one non-existent-user audit entry expected");
        assertEquals("An attempt was made to log in as a non-existent user (ghostuser) from "
                + REMOTE_HOST + ". ", events.get(0));
    }

    /**
     * A disabled account must reach the servlet's disabled-user audit
     * branch. The lookup includes disabled rows only for this login flow;
     * the response remains the same generic error used for an unknown user.
     */
    @Test
    public void disabledUserIsAuditedAsDisabledAndRedirectedToLoginWithGenericError() throws Exception {
        User disabledUser = UserDAO.getInstance().createUser(adminUser,
                "disableduser", "Disabled User", "disabledpass", "disabled@example.com");
        disabledUser.setEnabled(false);
        UserDAO.getInstance().update(disabledUser);

        when(request.getParameter("username")).thenReturn("disableduser");
        when(request.getParameter("password")).thenReturn("disabledpass");

        servlet.doPost(request, response);

        verify(response).sendRedirect(LOGIN_PAGE);
        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE, GENERIC_LOGIN_ERROR);

        List<String> events = auditEventsLike("%disabled user (disableduser)%");
        assertEquals(1, events.size(), "Exactly one disabled-user audit entry expected");
        assertEquals("An attempt was made to log in as a disabled user (disableduser) from "
                + REMOTE_HOST + ". ", events.get(0));
        assertEquals(0, auditEventsLike("%non-existent user (disableduser)%").size(),
                "A disabled account must not be misreported as non-existent in the audit log");
    }

    //------------------------
    // 3. Successful local authentication.
    //------------------------

    @Test
    public void successfulLocalLoginDecryptsTheAccessKeyResetsFailedLoginsAndRedirectsToTheEncodedWelcome()
            throws Exception {
        User user = UserDAO.getInstance().createUser(adminUser,
                "successuser", "Success User", "successpass", "success@example.com");
        // A previous failed attempt must not survive a successful login.
        UserDAO.getInstance().setFailedLogins(user, 2);
        assertEquals(2, UserDAO.getInstance().getFailedLoginAttempts(user));

        when(request.getParameter("username")).thenReturn("successuser");
        when(request.getParameter("password")).thenReturn("successpass");
        when(response.encodeRedirectURL(anyString()))
                .thenAnswer(invocation -> "encoded:" + invocation.getArgument(0, String.class));

        servlet.doPost(request, response);

        // The Welcome redirect goes through the response's URL encoder.
        verify(response).encodeRedirectURL("/system/Welcome");
        verify(response).sendRedirect("encoded:/system/Welcome");

        // The failed-login counter is reset to zero.
        assertEquals(0, UserDAO.getInstance().getFailedLoginAttempts(user));

        // The session carries the (now decrypted) access key, the user
        // identity and the timeout configuration.
        ArgumentCaptor<Object> accessKeyCaptor = ArgumentCaptor.forClass(Object.class);
        verify(session).setAttribute(eq(AuthenticationFilter.ACCESS_KEY_PARAMETER), accessKeyCaptor.capture());
        assertNotNull(accessKeyCaptor.getValue(),
                "decryptAccessKey must have run before the access key is stored in the session");

        verify(session).setAttribute(AuthenticationFilter.USER_TYPE_PARAMETER, AuthenticationFilter.NORMAL_USER);
        verify(session).setAttribute(AuthenticationFilter.USER_NAME_PARAMETER, "Success User");
        verify(session).setAttribute(SecurityUtils.USER_ID_PARAMETER, user.getId());

        ArgumentCaptor<Object> userObjectCaptor = ArgumentCaptor.forClass(Object.class);
        verify(session).setAttribute(eq(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE),
                userObjectCaptor.capture());
        User sessionUser = assertInstanceOf(User.class, userObjectCaptor.getValue());
        assertEquals(user.getId(), sessionUser.getId());
        assertNotNull(sessionUser.getAccessKey());

        ArgumentCaptor<Object> csrfCaptor = ArgumentCaptor.forClass(Object.class);
        verify(session).setAttribute(eq("csrfToken"), csrfCaptor.capture());
        assertNotNull(csrfCaptor.getValue());

        // SESSION_TIMEOUT defaults to 30 minutes.
        verify(session).setMaxInactiveInterval(30 * 60);
    }

    /**
     * A login verifies the credential it was given, but once: what
     * {@code UserDAO.authenticateUser} verified is what the session is issued
     * on. A second verification can only agree with the first, and a credential
     * is a deliberately expensive thing to derive — issue #433 put a ~0.5s
     * PBKDF2 where the MD5 that made a second one harmless used to be.
     *
     * <p>The verification is counted on the user the login flow reads, which is
     * why both lookups hand out the same watched instance: the JAAS module's
     * check and any the servlet adds land on it alike.</p>
     */
    @Test
    public void aLocalLoginVerifiesTheSubmittedCredentialExactlyOnce()
            throws Exception {
        UserDAO.getInstance().createUser(adminUser,
                "onceuser", "Once User", "oncepass", "once@example.com");

        User watchedUser = Mockito.spy(UserDAO.getInstance().getByNameIncludingDisabled("onceuser"));
        UserDAO watchedDao = Mockito.spy(UserDAO.getInstance());
        Mockito.doReturn(watchedUser).when(watchedDao).getByNameIncludingDisabled("onceuser");
        Mockito.doReturn(watchedUser).when(watchedDao).getByName("onceuser");

        when(request.getParameter("username")).thenReturn("onceuser");
        when(request.getParameter("password")).thenReturn("oncepass");
        when(response.encodeRedirectURL(anyString())).thenReturn("/system/Welcome");

        try (MockedStatic<UserDAO> userDao = mockStatic(UserDAO.class, CALLS_REAL_METHODS)) {
            userDao.when(UserDAO::getInstance).thenReturn(watchedDao);
            servlet.doPost(request, response);
        }

        verify(response).sendRedirect("/system/Welcome");
        verify(watchedUser, times(1)).checkPassword(any(String.class));
    }

    //------------------------
    // 4. External authentication sources and failed local logins.
    //------------------------

    /**
     * An external (LDAP) authentication source with no configured URL fails
     * its bind immediately, and because the locally stored password matches
     * the submitted one the servlet forwards to the password-sync page
     * instead of rejecting the login.
     */
    @Test
    public void externalAuthenticationWithMatchingLocalPasswordForwardsToPasswordSync() throws Exception {
        AuthenticationSource externalSource = new AuthenticationSource(
                "External Directory", EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION,
                new HashMap<>());
        AuthenticationSourceDAO.getInstance().store(externalSource);

        User user = UserDAO.getInstance().createUser(adminUser,
                "extuser", "External User", "extpass", "ext@example.com");
        user.setAuthSource(externalSource.getSourceId());
        UserDAO.getInstance().update(user);

        when(request.getParameter("username")).thenReturn("extuser");
        when(request.getParameter("password")).thenReturn("extpass");
        when(request.getRequestDispatcher(PASSWORD_SYNC_PAGE)).thenReturn(dispatcher);

        servlet.doPost(request, response);

        // Forward (not redirect) so the userId attribute set for the sync
        // page survives into it.
        verify(request).getRequestDispatcher(PASSWORD_SYNC_PAGE);
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
        verify(request).setAttribute(SecurityUtils.USER_ID_PARAMETER, user.getId());

        // Characterisation: UserDAO.authenticateUser counts the external
        // JAAS failure against the user before the servlet can divert it to
        // the password-sync page, so the counter is already 1 here.
        assertEquals(1, UserDAO.getInstance().getFailedLoginAttempts(user));
    }

    @Test
    public void failedLocalLoginIncrementsTheFailedLoginCountAndRedirectsToLogin() throws Exception {
        User user = UserDAO.getInstance().createUser(adminUser,
                "failuser", "Fail User", "failpass", "fail@example.com");
        assertEquals(0, UserDAO.getInstance().getFailedLoginAttempts(user));

        when(request.getParameter("username")).thenReturn("failuser");
        when(request.getParameter("password")).thenReturn("wrongpassword");

        servlet.doPost(request, response);

        verify(response).sendRedirect(LOGIN_PAGE);
        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE, GENERIC_LOGIN_ERROR);
        assertEquals(1, UserDAO.getInstance().getFailedLoginAttempts(user),
                "A failed local login must increment the failed-login counter");

        List<String> events = auditEventsLike("%the user failuser%");
        assertEquals(1, events.size(), "Exactly one failed-login audit entry expected");
        // DatabaseLoginModule now preserves its FailedLoginException instead
        // of re-wrapping it into a plain LoginException (issue #388), so the
        // audit carries the exception's own message without the class name.
        assertEquals("An attempt to log in as the user failuser from " + REMOTE_HOST
                + " failed (The details specified were not correct). ",
                events.get(0));
    }

    /**
     * The seeded administrator carries the reserved master-admin ID ("0"),
     * so a failed login for that account must not increment its counter.
     */
    @Test
    public void failedMasterAdminLoginDoesNotIncrementTheFailedLoginCount() throws Exception {
        User masterAdmin = UserDAO.getInstance().getById(UserClassifier.ADMIN_USER_ID);
        assertEquals(adminUser.getId(), masterAdmin.getId(),
                "The seeded admin must be the master admin");
        UserDAO.getInstance().setFailedLogins(masterAdmin, 0);

        when(request.getParameter("username")).thenReturn("admin");
        when(request.getParameter("password")).thenReturn("wrongpassword");

        servlet.doPost(request, response);

        verify(response).sendRedirect(LOGIN_PAGE);
        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE, GENERIC_LOGIN_ERROR);
        assertEquals(1, auditEventsLike("%the user admin%").size());
        assertEquals(0, UserDAO.getInstance().getFailedLoginAttempts(masterAdmin),
                "Failed logins must not be counted for the seeded master admin");
    }

    //------------------------
    // 5. IP-zone restrictions and the default-deny configuration.
    //------------------------

    @Test
    public void denyIpZoneRuleRefusesTheLoginWithARedirectAndAuditsTheRefusedAddress() throws Exception {
        createZoneRestrictedUser("denyuser", "denypass", UserIPZoneRestriction.DENY_INT,
                "deny-zone", "127000000001", "127000000255");

        when(request.getParameter("username")).thenReturn("denyuser");
        when(request.getParameter("password")).thenReturn("denypass");

        servlet.doPost(request, response);

        // A policy refusal is not a server error: it used to throw
        // ServletException, which answered HTTP 500 with a stack trace while
        // the default-deny branch two lines below it redirected.
        verify(response).sendRedirect(LOGIN_PAGE);
        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "You can not log in from the system you are using.");
        verify(dispatcher, never()).forward(request, response);

        // Correct credentials from a forbidden address are the event the audit
        // log most needs, and it has to name the address the rule matched on —
        // getRemoteAddr — rather than the reverse-DNS name used elsewhere.
        List<String> events = auditEventsLike("%denyuser from the restricted address " + REMOTE_ADDRESS + "%");
        assertEquals(1, events.size(), "Exactly one refused-login audit entry expected");
    }

    /**
     * A network zone is an access control, and {@code X-Forwarded-For} is a
     * string any client can put in a request. The rule is applied to the peer
     * address of the connection and EPS reads no forwarding header at all:
     * deciding which hop may name a client is a deployment decision about who is
     * trusted, which is why it belongs to the container (Tomcat's
     * {@code RemoteIpValve} and its {@code internalProxies}) and not to a
     * {@code getHeader} call that cannot tell a proxy from a forgery.
     *
     * <p>The header here names an address the user is refused from, the socket
     * peer is one they are allowed from. Believing the header would redirect this
     * login to the login page; ignoring it is what the deployment documentation
     * promises.</p>
     */
    @Test
    public void aForwardedForHeaderNamingADeniedAddressDoesNotDecideTheRule()
            throws Exception {
        createZoneRestrictedUser("forwardedforuser", "forwardedpass", UserIPZoneRestriction.DENY_INT,
                "forwarded-zone", "192168001001", "192168001255");

        when(request.getParameter("username")).thenReturn("forwardedforuser");
        when(request.getParameter("password")).thenReturn("forwardedpass");
        when(response.encodeRedirectURL(anyString()))
                .thenAnswer(invocation -> invocation.getArgument(0, String.class));
        // Lenient because the point of the test is that nothing asks for it.
        lenient().when(request.getHeader("X-Forwarded-For")).thenReturn("192.168.1.10");

        servlet.doPost(request, response);

        verify(response).sendRedirect("/system/Welcome");
        verify(request, never()).getHeader("X-Forwarded-For");
        assertEquals(0, auditEventsLike("%forwardedforuser from the restricted address%").size(),
                "A permitted login must not be refused, or audited as refused, for a header it sent");
    }

    @Test
    public void allowIpZoneRuleLetsTheLoginProceedToTheWelcomePage() throws Exception {
        User user = createZoneRestrictedUser("allowuser", "allowpass", UserIPZoneRestriction.ALLOW_INT,
                "allow-zone", "127000000001", "127000000255");
        when(response.encodeRedirectURL(anyString()))
                .thenAnswer(invocation -> invocation.getArgument(0, String.class));

        when(request.getParameter("username")).thenReturn("allowuser");
        when(request.getParameter("password")).thenReturn("allowpass");

        servlet.doPost(request, response);

        verify(response).sendRedirect("/system/Welcome");
        assertEquals(0, UserDAO.getInstance().getFailedLoginAttempts(user));
    }

    @Test
    public void defaultDenyLoginAccessPreventsLoginAndRedirectsToLogin() throws Exception {
        // A user with no zone restrictions at all falls through to the
        // default login access configuration.
        User user = UserDAO.getInstance().createUser(adminUser,
                "defaultdenyuser", "Default Deny User", "defaultdeny", "defaultdeny@example.com");
        ConfigurationDAO.getInstance().set(ConfigurationOption.DEFAULT_LOGIN_ACCESS,
                UserIPZoneRestriction.DENY_STRING);
        try {
            when(request.getParameter("username")).thenReturn("defaultdenyuser");
            when(request.getParameter("password")).thenReturn("defaultdeny");

            servlet.doPost(request, response);

            verify(response).sendRedirect(LOGIN_PAGE);
            verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                    "You can not log in from the system you are using.");
        } finally {
            ConfigurationDAO.getInstance().delete(ConfigurationOption.DEFAULT_LOGIN_ACCESS);
        }
    }

    //------------------------
    // 6. Database failures and the GET entry point.
    //------------------------

    @Test
    public void databaseUnavailableRedirectsToVerifyJdbcConfiguration() throws Exception {
        when(request.getParameter("username")).thenReturn("someuser");
        when(request.getParameter("password")).thenReturn("somepassword");

        UserDAO brokenDao = mock(UserDAO.class);
        try (MockedStatic<UserDAO> userDaoStatic = mockStatic(UserDAO.class)) {
            userDaoStatic.when(UserDAO::getInstance).thenReturn(brokenDao);
            when(brokenDao.getByNameIncludingDisabled(anyString())).thenThrow(
                    new DatabaseUnavailableException(new SQLException("pool down")));

            servlet.doPost(request, response);
        }

        verify(response).sendRedirect("/VerifyJDBCConfiguration");
        verify(session, never()).setAttribute(eq(BaseServlet.ERROR_ATTRIBUTE), anyString());
    }

    @Test
    public void sqlFailureBecomesAServletException() throws Exception {
        when(request.getParameter("username")).thenReturn("someuser");
        when(request.getParameter("password")).thenReturn("somepassword");

        SQLException dbFailure = new SQLException("boom");
        UserDAO brokenDao = mock(UserDAO.class);
        try (MockedStatic<UserDAO> userDaoStatic = mockStatic(UserDAO.class)) {
            userDaoStatic.when(UserDAO::getInstance).thenReturn(brokenDao);
            when(brokenDao.getByNameIncludingDisabled(anyString())).thenThrow(dbFailure);

            ServletException ex = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("An error occurred trying to log you in. ", ex.getMessage());
            assertSame(dbFailure, ex.getCause());
        }
    }

    @Test
    public void securityFailureBecomesAServletException() throws Exception {
        User user = UserDAO.getInstance().createUser(adminUser,
                "gseuser", "Gse User", "gsepass", "gse@example.com");

        when(request.getParameter("username")).thenReturn("gseuser");
        when(request.getParameter("password")).thenReturn("gsepass");

        GeneralSecurityException cryptoFailure = new GeneralSecurityException("crypto broke");
        UserDAO brokenDao = mock(UserDAO.class);
        try (MockedStatic<UserDAO> userDaoStatic = mockStatic(UserDAO.class)) {
            userDaoStatic.when(UserDAO::getInstance).thenReturn(brokenDao);
            when(brokenDao.getByNameIncludingDisabled("gseuser")).thenReturn(user);
            doThrow(cryptoFailure).when(brokenDao).authenticateUser(user, "gsepass");

            ServletException ex = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("An error occurred trying to log you in. ", ex.getMessage());
            assertSame(cryptoFailure, ex.getCause());
        }
    }

    @Test
    public void getRedirectsToTheContextRoot() throws Exception {
        when(request.getContextPath()).thenReturn("/eps");

        servlet.doGet(request, response);

        verify(response).sendRedirect("/eps");
    }

    /**
     * The servlet info string must describe this servlet (it verifies the
     * submitted login credentials), not a copy-and-paste leftover from some
     * other servlet.
     */
    @Test
    public void getServletInfoDescribesLoginVerification() {
        assertEquals("Verifies the user's login credentials", servlet.getServletInfo());
    }

    //------------------------
    // Fixtures and helpers.
    //------------------------

    private User createZoneRestrictedUser(final String username, final String password,
                                          final int rule, final String zoneName,
                                          final String firstIp, final String lastIp)
            throws Exception {
        User user = UserDAO.getInstance().createUser(adminUser,
                username, username + " Full", password, username + "@example.com");

        IPZoneDAO zoneDao = IPZoneDAO.getInstance();
        IPZone zone = new IPZone(zoneName, 4, firstIp, lastIp);
        zoneDao.store(zone);
        UserIPZoneRestrictionDAO.getInstance().create(zone.getId(), user.getId(), rule);

        return user;
    }

    private static List<String> auditEventsLike(final String pattern) throws SQLException {
        List<String> events = new ArrayList<>();
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "SELECT event FROM event_log WHERE event LIKE ? ORDER BY dt_l")) {
            ps.setString(1, pattern);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    events.add(rs.getString(1));
                }
            }
        }
        return events;
    }
}
