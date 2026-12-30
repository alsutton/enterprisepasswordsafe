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
import com.enterprisepasswordsafe.database.Group;
import com.enterprisepasswordsafe.database.GroupDAO;
import com.enterprisepasswordsafe.database.IPZone;
import com.enterprisepasswordsafe.database.IPZoneDAO;
import com.enterprisepasswordsafe.database.MembershipDAO;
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
import java.sql.Statement;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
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
 * <li>{@code UserDAO.getByName} filters out disabled users, so the
 * servlet's {@code !theUser.isEnabled()} branch is unreachable through
 * the login flow: a disabled user is audited and reported exactly like a
 * non-existent one ("non-existent user"), never "disabled user".</li>
 * <li>A failed external authentication increments the failed-login counter
 * <em>before</em> the servlet diverts a locally-matching password to
 * /passwordsync.jsp: the increment happens inside
 * {@code UserDAO.authenticateUser}'s LoginException handling, which does
 * not know about the password-sync path.</li>
 * <li>The seeded "admin" user does <em>not</em> carry the reserved
 * master-admin ID ("0"), so the master-admin exemption in
 * {@code UserDAO.authenticateUser} only applies to a user explicitly
 * built with that ID (as {@code UserDAOTests} does); the exemption is
 * pinned with such a synthetic user here.</li>
 * <li>{@code VerifyLogin.getServletInfo()} returns "Servlet to delete a
 * group from the system" — a copy-and-paste leftover from another servlet.</li>
 * <li>The {@code !user.checkPassword(password)} guard in
 * {@code VerifyLogin.authenticateUser} (and hence the failed-login increment
 * in {@code handleFailedLogin}) is unreachable in production: a successful
 * {@code DatabaseLoginModule} login proves the submitted password matches
 * the stored hash, so {@code checkPassword} cannot fail afterwards.</li>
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
     * Characterisation: a disabled user never reaches the servlet's
     * "disabled user" branch, because {@code UserDAO.getByName} filters
     * disabled rows out of its query. The observable behaviour is
     * therefore identical to the unknown-user case — the audit entry says
     * "non-existent user", not "disabled user" — and is pinned here.
     */
    @Test
    public void disabledUserIsAuditedAsNonExistentAndRedirectedToLogin() throws Exception {
        User disabledUser = UserDAO.getInstance().createUser(adminUser,
                "disableduser", "Disabled User", "disabledpass", "disabled@example.com");
        disabledUser.setEnabled(false);
        UserDAO.getInstance().update(disabledUser);

        when(request.getParameter("username")).thenReturn("disableduser");
        when(request.getParameter("password")).thenReturn("disabledpass");

        servlet.doPost(request, response);

        verify(response).sendRedirect(LOGIN_PAGE);
        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE, GENERIC_LOGIN_ERROR);

        List<String> events = auditEventsLike("%non-existent user (disableduser)%");
        assertEquals(1, events.size(), "Exactly one audit entry expected for the disabled user");
        assertEquals("An attempt was made to log in as a non-existent user (disableduser) from "
                + REMOTE_HOST + ". ", events.get(0));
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
        // The JAAS layer reports the module's FailedLoginException by its
        // toString(), so the audit message carries the exception class name
        // too — pinned verbatim.
        assertEquals("An attempt to log in as the user failuser from " + REMOTE_HOST
                + " failed (javax.security.auth.login.FailedLoginException: The details specified were not correct). ",
                events.get(0));
    }

    /**
     * The master-admin exemption in {@code UserDAO.authenticateUser}: a
     * failed login for the user carrying the reserved master-admin ID ("0")
     * must NOT count towards the failed-login threshold. The seeded "admin"
     * user does not carry that ID (see {@code UserDAOTests}), so the test
     * builds a synthetic master admin exactly the same way.
     */
    @Test
    public void failedMasterAdminLoginDoesNotIncrementTheFailedLoginCount() throws Exception {
        String masterAdminPassword = "masterpass";
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);
        User masterAdmin = buildMasterAdminUser("rootadmin", masterAdminPassword, adminGroup);
        try {
            assertEquals(0, UserDAO.getInstance().getFailedLoginAttempts(
                    UserDAO.getInstance().getById(UserClassifier.ADMIN_USER_ID)));

            when(request.getParameter("username")).thenReturn("rootadmin");
            when(request.getParameter("password")).thenReturn("wrongpassword");

            servlet.doPost(request, response);

            // Still redirected to the login page with the generic error...
            verify(response).sendRedirect(LOGIN_PAGE);
            verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE, GENERIC_LOGIN_ERROR);

            // ...and the audit entry written, but the failed-login counter
            // must be untouched for the master admin.
            assertEquals(1, auditEventsLike("%the user rootadmin%").size());
            assertEquals(0, UserDAO.getInstance().getFailedLoginAttempts(
                    UserDAO.getInstance().getById(UserClassifier.ADMIN_USER_ID)),
                    "Failed logins must not be counted for the master admin");
        } finally {
            deleteMasterAdminState();
        }
    }

    //------------------------
    // 5. IP-zone restrictions and the default-deny configuration.
    //------------------------

    @Test
    public void denyIpZoneRulePreventsLoginWithAServletException() throws Exception {
        User user = createZoneRestrictedUser("denyuser", "denypass", UserIPZoneRestriction.DENY_INT,
                "deny-zone", "127000000001", "127000000255");

        when(request.getParameter("username")).thenReturn("denyuser");
        when(request.getParameter("password")).thenReturn("denypass");

        ServletException ex = assertThrows(ServletException.class,
                () -> servlet.doPost(request, response));

        assertEquals("You can not log in from the system you are using.", ex.getMessage());
        verify(response, never()).sendRedirect(anyString());
        verify(dispatcher, never()).forward(request, response);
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
            when(brokenDao.getByName(anyString())).thenThrow(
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
            when(brokenDao.getByName(anyString())).thenThrow(dbFailure);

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
            when(brokenDao.getByName("gseuser")).thenReturn(user);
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
     * Characterisation: the servlet info string is a copy-and-paste leftover
     * from a group servlet, not anything about login.
     */
    @Test
    public void getServletInfoIsCharacterisedAsTheGroupDeletionLeftover() {
        assertEquals("Servlet to delete a group from the system", servlet.getServletInfo());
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

    /**
     * Build a user carrying the reserved master-admin ID ("0") — the only ID
     * for which {@code UserClassifier.isMasterAdmin} is true — entirely
     * through the production DAO code paths, fixing up the generated ID
     * afterwards (the same technique as {@code UserDAOTests}).
     */
    private static User buildMasterAdminUser(final String username, final String password,
                                             final Group adminGroup)
            throws Exception {
        User tempUser = new User(username, password, "Master Administrator",
                username + "@example.com");
        UserDAO.getInstance().write(tempUser, adminGroup, password);
        MembershipDAO.getInstance().create(tempUser, adminGroup);

        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "UPDATE application_users SET user_id = ? WHERE user_id = ?")) {
            ps.setString(1, UserClassifier.ADMIN_USER_ID);
            ps.setString(2, tempUser.getId());
            ps.executeUpdate();
        }
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "UPDATE membership SET user_id = ? WHERE user_id = ?")) {
            ps.setString(1, UserClassifier.ADMIN_USER_ID);
            ps.setString(2, tempUser.getId());
            ps.executeUpdate();
        }

        return UserDAO.getInstance().getById(UserClassifier.ADMIN_USER_ID);
    }

    private static void deleteMasterAdminState() throws SQLException {
        for (String table : new String[] {"user_access_control", "membership", "application_users"}) {
            try (Statement stmt = BOMFactory.getCurrentConntection().createStatement()) {
                stmt.executeUpdate("DELETE FROM " + table
                        + " WHERE user_id = '" + UserClassifier.ADMIN_USER_ID + "'");
            }
        }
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