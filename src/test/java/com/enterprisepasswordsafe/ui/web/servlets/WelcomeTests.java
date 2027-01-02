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

import com.enterprisepasswordsafe.database.Group;
import com.enterprisepasswordsafe.database.GroupDAO;
import com.enterprisepasswordsafe.database.MembershipDAO;
import com.enterprisepasswordsafe.database.PasswordDAO;
import com.enterprisepasswordsafe.database.PasswordRestriction;
import com.enterprisepasswordsafe.database.PasswordRestrictionDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.database.derived.AbstractCredentialFormatCounts;
import com.enterprisepasswordsafe.database.derived.ImmutableCredentialFormatCounts;
import com.enterprisepasswordsafe.ui.web.utils.SecurityUtils;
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
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link Welcome}: the redirect back to the originally requested
 * URI after login, the forced/lifetime based password-change redirections,
 * the administrator upgrade list handling, the expiring passwords redirect,
 * the fallback to the Explorer page and the ServletException wrapping around
 * post-login failures.
 */
@ExtendWith(MockitoExtension.class)
public class WelcomeTests {

    private static final String PROFILE_PAGE = "/nomenu/Profile";
    private static final String EXPIRING_PASSWORDS_PAGE = "/system/ExpiringPasswords";
    private static final String EXPLORER_PAGE = "/system/Explorer";
    private static final String UPGRADES_PAGE = "/admin/upgrades_available.jsp";

    @Mock
    HttpServletRequest request;
    /**
     * What an installation with nothing superseded reports, which is the default
     * handed to a scenario unless it says otherwise.
     */
    private static final AbstractCredentialFormatCounts NO_SUPERSERVED_CREDENTIALS =
            ImmutableCredentialFormatCounts.builder().pbkdf2(1).build();

    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;
    @Mock
    User user;
    @Mock
    RequestDispatcher dispatcher;

    /**
     * Runs the servlet's doGet with all statically reached collaborators
     (security utils and the DAO singletons) mocked, so the test scenario can
     stub and verify them independently.
     */
    private void exerciseWelcome(final WelcomeScenario scenario) throws Exception {
        try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class);
                MockedStatic<MembershipDAO> membershipDAOClass = mockStatic(MembershipDAO.class);
                MockedStatic<PasswordRestrictionDAO> restrictionDAOClass = mockStatic(PasswordRestrictionDAO.class);
                MockedStatic<GroupDAO> groupDAOClass = mockStatic(GroupDAO.class);
                MockedStatic<PasswordDAO> passwordDAOClass = mockStatic(PasswordDAO.class);
                MockedStatic<UserDAO> userDAOClass = mockStatic(UserDAO.class)) {

            WelcomeEnvironment environment = new WelcomeEnvironment(
                    request,
                    user,
                    securityUtils,
                    membershipDAOClass,
                    restrictionDAOClass,
                    groupDAOClass,
                    passwordDAOClass,
                    userDAOClass,
                    mock(MembershipDAO.class),
                    mock(PasswordRestrictionDAO.class),
                    mock(GroupDAO.class),
                    mock(PasswordDAO.class),
                    mock(UserDAO.class));

            // The servlet's UserClassifier captures the MembershipDAO at
            // construction time, so the servlet must be built while the
            // static mock is in place and the singleton stubbed.
            membershipDAOClass.when(MembershipDAO::getInstance)
                    .thenReturn(environment.membershipDAO);
            environment.servlet = new Welcome();

            // Only an administrator reaches the credential-format count, and
            // most scenarios are not an administrator, so the default is
            // lenient: an installation with nothing superseded.
            userDAOClass.when(UserDAO::getInstance).thenReturn(environment.userDAO);
            lenient().when(environment.userDAO.getCredentialFormatCounts())
                    .thenReturn(NO_SUPERSERVED_CREDENTIALS);

            scenario.run(environment);
        }
    }

    @FunctionalInterface
    private interface WelcomeScenario {
        void run(WelcomeEnvironment environment) throws Exception;
    }

    /**
     * Holds the static mocks and the mock DAO instances handed to a test
     * scenario, plus the servlet instance under test.
     */
    private static final class WelcomeEnvironment {
        final HttpServletRequest request;
        final User user;
        final MockedStatic<SecurityUtils> securityUtils;
        final MockedStatic<MembershipDAO> membershipDAOClass;
        final MockedStatic<PasswordRestrictionDAO> restrictionDAOClass;
        final MockedStatic<GroupDAO> groupDAOClass;
        final MockedStatic<PasswordDAO> passwordDAOClass;
        final MockedStatic<UserDAO> userDAOClass;
        final MembershipDAO membershipDAO;
        final PasswordRestrictionDAO passwordRestrictionDAO;
        final GroupDAO groupDAO;
        final PasswordDAO passwordDAO;
        final UserDAO userDAO;
        Welcome servlet;

        WelcomeEnvironment(final HttpServletRequest request,
                final User user,
                final MockedStatic<SecurityUtils> securityUtils,
                final MockedStatic<MembershipDAO> membershipDAOClass,
                final MockedStatic<PasswordRestrictionDAO> restrictionDAOClass,
                final MockedStatic<GroupDAO> groupDAOClass,
                final MockedStatic<PasswordDAO> passwordDAOClass,
                final MockedStatic<UserDAO> userDAOClass,
                final MembershipDAO membershipDAO,
                final PasswordRestrictionDAO passwordRestrictionDAO,
                final GroupDAO groupDAO,
                final PasswordDAO passwordDAO,
                final UserDAO userDAO) {
            this.request = request;
            this.user = user;
            this.securityUtils = securityUtils;
            this.membershipDAOClass = membershipDAOClass;
            this.restrictionDAOClass = restrictionDAOClass;
            this.groupDAOClass = groupDAOClass;
            this.passwordDAOClass = passwordDAOClass;
            this.membershipDAO = membershipDAO;
            this.passwordRestrictionDAO = passwordRestrictionDAO;
            this.groupDAO = groupDAO;
            this.passwordDAO = passwordDAO;
            this.userDAOClass = userDAOClass;
            this.userDAO = userDAO;
        }

        void stubRemoteUser() {
            securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(user);
        }

        void stubPasswordRestriction(final PasswordRestriction restriction) throws SQLException {
            restrictionDAOClass.when(PasswordRestrictionDAO::getInstance)
                    .thenReturn(passwordRestrictionDAO);
            when(passwordRestrictionDAO.getById(PasswordRestriction.LOGIN_PASSWORD_RESTRICTION_ID))
                    .thenReturn(restriction);
        }

        void stubAdministratorMembership(final boolean administrator) throws SQLException {
            when(membershipDAO.isMemberOf(user.getId(), Group.ADMIN_GROUP_ID))
                    .thenReturn(administrator);
        }

        void stubGroupDAO() {
            groupDAOClass.when(GroupDAO::getInstance).thenReturn(groupDAO);
        }

        /**
         * What the database holds in the way of stored login credentials, which
         * only an administrator's upgrade list looks at.
         */
        void stubCredentialCounts(final AbstractCredentialFormatCounts counts)
                throws SQLException {
            when(userDAO.getCredentialFormatCounts()).thenReturn(counts);
        }

        void stubHasExpiringPasswords(final boolean expiring)
                throws SQLException, GeneralSecurityException, IOException {
            passwordDAOClass.when(PasswordDAO::getInstance).thenReturn(passwordDAO);
            when(passwordDAO.hasExpiringPasswords(user)).thenReturn(expiring);
        }

        /**
         * Verifies that no post-authentication lookup happened at all: no
         * remote user lookup, no membership check and no DAO singleton was
         * even requested.
         */
        void verifyNoUserOrDaoLookups() {
            securityUtils.verifyNoInteractions();
            verifyNoInteractions(membershipDAO);
            restrictionDAOClass.verifyNoInteractions();
            groupDAOClass.verifyNoInteractions();
            passwordDAOClass.verifyNoInteractions();
            userDAOClass.verifyNoInteractions();
        }

        /**
         * Verifies that none of the DAO singletons behind the expiry, upgrade
         * and expiring-password checks were consulted.
         */
        void verifyNoExpiryUpgradeOrExpiringLookups() {
            verifyNoInteractions(membershipDAO);
            restrictionDAOClass.verifyNoInteractions();
            groupDAOClass.verifyNoInteractions();
            passwordDAOClass.verifyNoInteractions();
            verifyNoInteractions(userDAO);
        }
    }

    /**
     * Stubs the response's encodeRedirectURL to return a recognisably encoded
     * form of its argument so tests can prove the encoding is applied.
     */
    private void stubRedirectEncoding() {
        when(response.encodeRedirectURL(anyString()))
                .thenAnswer(invocation -> "encoded:" + invocation.getArgument(0, String.class));
    }

    // -----------------------------------------------------------------------
    // Issue item 1: original URI handling.
    // -----------------------------------------------------------------------

    @Test
    public void doGetRedirectsToTheOriginalUriWhenNoParametersWereSaved()
            throws Exception {
        exerciseWelcome(environment -> {
            when(request.getSession()).thenReturn(session);
            when(session.getAttribute(BaseServlet.ORIGINAL_URI)).thenReturn(PROFILE_PAGE);
            stubRedirectEncoding();

            environment.servlet.doGet(request, response);

            verify(session).removeAttribute(BaseServlet.ORIGINAL_URI);
            verify(session, never()).removeAttribute(BaseServlet.ORIGINAL_PARAMETERS);
            verify(response).sendRedirect("encoded:" + PROFILE_PAGE);

            // The original URI short-circuits before any user/DAO lookup.
            environment.verifyNoUserOrDaoLookups();
        });
    }

    @Test
    public void doGetRedirectsToTheOriginalUriWithTheSavedParametersAppended()
            throws Exception {
        exerciseWelcome(environment -> {
            when(request.getSession()).thenReturn(session);
            when(session.getAttribute(BaseServlet.ORIGINAL_URI)).thenReturn(EXPLORER_PAGE);
            Map<Object, Object> savedParameters = new LinkedHashMap<>();
            savedParameters.put("action", "view");
            savedParameters.put("id", "42");
            when(session.getAttribute(BaseServlet.ORIGINAL_PARAMETERS)).thenReturn(savedParameters);
            stubRedirectEncoding();

            environment.servlet.doGet(request, response);

            verify(session).removeAttribute(BaseServlet.ORIGINAL_URI);
            verify(session).removeAttribute(BaseServlet.ORIGINAL_PARAMETERS);
            verify(response).sendRedirect("encoded:" + EXPLORER_PAGE
                    + "?action=view&id=42");

            environment.verifyNoUserOrDaoLookups();
        });
    }

    // -----------------------------------------------------------------------
    // Issue item 2: forced password-last-changed state.
    // -----------------------------------------------------------------------

    @Test
    public void doGetForcesThePasswordChangeRedirectWhenForcedStateIsSet()
            throws Exception {
        exerciseWelcome(environment -> {
            when(request.getSession()).thenReturn(session);
            when(request.getContextPath()).thenReturn("");
            environment.stubRemoteUser();
            when(user.getPasswordLastChanged()).thenReturn(User.PASSWORD_LAST_CHANGED_FORCE);

            environment.servlet.doGet(request, response);

            verify(session).setAttribute(ProfileServlet.FORCED_CHANGE_PARAMETER, "Y");
            verify(response).sendRedirect(PROFILE_PAGE);

            environment.verifyNoExpiryUpgradeOrExpiringLookups();
        });
    }

    // -----------------------------------------------------------------------
    // Issue item 3: lifetime based expiry.
    // -----------------------------------------------------------------------

    @Test
    public void doGetForwardsToTheProfilePageWhenThePasswordLifetimeHasExpired()
            throws Exception {
        exerciseWelcome(environment -> {
            when(request.getSession()).thenReturn(session);
            environment.stubRemoteUser();
            // Changed 30 days ago against a 7 day lifetime: expired.
            when(user.getPasswordLastChanged())
                    .thenReturn(System.currentTimeMillis() - TimeUnit.DAYS.toMillis(30));
            PasswordRestriction restriction = mock(PasswordRestriction.class);
            when(restriction.getLifetime()).thenReturn(7);
            environment.stubPasswordRestriction(restriction);
            when(request.getRequestDispatcher(PROFILE_PAGE)).thenReturn(dispatcher);

            environment.servlet.doGet(request, response);

            verify(request).setAttribute(ProfileServlet.FORCED_CHANGE_PARAMETER, "Y");
            verify(dispatcher).forward(request, response);
            verify(response, never()).sendRedirect(anyString());

            // The forward happens before the upgrade/expiring checks.
            environment.groupDAOClass.verifyNoInteractions();
            environment.passwordDAOClass.verifyNoInteractions();
            verifyNoInteractions(environment.membershipDAO);
        });
    }

    @Test
    public void doGetContinuesWhenThePasswordHasNotExpiredByLifetime()
            throws Exception {
        exerciseWelcome(environment -> {
            when(request.getSession()).thenReturn(session);
            when(request.getContextPath()).thenReturn("");
            environment.stubRemoteUser();
            when(user.getId()).thenReturn("42");
            // Changed 7 days ago against a 30 day lifetime: not expired.
            when(user.getPasswordLastChanged())
                    .thenReturn(System.currentTimeMillis() - TimeUnit.DAYS.toMillis(7));
            PasswordRestriction restriction = mock(PasswordRestriction.class);
            when(restriction.getLifetime()).thenReturn(30);
            environment.stubPasswordRestriction(restriction);
            environment.stubAdministratorMembership(false);
            environment.stubHasExpiringPasswords(false);

            environment.servlet.doGet(request, response);

            // No forced-change state and no forward: the user simply
            // continues on to the Explorer page.
            verify(request, never()).setAttribute(eq(ProfileServlet.FORCED_CHANGE_PARAMETER), any());
            verify(request, never()).getRequestDispatcher(anyString());
            verify(response).sendRedirect(EXPLORER_PAGE);
        });
    }

    // -----------------------------------------------------------------------
    // Issue item 4: administrator upgrade list.
    // -----------------------------------------------------------------------

    @Test
    public void doGetForwardsAdministratorsToTheUpgradesPageWhenSystemGroupsAreMissing()
            throws Exception {
        exerciseWelcome(environment -> {
            when(request.getSession()).thenReturn(session);
            environment.stubRemoteUser();
            when(user.getId()).thenReturn("42");
            when(user.getPasswordLastChanged()).thenReturn(System.currentTimeMillis());
            environment.stubPasswordRestriction(null);
            environment.stubAdministratorMembership(true);
            environment.stubGroupDAO();
            when(environment.groupDAO.idExists(Group.ALL_USERS_GROUP_ID)).thenReturn(false);
            when(environment.groupDAO.idExists(Group.NON_VIEWING_GROUP_ID)).thenReturn(false);
            environment.stubCredentialCounts(ImmutableCredentialFormatCounts.builder()
                    .unsaltedMd5(2)
                    .build());
            when(request.getRequestDispatcher(UPGRADES_PAGE)).thenReturn(dispatcher);

            environment.servlet.doGet(request, response);

            @SuppressWarnings("unchecked")
            ArgumentCaptor<Object> upgradesCaptor = ArgumentCaptor.forClass(Object.class);
            verify(request).setAttribute(eq("upgrade_list"), upgradesCaptor.capture());
            assertEquals(
                    List.of("Group containing all users",
                            "Ability to have users who can't view passwords",
                            "2 accounts have a login credential hashed with MD5, which should be treated as"
                                    + " already known. Applying requires each of them to choose a new password when they"
                                    + " next log in; their passwords are not changed by this."),
                    upgradesCaptor.getValue());
            verify(dispatcher).forward(request, response);
            verify(response, never()).sendRedirect(anyString());

            // The upgrade forward happens before the expiring passwords check.
            environment.passwordDAOClass.verifyNoInteractions();
        });
    }

    @Test
    public void doGetSkipsTheUpgradeLookupForNonAdministrators()
            throws Exception {
        exerciseWelcome(environment -> {
            when(request.getSession()).thenReturn(session);
            when(request.getContextPath()).thenReturn("");
            environment.stubRemoteUser();
            when(user.getId()).thenReturn("42");
            when(user.getPasswordLastChanged()).thenReturn(System.currentTimeMillis());
            environment.stubPasswordRestriction(null);
            environment.stubAdministratorMembership(false);
            environment.stubHasExpiringPasswords(false);

            environment.servlet.doGet(request, response);

            // Non-administrators never reach the GroupDAO upgrade checks.
            environment.groupDAOClass.verifyNoInteractions();
            verify(request, never()).setAttribute(eq("upgrade_list"), any());
            verify(response).sendRedirect(EXPLORER_PAGE);
        });
    }

    @Test
    public void doGetContinuesWhenAnAdministratorHasAllSystemGroups()
            throws Exception {
        exerciseWelcome(environment -> {
            when(request.getSession()).thenReturn(session);
            when(request.getContextPath()).thenReturn("");
            environment.stubRemoteUser();
            when(user.getId()).thenReturn("42");
            when(user.getPasswordLastChanged()).thenReturn(System.currentTimeMillis());
            environment.stubPasswordRestriction(null);
            environment.stubAdministratorMembership(true);
            environment.stubGroupDAO();
            when(environment.groupDAO.idExists(Group.ALL_USERS_GROUP_ID)).thenReturn(true);
            when(environment.groupDAO.idExists(Group.NON_VIEWING_GROUP_ID)).thenReturn(true);
            environment.stubHasExpiringPasswords(false);

            environment.servlet.doGet(request, response);

            // Both system groups exist, so there is no upgrade list and the
            // administrator continues on to the Explorer page.
            verify(environment.groupDAO).idExists(Group.ALL_USERS_GROUP_ID);
            verify(environment.groupDAO).idExists(Group.NON_VIEWING_GROUP_ID);
            verify(request, never()).setAttribute(eq("upgrade_list"), any());
            verify(response).sendRedirect(EXPLORER_PAGE);
        });
    }

    /**
     * Accounts still holding an MD5 credential is an upgrade in its own right:
     * the system groups can both exist and the administrator still has to be
     * told, because nothing else in the product will ever mention the accounts
     * whose owners never log in.
     */
    @Test
    public void doGetTellsAnAdministratorAboutAccountsStillHashedWithMd5()
            throws Exception {
        exerciseWelcome(environment -> {
            when(request.getSession()).thenReturn(session);
            environment.stubRemoteUser();
            when(user.getId()).thenReturn("42");
            when(user.getPasswordLastChanged()).thenReturn(System.currentTimeMillis());
            environment.stubPasswordRestriction(null);
            environment.stubAdministratorMembership(true);
            environment.stubGroupDAO();
            when(environment.groupDAO.idExists(Group.ALL_USERS_GROUP_ID)).thenReturn(true);
            when(environment.groupDAO.idExists(Group.NON_VIEWING_GROUP_ID)).thenReturn(true);
            environment.stubCredentialCounts(ImmutableCredentialFormatCounts.builder()
                    .pbkdf2(10)
                    .unsaltedMd5(1)
                    .saltedMd5(2)
                    .build());
            when(request.getRequestDispatcher(UPGRADES_PAGE)).thenReturn(dispatcher);

            environment.servlet.doGet(request, response);

            @SuppressWarnings("unchecked")
            ArgumentCaptor<Object> upgradesCaptor = ArgumentCaptor.forClass(Object.class);
            verify(request).setAttribute(eq("upgrade_list"), upgradesCaptor.capture());
            @SuppressWarnings("unchecked")
            List<String> upgrades = (List<String>) upgradesCaptor.getValue();
            assertEquals(1, upgrades.size(), "Only the credentials are behind: " + upgrades);
            assertTrue(upgrades.get(0).startsWith("3 accounts have a login credential hashed with MD5"),
                    "The entry should say how many: " + upgrades.get(0));
            verify(dispatcher).forward(request, response);
        });
    }


    // -----------------------------------------------------------------------
    // Issue item 5: expiring passwords vs. Explorer.
    // -----------------------------------------------------------------------

    @Test
    public void doGetRedirectsToTheExpiringPasswordsPageWhenTheUserHasExpiringPasswords()
            throws Exception {
        exerciseWelcome(environment -> {
            when(request.getSession()).thenReturn(session);
            environment.stubRemoteUser();
            when(user.getId()).thenReturn("42");
            when(user.getPasswordLastChanged()).thenReturn(System.currentTimeMillis());
            environment.stubPasswordRestriction(null);
            environment.stubAdministratorMembership(false);
            environment.stubHasExpiringPasswords(true);
            when(request.getContextPath()).thenReturn("/eps");
            stubRedirectEncoding();

            environment.servlet.doGet(request, response);

            // Regression coverage for issue #384: this redirect prepends the
            // servlet context path, like the forced-change and Explorer
            // redirects. The old code passed EXPIRING_PASSWORDS_PAGE to
            // encodeRedirectURL directly, so under a non-root deployment the
            // redirect pointed at the server root instead of the application.
            verify(response).sendRedirect("encoded:/eps" + EXPIRING_PASSWORDS_PAGE);
        });
    }

    // -----------------------------------------------------------------------
    // Issue item 6: failure wrapping.
    // -----------------------------------------------------------------------

    @Test
    public void doGetWrapsSecurityFailuresInAServletException()
            throws Exception {
        exerciseWelcome(environment -> {
            when(request.getSession()).thenReturn(session);
            ServletException securityFailure =
                    new ServletException("Please log in again to continue using the EPS");
            environment.securityUtils
                    .when(() -> SecurityUtils.getRemoteUser(request))
                    .thenThrow(securityFailure);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> environment.servlet.doGet(request, response));

            assertEquals("There was a problem after you logged on.", thrown.getMessage());
            assertSame(securityFailure, thrown.getCause());
            verify(response, never()).sendRedirect(anyString());
            verify(request, never()).getRequestDispatcher(anyString());
        });
    }

    @Test
    public void doGetWrapsDaoFailuresInAServletException()
            throws Exception {
        exerciseWelcome(environment -> {
            when(request.getSession()).thenReturn(session);
            environment.stubRemoteUser();
            when(user.getId()).thenReturn("42");
            when(user.getPasswordLastChanged()).thenReturn(System.currentTimeMillis());
            environment.stubPasswordRestriction(null);
            environment.stubAdministratorMembership(false);
            SQLException daoFailure = new SQLException("the database went away");
            environment.passwordDAOClass
                    .when(PasswordDAO::getInstance)
                    .thenReturn(environment.passwordDAO);
            when(environment.passwordDAO.hasExpiringPasswords(user)).thenThrow(daoFailure);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> environment.servlet.doGet(request, response));

            assertEquals("There was a problem after you logged on.", thrown.getMessage());
            assertSame(daoFailure, thrown.getCause());
            verify(response, never()).sendRedirect(anyString());
            verify(request, never()).getRequestDispatcher(anyString());
        });
    }

    @Test
    public void getServletInfoReturnsTheWelcomeDescription() {
        assertEquals("Servlet to direct the user to the correct page when they log in",
                new Welcome().getServletInfo());
    }
}