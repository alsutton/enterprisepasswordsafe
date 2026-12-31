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
import com.enterprisepasswordsafe.database.Group;
import com.enterprisepasswordsafe.database.GroupDAO;
import com.enterprisepasswordsafe.database.IPZone;
import com.enterprisepasswordsafe.database.IPZoneDAO;
import com.enterprisepasswordsafe.database.MembershipDAO;
import com.enterprisepasswordsafe.database.PasswordRestriction;
import com.enterprisepasswordsafe.database.PasswordRestrictionDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.database.UserIPZoneRestriction;
import com.enterprisepasswordsafe.database.UserIPZoneRestrictionDAO;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.jaas.EPSJAASConfiguration;
import com.enterprisepasswordsafe.engine.users.UserPriviledgeTransitioner;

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

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link UserServlet}: the admin user CRUD servlet. The tests run
 * against the real embedded Derby database, so the create/update paths are
 * asserted on the rows actually stored (users, memberships, zone rules,
 * enablement and failed-login counters), and the error paths assert both the
 * exact exception/message the servlet raises and that no success redirect or
 * message was produced.
 *
 * <p>
 * Request parameters are served from a map through a single lenient
 * {@code getParameter(anyString())} stub: the servlet reads many parameters
 * that individual tests deliberately do not supply, and strict-stub argument
 * mismatch diagnostics would otherwise fire on every unstubbed read.
 *
 * <p>
 * Characterisations of actual (if imperfect) behaviour, pinned so that any
 * change is a deliberate one:
 * <ul>
 * <li>A missing or mismatched CSRF token, and a remote user with no admin
 * group, produce a bare 403 with no session message and no user
 * create/update - including when the request asks for a privilege
 * escalation (user_type=A).</li>
 * <li>A blank password pair passes {@code validatePasswordFields}, but for a
 * NEW user the DAO still rejects the create with
 * "The user must have a password", surfaced as a wrapped ServletException
 * rather than a friendly re-render.</li>
 * <li>An unknown user_type value is silently ignored (no privilege
 * transition, the rest of the update proceeds and the success redirect
 * happens); a missing user_type or user_enabled parameter instead escapes
 * as a NullPointerException wrapped in a ServletException.</li>
 * <li>Promoting a user that is already an admin is a no-op: no duplicate
 * memberships and no new event log entry (the transitioner early-returns).
 * Demoting a full admin with user_type=P removes the admin membership while
 * retaining the required subadmin membership.</li>
 * <li>Failed logins are only reset when the user was previously disabled;
 * re-enabling an already-enabled user leaves the counter alone.</li>
 * <li>doPost() wraps everything in a ServletException; a user row without an
 * admin access key leaks a RuntimeException cause ("Encoded admin access
 * key unavailable..."), and doGet() wraps SQLException with "The user
 * details are unavailable due to an error."</li>
 * </ul>
 */
@ExtendWith(MockitoExtension.class)
public class UserServletTests {

    private static final String CONTEXT_PATH = "/eps";
    private static final String CSRF_TOKEN = "valid-csrf-token";
    private static final String EDIT_USER_JSP = "/admin/edit_user.jsp";

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;
    @Mock
    RequestDispatcher dispatcher;

    /**
     * The request parameters the servlet should see for the test; anything
     * absent reads as null, exactly like an unsupplied form field.
     */
    private final Map<String, String> params = new HashMap<>();

    private UserServlet servlet;

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @BeforeEach
    public void stubParameterLookup() {
        params.clear();
        lenient().when(request.getParameter(anyString()))
                .thenAnswer(invocation -> params.get((String) invocation.getArgument(0)));
    }

    //------------------------
    // GET: populating the edit page.
    //------------------------

    @Test
    public void getPopulatesEditPageAttributesForExistingUser() throws Exception {
        User admin = adminUser();
        Group group = createGroup(admin, "GET group");
        User user = createUser("getuser-" + runId(), "Password1!");
        MembershipDAO.getInstance().create(admin, user, group.getId());
        IPZone zone = createZone("GET zone");
        UserIPZoneRestrictionDAO.getInstance().create(zone.getId(), user.getId(),
                UserIPZoneRestriction.ALLOW_INT);

        params.put("userId", user.getId());
        when(request.getRequestDispatcher(EDIT_USER_JSP)).thenReturn(dispatcher);

        servlet().doGet(request, response);

        User renderedUser = (User) attribute("user");
        assertEquals(user.getId(), renderedUser.getId());

        Map<?, ?> memberships = (Map<?, ?>) attribute("group_membership_map");
        assertTrue(memberships.containsKey(group.getId()),
                "the membership map must contain the user's group, got: " + memberships);

        Map<?, ?> rules = (Map<?, ?>) attribute("restrictions_map");
        assertEquals(UserIPZoneRestriction.ALLOW_STRING, rules.get(zone.getId()),
                "the rule map must report the allow rule for the zone");

        assertEquals("REGULAR", attribute("user_level"));
        assertEquals(Boolean.FALSE, attribute("non_viewing"));
        // The user was created through UserDAO, so it carries the default
        // source ID ("0"), which resolves to the DEFAULT_SOURCE constant.
        assertSame(AuthenticationSource.DEFAULT_SOURCE, attribute("current_auth_source"));

        assertNotNull(attribute("auth_sources"));
        assertTrue(groupIds((List<?>) attribute("groups")).contains(group.getId()),
                "the non-system group list must contain the created group");
        assertTrue(ipZoneIds((List<?>) attribute("restrictions")).contains(zone.getId()),
                "the zone list must contain the created zone");

        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void getFallsBackToUserIdRequestAttribute() throws Exception {
        User user = createUser("getattr-" + runId(), "Password1!");

        when(request.getAttribute("userId")).thenReturn(user.getId());
        when(request.getRequestDispatcher(EDIT_USER_JSP)).thenReturn(dispatcher);

        servlet().doGet(request, response);

        assertEquals(user.getId(), ((User) attribute("user")).getId());
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void getUsesDefaultAuthSourceWhenNoUserSupplied() throws Exception {
        when(request.getRequestDispatcher(EDIT_USER_JSP)).thenReturn(dispatcher);

        servlet().doGet(request, response);

        assertSame(AuthenticationSource.DEFAULT_SOURCE, attribute("current_auth_source"));
        verify(request, never()).setAttribute(eq("user"), any());
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void getUsesDefaultAuthSourceWhenUserUnknown() throws Exception {
        params.put("userId", "no-such-user-get-test");
        when(request.getRequestDispatcher(EDIT_USER_JSP)).thenReturn(dispatcher);

        servlet().doGet(request, response);

        // addUserInformation() returns null for an unknown ID, so the servlet
        // falls back to the default source and sets no "user" attribute.
        assertSame(AuthenticationSource.DEFAULT_SOURCE, attribute("current_auth_source"));
        verify(request, never()).setAttribute(eq("user"), any());
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void getUsesTheUsersOwnAuthSource() throws Exception {
        String sourceId = shortSourceId();
        storeAuthSource(sourceId, "Get source");
        User user = createUser("getsource-" + runId(), "Password1!");
        user.setAuthSource(sourceId);
        UserDAO.getInstance().update(user);

        params.put("userId", user.getId());
        when(request.getRequestDispatcher(EDIT_USER_JSP)).thenReturn(dispatcher);

        servlet().doGet(request, response);

        AuthenticationSource source = (AuthenticationSource) attribute("current_auth_source");
        assertEquals(sourceId, source.getSourceId());
        assertEquals("Get source", source.getName());
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void getWrapsDaoFailureInServletException() throws Exception {
        createUser("getdao-" + runId(), "Password1!");

        try (MockedStatic<GroupDAO> groupDaoStatic = mockStatic(GroupDAO.class)) {
            GroupDAO mockGroupDao = mock(GroupDAO.class);
            groupDaoStatic.when(GroupDAO::getInstance).thenReturn(mockGroupDao);
            when(mockGroupDao.getNonSystem()).thenThrow(new SQLException("group table unavailable"));

            ServletException ex = assertThrows(ServletException.class,
                    () -> servlet().doGet(request, response));

            assertEquals("The user details are unavailable due to an error.", ex.getMessage());
            assertInstanceOf(SQLException.class, ex.getCause());
            assertEquals("group table unavailable", ex.getCause().getMessage());
        }

        verify(request, never()).getRequestDispatcher(anyString());
        verify(response, never()).sendRedirect(anyString());
    }

    //------------------------
    // POST: CSRF and authorisation gates.
    //------------------------

    @Test
    public void postWithoutTokenIsForbidden() throws Exception {
        // No "token" parameter supplied: the null check short-circuits before
        // the session is ever consulted.

        servlet().doPost(request, response);

        verify(response).sendError(HttpServletResponse.SC_FORBIDDEN);
        verify(response, never()).sendRedirect(anyString());
        verify(request, never()).getRequestDispatcher(anyString());
        verify(session, never()).setAttribute(eq(BaseServlet.MESSAGE_ATTRIBUTE), any());
        verify(session, never()).setAttribute(eq(BaseServlet.ERROR_ATTRIBUTE), any());
    }

    @Test
    public void postWithMismatchedTokenIsForbidden() throws Exception {
        when(request.getSession(true)).thenReturn(session);
        when(session.getAttribute("csrfToken")).thenReturn(CSRF_TOKEN);
        params.put("token", "not-the-token");

        servlet().doPost(request, response);

        verify(response).sendError(HttpServletResponse.SC_FORBIDDEN);
        verify(response, never()).sendRedirect(anyString());
        verify(request, never()).getRequestDispatcher(anyString());
        verify(session, never()).setAttribute(eq(BaseServlet.MESSAGE_ATTRIBUTE), any());
        verify(session, never()).setAttribute(eq(BaseServlet.ERROR_ATTRIBUTE), any());
    }

    /**
     * A remote user without an admin group cannot escalate anyone: the
     * servlet 403s before reading any of the form parameters, so neither the
     * requested escalation nor any other change is applied.
     */
    @Test
    public void postWithoutAdminGroupIsForbiddenAndCreatesNothing() throws Exception {
        User regularUser = createUser("regular-" + runId(), "Password1!");
        User victim = createUser("victim-" + runId(), "Password1!");

        stubSessionAndCsrf(regularUser);

        servlet().doPost(request, response);

        verify(response).sendError(HttpServletResponse.SC_FORBIDDEN);
        verify(response, never()).sendRedirect(anyString());
        verify(request, never()).getRequestDispatcher(anyString());

        // The 403 is sent before any form parameter is read, so neither the
        // requested escalation nor any other change is applied.
        verify(request, never()).getParameter("userId");
        verify(request, never()).getParameter("username");
        assertEquals("Test User", UserDAO.getInstance().getById(victim.getId()).getFullName());
    }

    @Test
    public void postWithoutRemoteUserFailsControlledly() throws Exception {
        stubSessionAndCsrf(null);

        ServletException ex = assertThrows(ServletException.class,
                () -> servlet().doPost(request, response));

        assertEquals("There was a problem updating the user.", ex.getMessage());
        assertInstanceOf(ServletException.class, ex.getCause());
        assertEquals("Please log in again to continue using the EPS", ex.getCause().getMessage());
        verify(response, never()).sendRedirect(anyString());
        verify(request, never()).getRequestDispatcher(anyString());
    }

    //------------------------
    // POST: password validation.
    //------------------------

    @Test
    public void postAllowsBlankPasswordPairForExistingUser() throws Exception {
        User user = createUser("blankpw-" + runId(), "OldPassword1!");
        stubSessionAndCsrf(adminUser());
        params.put("userId", user.getId());
        params.put("fn", "Blank Changed");
        params.put("user_type", UserServlet.USER_TYPE_NORMAL);
        params.put("user_enabled", "Y");
        stubSuccessfulUpdatePath();

        servlet().doPost(request, response);

        // Both password fields blank: validation passes and no password
        // change is attempted.
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, "The profile has been updated.");
        verify(response).sendRedirect(CONTEXT_PATH + "/admin/User?userId=" + user.getId());

        User reloaded = UserDAO.getInstance().getById(user.getId());
        assertTrue(reloaded.checkPassword("OldPassword1!"), "the password must be unchanged");
        assertEquals("Blank Changed", reloaded.getFullName());
    }

    @Test
    public void postRerendersFormWhenPasswordsMismatch() throws Exception {
        User user = createUser("mismatch-" + runId(), "OldPassword1!");
        stubSessionAndCsrf(adminUser());
        params.put("userId", user.getId());
        params.put("password1", "Password1!");
        params.put("password2", "Different1!");
        params.put("fn", "Should Not Apply");
        when(request.getRequestDispatcher(EDIT_USER_JSP)).thenReturn(dispatcher);

        servlet().doPost(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "The passwords you entered were not the same.");
        // The edit form is re-rendered with the user's details.
        assertEquals(user.getId(), ((User) attribute("user")).getId());
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
        verify(session, never()).setAttribute(eq(BaseServlet.MESSAGE_ATTRIBUTE), any());

        User reloaded = UserDAO.getInstance().getById(user.getId());
        assertEquals("Test User", reloaded.getFullName(), "no update must have been applied");
        assertTrue(reloaded.checkPassword("OldPassword1!"));
    }

    @Test
    public void postRerendersFormWhenOnlyOnePasswordSupplied() throws Exception {
        User user = createUser("onesided-" + runId(), "OldPassword1!");
        stubSessionAndCsrf(adminUser());
        params.put("userId", user.getId());
        params.put("password1", "Password1!");
        // password2 deliberately absent.
        when(request.getRequestDispatcher(EDIT_USER_JSP)).thenReturn(dispatcher);

        servlet().doPost(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "The passwords you entered were not the same.");
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());

        User reloaded = UserDAO.getInstance().getById(user.getId());
        assertEquals("Test User", reloaded.getFullName());
        assertTrue(reloaded.checkPassword("OldPassword1!"));
    }

    @Test
    public void postRerendersFormWhenPasswordBreaksRestriction() throws Exception {
        User user = createUser("restrict-" + runId(), "OldPassword1!");

        // Pin an explicit login policy for the duration of this test so the
        // rejection does not depend on the seeded defaults.
        PasswordRestrictionDAO restrictionDAO = PasswordRestrictionDAO.getInstance();
        PasswordRestriction restriction =
                restrictionDAO.getById(PasswordRestriction.LOGIN_PASSWORD_RESTRICTION_ID);
        assertNotNull(restriction, "the seeded login restriction must exist");
        int origMinLower = restriction.getMinLower();
        int origMinUpper = restriction.getMinUpper();
        int origMinNumeric = restriction.getMinNumeric();
        int origMinSpecial = restriction.getMinSpecial();
        int origMinLength = restriction.getMinLength();
        int origMaxLength = restriction.getMaxLength();
        String origSpecial = restriction.getSpecialCharacters();
        int origLifetime = restriction.getLifetime();
        try {
            restriction.setMinLower(1);
            restriction.setMinUpper(1);
            restriction.setMinNumeric(1);
            restriction.setMinSpecial(1);
            restriction.setMinLength(8);
            restriction.setMaxLength(32);
            restriction.setSpecialCharacters("!_");
            restriction.setLifetime(0);
            restrictionDAO.update(restriction);

            stubSessionAndCsrf(adminUser());
            params.put("userId", user.getId());
            params.put("password1", "short");
            params.put("password2", "short");
            when(request.getRequestDispatcher(EDIT_USER_JSP)).thenReturn(dispatcher);

            servlet().doPost(request, response);

            verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                    "The users password has NOT been updated because it does not meet the "
                            + "following requirements; " + restriction.toString());
            verify(dispatcher).forward(request, response);
            verify(response, never()).sendRedirect(anyString());

            User reloaded = UserDAO.getInstance().getById(user.getId());
            assertTrue(reloaded.checkPassword("OldPassword1!"),
                    "the rejected password must not have been applied");
        } finally {
            restriction.setMinLower(origMinLower);
            restriction.setMinUpper(origMinUpper);
            restriction.setMinNumeric(origMinNumeric);
            restriction.setMinSpecial(origMinSpecial);
            restriction.setMinLength(origMinLength);
            restriction.setMaxLength(origMaxLength);
            restriction.setSpecialCharacters(origSpecial);
            restriction.setLifetime(origLifetime);
            restrictionDAO.update(restriction);
        }
    }

    //------------------------
    // POST: create vs update, privileges, enablement and redirects.
    //------------------------

    @Test
    public void postCreatesNewUserAndRedirects() throws Exception {
        String username = "created-" + runId();
        stubSessionAndCsrf(adminUser());
        params.put("username", username);
        params.put("fn", "Created User");
        params.put("em", "created@example.com");
        params.put("password1", "Password1!");
        params.put("password2", "Password1!");
        params.put("user_type", UserServlet.USER_TYPE_NORMAL);
        params.put("user_enabled", "Y");
        stubSuccessfulUpdatePath();

        servlet().doPost(request, response);

        User created = UserDAO.getInstance().getByName(username);
        assertNotNull(created, "the new user must exist");
        assertEquals("Created User", created.getFullName());
        assertTrue(created.isEnabled());
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, "The profile has been created.");
        verify(response).sendRedirect(CONTEXT_PATH + "/admin/User?userId=" + created.getId());
    }

    @Test
    public void postUpdatesExistingUserIncludingPasswordChange() throws Exception {
        String sourceId = shortSourceId();
        storeAuthSource(sourceId, "Update source");
        User user = createUser("update-" + runId(), "OldPassword1!");

        stubSessionAndCsrf(adminUser());
        params.put("userId", user.getId());
        params.put("fn", "New Full Name");
        params.put("em", "new@example.com");
        params.put("auth_source", sourceId);
        params.put("password1", "NewPassword1!");
        params.put("password2", "NewPassword1!");
        params.put("user_type", UserServlet.USER_TYPE_NORMAL);
        params.put("user_enabled", "Y");
        stubSuccessfulUpdatePath();

        servlet().doPost(request, response);

        User reloaded = UserDAO.getInstance().getById(user.getId());
        assertEquals("New Full Name", reloaded.getFullName());
        assertEquals("new@example.com", reloaded.getEmail());
        assertEquals(sourceId, reloaded.getAuthSource());
        assertTrue(reloaded.checkPassword("NewPassword1!"));
        assertEquals(false, reloaded.checkPassword("OldPassword1!"));
        // The stored access key must be re-encrypted with the new password so
        // the user can still log in.
        reloaded.decryptAccessKey("NewPassword1!");

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, "The profile has been updated.");
        verify(response).sendRedirect(CONTEXT_PATH + "/admin/User?userId=" + user.getId());
    }

    @Test
    public void postPromotesUserToAdmin() throws Exception {
        User user = createUser("tomakeadmin-" + runId(), "Password1!");
        stubSessionAndCsrf(adminUser());
        params.put("userId", user.getId());
        params.put("user_type", UserServlet.USER_TYPE_ADMIN);
        params.put("user_enabled", "Y");
        stubSuccessfulUpdatePath();

        servlet().doPost(request, response);

        assertTrue(MembershipDAO.getInstance().isMemberOf(user.getId(), Group.ADMIN_GROUP_ID),
                "the promoted user must join the admin group");
        assertTrue(MembershipDAO.getInstance().isMemberOf(user.getId(), Group.SUBADMIN_GROUP_ID),
                "the promoted user must also join the subadmin group");
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, "The profile has been updated.");
        verify(response).sendRedirect(CONTEXT_PATH + "/admin/User?userId=" + user.getId());
    }

    @Test
    public void postPromotesUserToSubadmin() throws Exception {
        User target = createUser("tosubadmin-" + runId(), "Password1!");

        stubSessionAndCsrf(adminUser());
        params.put("userId", target.getId());
        params.put("user_type", UserServlet.USER_TYPE_SUBADMIN);
        params.put("user_enabled", "Y");
        stubSuccessfulUpdatePath();

        servlet().doPost(request, response);

        assertTrue(MembershipDAO.getInstance().isMemberOf(target.getId(), Group.SUBADMIN_GROUP_ID),
                "the user must be granted the subadmin group");
        assertTrue(!MembershipDAO.getInstance().isMemberOf(target.getId(), Group.ADMIN_GROUP_ID),
                "the user must not gain full admin membership");
        verify(response).sendRedirect(CONTEXT_PATH + "/admin/User?userId=" + target.getId());
    }

    /**
     * A full admin also belongs to the subadmin group. Requesting subadmin
     * must remove only the full admin membership and retain subadmin access.
     */
    @Test
    public void postDemotesFullAdminToSubadmin() throws Exception {
        User target = createUser("demoteadmin-" + runId(), "Password1!");
        makeTargetAdmin(target);
        Group ordinaryGroup = createGroup(adminUser(), "Demotion group");
        MembershipDAO.getInstance().create(adminUser(), target, ordinaryGroup.getId());

        stubSessionAndCsrf(adminUser());
        params.put("userId", target.getId());
        params.put("user_type", UserServlet.USER_TYPE_SUBADMIN);
        params.put("user_enabled", "Y");
        params.put("group_" + ordinaryGroup.getId(), "true");
        stubSuccessfulUpdatePath();

        servlet().doPost(request, response);

        assertTrue(!MembershipDAO.getInstance().isMemberOf(target.getId(), Group.ADMIN_GROUP_ID),
                "the full admin membership must be removed");
        assertTrue(MembershipDAO.getInstance().isMemberOf(target.getId(), Group.SUBADMIN_GROUP_ID),
                "the required subadmin membership must be retained");
        assertTrue(MembershipDAO.getInstance().isMemberOf(target.getId(), ordinaryGroup.getId()),
                "an unrelated group membership must be preserved");
        verify(response).sendRedirect(CONTEXT_PATH + "/admin/User?userId=" + target.getId());
    }

    @Test
    public void postDemotesSubadminToNormal() throws Exception {
        User target = createUser("demosubadmin-" + runId(), "Password1!");
        makeTargetSubadmin(target);

        stubSessionAndCsrf(adminUser());
        params.put("userId", target.getId());
        params.put("user_type", UserServlet.USER_TYPE_NORMAL);
        params.put("user_enabled", "Y");
        stubSuccessfulUpdatePath();

        servlet().doPost(request, response);

        assertTrue(!MembershipDAO.getInstance().isMemberOf(target.getId(), Group.ADMIN_GROUP_ID));
        assertTrue(!MembershipDAO.getInstance().isMemberOf(target.getId(), Group.SUBADMIN_GROUP_ID),
                "demoting a subadmin to normal must remove subadmin access");
        verify(response).sendRedirect(CONTEXT_PATH + "/admin/User?userId=" + target.getId());
    }

    @Test
    public void postRepeatedSubadminPromotionIsANoOp() throws Exception {
        User target = createUser("alsubadmin-" + runId(), "Password1!");
        makeTargetSubadmin(target);
        int eventsBefore = countEvents("%was given password administrator rights%");

        stubSessionAndCsrf(adminUser());
        params.put("userId", target.getId());
        params.put("user_type", UserServlet.USER_TYPE_SUBADMIN);
        params.put("user_enabled", "Y");
        stubSuccessfulUpdatePath();

        servlet().doPost(request, response);

        assertTrue(!MembershipDAO.getInstance().isMemberOf(target.getId(), Group.ADMIN_GROUP_ID));
        assertTrue(MembershipDAO.getInstance().isMemberOf(target.getId(), Group.SUBADMIN_GROUP_ID));
        assertEquals(eventsBefore, countEvents("%was given password administrator rights%"),
                "a repeated subadmin promotion must not log another event");
        verify(response).sendRedirect(CONTEXT_PATH + "/admin/User?userId=" + target.getId());
    }

    @Test
    public void postDemotesPriviledgedUserToNormal() throws Exception {
        User target = createUser("tonormal-" + runId(), "Password1!");
        makeTargetAdmin(target);

        stubSessionAndCsrf(adminUser());
        params.put("userId", target.getId());
        params.put("user_type", UserServlet.USER_TYPE_NORMAL);
        params.put("user_enabled", "Y");
        stubSuccessfulUpdatePath();

        servlet().doPost(request, response);

        assertTrue(!MembershipDAO.getInstance().isMemberOf(target.getId(), Group.ADMIN_GROUP_ID),
                "admin membership must have been removed");
        assertTrue(!MembershipDAO.getInstance().isMemberOf(target.getId(), Group.SUBADMIN_GROUP_ID),
                "subadmin membership must have been removed");
        verify(response).sendRedirect(CONTEXT_PATH + "/admin/User?userId=" + target.getId());
    }

    /**
     * Characterisation: promoting a user that is already an admin is a
     * no-op - the transitioner early-returns, so neither the memberships nor
     * the audit log gain a duplicate entry, yet the rest of the update still
     * succeeds.
     */
    @Test
    public void postPromotionOfExistingAdminIsANoOp() throws Exception {
        User target = createUser("aladmin-" + runId(), "Password1!");
        makeTargetAdmin(target);
        int eventsBefore = countEvents("%was given EPS administrator rights%");

        stubSessionAndCsrf(adminUser());
        params.put("userId", target.getId());
        params.put("user_type", UserServlet.USER_TYPE_ADMIN);
        params.put("user_enabled", "Y");
        stubSuccessfulUpdatePath();

        servlet().doPost(request, response);

        assertTrue(MembershipDAO.getInstance().isMemberOf(target.getId(), Group.ADMIN_GROUP_ID));
        assertTrue(MembershipDAO.getInstance().isMemberOf(target.getId(), Group.SUBADMIN_GROUP_ID));
        assertEquals(eventsBefore, countEvents("%was given EPS administrator rights%"),
                "a repeated promotion must not log another event");
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, "The profile has been updated.");
        verify(response).sendRedirect(CONTEXT_PATH + "/admin/User?userId=" + target.getId());
    }

    /**
     * Characterisation: an unrecognised user_type matches no switch case, so
     * no privilege transition happens, but the update proceeds normally.
     */
    @Test
    public void postIgnoresUnknownUserType() throws Exception {
        User user = createUser("unknown-" + runId(), "Password1!");
        stubSessionAndCsrf(adminUser());
        params.put("userId", user.getId());
        params.put("user_type", "X");
        params.put("user_enabled", "Y");
        stubSuccessfulUpdatePath();

        servlet().doPost(request, response);

        assertTrue(!MembershipDAO.getInstance().isMemberOf(user.getId(), Group.ADMIN_GROUP_ID));
        assertTrue(!MembershipDAO.getInstance().isMemberOf(user.getId(), Group.SUBADMIN_GROUP_ID));
        verify(response).sendRedirect(CONTEXT_PATH + "/admin/User?userId=" + user.getId());
    }

    @Test
    public void postResetsFailedLoginsOnlyWhenEnablingDisabledUser() throws Exception {
        User disabledUser = createUser("disabled-" + runId(), "Password1!");
        UserDAO.getInstance().setFailedLogins(disabledUser, 4);
        disabledUser.setEnabled(false);
        UserDAO.getInstance().update(disabledUser);

        User enabledUser = createUser("enabled-" + runId(), "Password1!");
        UserDAO.getInstance().setFailedLogins(enabledUser, 3);

        stubSessionAndCsrf(adminUser());
        params.put("user_type", UserServlet.USER_TYPE_NORMAL);
        params.put("user_enabled", "Y");
        stubSuccessfulUpdatePath();

        // Enabling a disabled user resets the failed-login counter...
        params.put("userId", disabledUser.getId());
        servlet().doPost(request, response);

        User reloadedDisabled = UserDAO.getInstance().getById(disabledUser.getId());
        assertTrue(reloadedDisabled.isEnabled());
        assertEquals(0, UserDAO.getInstance().getFailedLoginAttempts(reloadedDisabled));

        // ...but re-enabling an already-enabled user leaves the counter alone.
        params.put("userId", enabledUser.getId());
        servlet().doPost(request, response);

        User reloadedEnabled = UserDAO.getInstance().getById(enabledUser.getId());
        assertTrue(reloadedEnabled.isEnabled());
        assertEquals(3, UserDAO.getInstance().getFailedLoginAttempts(reloadedEnabled));

        verify(response, times(2)).sendRedirect(anyString());
    }

    @Test
    public void postDisablesUserWhenEnabledFlagNotYes() throws Exception {
        User user = createUser("disable-" + runId(), "Password1!");
        stubSessionAndCsrf(adminUser());
        params.put("userId", user.getId());
        params.put("user_type", UserServlet.USER_TYPE_NORMAL);
        params.put("user_enabled", "N");
        stubSuccessfulUpdatePath();

        servlet().doPost(request, response);

        assertTrue(!UserDAO.getInstance().getById(user.getId()).isEnabled(),
                "the user must be disabled");
        verify(response).sendRedirect(CONTEXT_PATH + "/admin/User?userId=" + user.getId());
    }

    @Test
    public void postForcesPasswordChangeWhenRequested() throws Exception {
        User user = createUser("forcepw-" + runId(), "Password1!");
        stubSessionAndCsrf(adminUser());
        params.put("userId", user.getId());
        params.put("user_type", UserServlet.USER_TYPE_NORMAL);
        params.put("user_enabled", "Y");
        params.put("force_change_password", "Y");
        stubSuccessfulUpdatePath();

        servlet().doPost(request, response);

        assertEquals(User.PASSWORD_LAST_CHANGED_FORCE,
                UserDAO.getInstance().getById(user.getId()).getPasswordLastChanged(),
                "the user must be forced to change the password at next login");
        verify(response).sendRedirect(CONTEXT_PATH + "/admin/User?userId=" + user.getId());
    }

    @Test
    public void postSetsAndClearsNonViewingStatus() throws Exception {
        User user = createUser("noview-" + runId(), "Password1!");
        stubSessionAndCsrf(adminUser());
        params.put("userId", user.getId());
        params.put("user_type", UserServlet.USER_TYPE_NORMAL);
        params.put("user_enabled", "Y");
        stubSuccessfulUpdatePath();

        params.put("noview", "Y");
        servlet().doPost(request, response);
        assertTrue(MembershipDAO.getInstance().isMemberOf(user.getId(), Group.NON_VIEWING_GROUP_ID),
                "the noview flag must add the non-viewing membership");

        params.remove("noview");
        servlet().doPost(request, response);
        assertTrue(!MembershipDAO.getInstance().isMemberOf(user.getId(), Group.NON_VIEWING_GROUP_ID),
                "clearing the noview flag must remove the non-viewing membership");

        verify(response, times(2)).sendRedirect(anyString());
    }

    //------------------------
    // POST: group memberships and zone rules.
    //------------------------

    @Test
    public void postCreatesAndDeletesGroupMembershipsAsRequested() throws Exception {
        User admin = adminUser();
        Group requestedGroup = createGroup(admin, "Membership yes");
        Group unrequestedGroup = createGroup(admin, "Membership no");
        User user = createUser("membership-" + runId(), "Password1!");
        // Seed an existing membership so the delete path has something to remove.
        MembershipDAO.getInstance().create(admin, user, requestedGroup.getId());

        stubSessionAndCsrf(admin);
        params.put("userId", user.getId());
        params.put("user_type", UserServlet.USER_TYPE_NORMAL);
        params.put("user_enabled", "Y");
        stubSuccessfulUpdatePath();

        // Phase 1: the first group is requested, the second is not.
        params.put("group_" + requestedGroup.getId(), "true");
        servlet().doPost(request, response);

        assertTrue(MembershipDAO.getInstance().isMemberOf(user.getId(), requestedGroup.getId()));
        assertTrue(!MembershipDAO.getInstance().isMemberOf(user.getId(), unrequestedGroup.getId()));

        // Phase 2: the flags are swapped - the first membership must be
        // deleted and the second created.
        params.remove("group_" + requestedGroup.getId());
        params.put("group_" + unrequestedGroup.getId(), "true");
        servlet().doPost(request, response);

        assertTrue(!MembershipDAO.getInstance().isMemberOf(user.getId(), requestedGroup.getId()),
                "an unrequested group membership must be deleted");
        assertTrue(MembershipDAO.getInstance().isMemberOf(user.getId(), unrequestedGroup.getId()));

        verify(response, times(2)).sendRedirect(anyString());
    }

    @Test
    public void postManagesZoneRulesForAllowDenyAndDefault() throws Exception {
        IPZone zone = createZone("Zone rules");
        User user = createUser("zones-" + runId(), "Password1!");
        String zoneParameter = "zone_" + zone.getId();

        stubSessionAndCsrf(adminUser());
        params.put("userId", user.getId());
        params.put("user_type", UserServlet.USER_TYPE_NORMAL);
        params.put("user_enabled", "Y");
        // A fresh Enumeration per call: the servlet iterates the parameter
        // names on every POST and an Enumeration cannot be replayed.
        when(request.getParameterNames()).thenAnswer(invocation -> parameterNames(zoneParameter));
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);

        // Allow: a rule is created.
        params.put(zoneParameter, UserIPZoneRestriction.ALLOW_STRING);
        servlet().doPost(request, response);
        UserIPZoneRestriction created = UserIPZoneRestrictionDAO.getInstance()
                .getByZoneAndUser(user.getId(), zone.getId());
        assertNotNull(created, "an allow rule must have been created");
        assertEquals(UserIPZoneRestriction.ALLOW_INT, created.getRule());

        // Deny: the existing rule is updated.
        params.put(zoneParameter, UserIPZoneRestriction.DENY_STRING);
        servlet().doPost(request, response);
        UserIPZoneRestriction updated = UserIPZoneRestrictionDAO.getInstance()
                .getByZoneAndUser(user.getId(), zone.getId());
        assertNotNull(updated, "the rule must still exist after the deny update");
        assertEquals(UserIPZoneRestriction.DENY_INT, updated.getRule());

        // Default: the rule is deleted.
        params.put(zoneParameter, UserIPZoneRestriction.DEFAULT_STRING);
        servlet().doPost(request, response);
        assertNull(UserIPZoneRestrictionDAO.getInstance().getByZoneAndUser(user.getId(), zone.getId()),
                "a default rule must remove the stored restriction");

        verify(response, times(3)).sendRedirect(anyString());
    }

    //------------------------
    // POST: controlled error paths.
    //------------------------

    @Test
    public void postWithoutUserTypeFailsWithoutRedirect() throws Exception {
        User user = createUser("notype-" + runId(), "Password1!");
        stubSessionAndCsrf(adminUser());
        params.put("userId", user.getId());

        ServletException ex = assertThrows(ServletException.class,
                () -> servlet().doPost(request, response));

        assertEquals("There was a problem updating the user.", ex.getMessage());
        assertInstanceOf(NullPointerException.class, ex.getCause());
        verify(response, never()).sendRedirect(anyString());
        verify(request, never()).getRequestDispatcher(anyString());
        // The failed request must not have updated the user.
        assertEquals("Test User", UserDAO.getInstance().getById(user.getId()).getFullName());
    }

    @Test
    public void postWithoutUserEnabledFailsWithoutRedirect() throws Exception {
        User user = createUser("noenabled-" + runId(), "Password1!");
        stubSessionAndCsrf(adminUser());
        params.put("userId", user.getId());
        params.put("user_type", UserServlet.USER_TYPE_NORMAL);

        ServletException ex = assertThrows(ServletException.class,
                () -> servlet().doPost(request, response));

        assertEquals("There was a problem updating the user.", ex.getMessage());
        assertInstanceOf(NullPointerException.class, ex.getCause());
        verify(response, never()).sendRedirect(anyString());
        verify(request, never()).getRequestDispatcher(anyString());
    }

    /**
     * Characterisation: a blank password pair passes validation, but creating
     * a NEW user without a password is rejected further down by the DAO
     * ("The user must have a password") and surfaces as a wrapped
     * ServletException rather than a friendly re-render.
     */
    @Test
    public void postForNewUserWithBlankPasswordFailsControlledly() throws Exception {
        String username = "blanknew-" + runId();
        stubSessionAndCsrf(adminUser());
        params.put("username", username);
        params.put("user_type", UserServlet.USER_TYPE_NORMAL);
        params.put("user_enabled", "Y");

        ServletException ex = assertThrows(ServletException.class,
                () -> servlet().doPost(request, response));

        assertEquals("There was a problem updating the user.", ex.getMessage());
        assertInstanceOf(java.security.GeneralSecurityException.class, ex.getCause());
        assertEquals("The user must have a password", ex.getCause().getMessage());
        assertNull(UserDAO.getInstance().getByName(username), "no user must have been created");
        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * A user row without an admin access key cannot be decrypted, so the
     * update fails with the raw RuntimeException cause pinned here (the
     * servlet's catch-all wraps it in a ServletException).
     */
    @Test
    public void postForUserWithoutAdminAccessKeyFailsControlledly() throws Exception {
        String userId = "nokey" + runId();
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO application_users (user_id, user_name, full_name) VALUES (?, ?, ?)")) {
            ps.setString(1, userId);
            ps.setString(2, userId);
            ps.setString(3, "No Key User");
            ps.executeUpdate();
        }

        stubSessionAndCsrf(adminUser());
        params.put("userId", userId);
        params.put("user_type", UserServlet.USER_TYPE_NORMAL);
        params.put("user_enabled", "Y");

        ServletException ex = assertThrows(ServletException.class,
                () -> servlet().doPost(request, response));

        assertEquals("There was a problem updating the user.", ex.getMessage());
        assertInstanceOf(RuntimeException.class, ex.getCause());
        assertEquals("Encoded admin access key unavailable, access key not present.",
                ex.getCause().getMessage());
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void postWrapsDaoFailureInServletException() throws Exception {
        User user = createUser("daoupd-" + runId(), "Password1!");
        stubSessionAndCsrf(adminUser());
        params.put("userId", user.getId());
        params.put("user_type", UserServlet.USER_TYPE_NORMAL);
        params.put("user_enabled", "Y");

        try (MockedStatic<UserDAO> userDaoStatic = mockStatic(UserDAO.class)) {
            UserDAO mockUserDao = mock(UserDAO.class);
            userDaoStatic.when(UserDAO::getInstance).thenReturn(mockUserDao);
            when(mockUserDao.getById(anyString())).thenThrow(new SQLException("database unavailable"));

            ServletException ex = assertThrows(ServletException.class,
                    () -> servlet().doPost(request, response));

            assertEquals("There was a problem updating the user.", ex.getMessage());
            assertInstanceOf(SQLException.class, ex.getCause());
            assertEquals("database unavailable", ex.getCause().getMessage());
        }

        verify(response, never()).sendRedirect(anyString());
        verify(request, never()).getRequestDispatcher(anyString());
    }

    //------------------------
    // Misc.
    //------------------------

    @Test
    public void servletInfoIsDescriptive() {
        assertEquals("Obtains the information about a user to be edited.",
                new UserServlet().getServletInfo());
    }

    //------------------------
    // Helpers.
    //------------------------

    private UserServlet servlet() {
        if (servlet == null) {
            servlet = new UserServlet();
        }
        return servlet;
    }

    /**
     * The embedded database is shared by every test method in this class, so
     * every fixture uses a unique name derived from this to stay isolated.
     * Base-36 keeps it short enough for the VARCHAR(20) ID columns.
     */
    private static String runId() {
        return Long.toString(System.nanoTime(), 36);
    }

    /**
     * An auth source ID: source_id is a VARCHAR(20) column, so keep it short.
     */
    private static String shortSourceId() {
        return "s" + runId();
    }

    private User adminUser() throws Exception {
        User admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");
        return admin;
    }

    private User createUser(final String username, final String password) throws Exception {
        return UserDAO.getInstance().createUser(adminUser(), username, "Test User", password,
                username + "@example.com");
    }

    private Group createGroup(final User creator, final String nameSuffix) throws Exception {
        return GroupDAO.getInstance().create(creator, nameSuffix + " " + runId());
    }

    private IPZone createZone(final String nameSuffix) throws Exception {
        IPZone zone = new IPZone(nameSuffix + " " + runId(), 4, "100000000001", "100000000009");
        IPZoneDAO.getInstance().store(zone);
        return zone;
    }

    private void storeAuthSource(final String sourceId, final String name) throws Exception {
        AuthenticationSource source = new AuthenticationSource(sourceId, name,
                EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION, new HashMap<>());
        AuthenticationSourceDAO.getInstance().store(source);
    }

    private void makeTargetAdmin(final User target) throws Exception {
        User admin = adminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(admin);
        new UserPriviledgeTransitioner().makeAdmin(admin, adminGroup, target);
    }

    private void makeTargetSubadmin(final User target) throws Exception {
        User admin = adminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(admin);
        new UserPriviledgeTransitioner().makeSubadmin(admin, adminGroup, target);
    }

    private void stubSessionAndCsrf(final User remoteUser) {
        lenient().when(request.getSession(true)).thenReturn(session);
        lenient().when(request.getSession(false)).thenReturn(session);
        lenient().when(session.getAttribute("csrfToken")).thenReturn(CSRF_TOKEN);
        params.put("token", CSRF_TOKEN);
        if (remoteUser == null) {
            lenient().when(session.getAttribute(
                    LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE)).thenReturn(null);
        } else {
            lenient().when(session.getAttribute(
                    LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE)).thenReturn(remoteUser);
        }
    }

    /**
     * Stubs for the parts of a successful update that tests which do not
     * exercise them explicitly still need: the context path for the redirect
     * and an (empty) parameter-name enumeration so the zone-rule sweep is a
     * no-op.
     */
    private void stubSuccessfulUpdatePath() {
        lenient().when(request.getContextPath()).thenReturn(CONTEXT_PATH);
        lenient().when(request.getParameterNames()).thenReturn(parameterNames());
    }

    private static Enumeration<String> parameterNames(final String... names) {
        return Collections.enumeration(Arrays.asList(names));
    }

    private Object attribute(final String name) {
        ArgumentCaptor<Object> captor = ArgumentCaptor.forClass(Object.class);
        verify(request, atLeastOnce()).setAttribute(eq(name), captor.capture());
        return captor.getValue();
    }

    private List<String> groupIds(final List<?> groups) {
        return groups.stream().map(o -> ((Group) o).getId()).toList();
    }

    private List<String> ipZoneIds(final List<?> zones) {
        return zones.stream().map(o -> ((IPZone) o).getId()).toList();
    }

    private int countEvents(final String eventLike) throws Exception {
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement();
             ResultSet rs = stmt.executeQuery(
                     "SELECT COUNT(*) FROM event_log WHERE event LIKE '" + eventLike + "'")) {
            rs.next();
            return rs.getInt(1);
        }
    }
}