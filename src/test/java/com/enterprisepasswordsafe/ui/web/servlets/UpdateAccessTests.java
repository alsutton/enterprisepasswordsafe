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

import com.enterprisepasswordsafe.database.AccessRole;
import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.database.Group;
import com.enterprisepasswordsafe.database.GroupAccessControlDAO;
import com.enterprisepasswordsafe.database.GroupAccessRoleDAO;
import com.enterprisepasswordsafe.database.GroupDAO;
import com.enterprisepasswordsafe.database.MembershipDAO;
import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.database.PasswordDAO;
import com.enterprisepasswordsafe.database.UnfilteredPasswordDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserAccessControlDAO;
import com.enterprisepasswordsafe.database.UserAccessRoleDAO;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.accesscontrol.AccessControl;
import com.enterprisepasswordsafe.engine.accesscontrol.GroupAccessControl;
import com.enterprisepasswordsafe.engine.accesscontrol.PasswordPermission;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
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
import static org.mockito.Mockito.when;

/**
 * Tests for {@link UpdateAccess}, the authorisation-sensitive servlet that
 * changes who can read or modify a password and which users or groups hold
 * history and restricted-access-approver roles.
 *
 * <p>The access-control, role and audit assertions run against the real
 * embedded Derby database. Request, response and session are mocked using
 * the same pattern as the other servlet tests in this package.</p>
 */
@ExtendWith(MockitoExtension.class)
public class UpdateAccessTests {

    private static final String CONTEXT_PATH = "/eps";
    private static final String EXPLORER_REDIRECT = CONTEXT_PATH + "/system/Explorer";
    private static final String WRAPPER_MESSAGE =
            "The access rules could not be updated due to an error.";
    private static final String PRIVILEGED_ERROR =
            "You can not modify access to this password";
    private static final String ADMIN_ACCESS_ERROR =
            "You can not modify access to the specified password";
    private static final String SUCCESS_MESSAGE =
            "The password access rights were updated.";

    private static final AtomicLong TEST_COUNTER = new AtomicLong();

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @Test
    public void nonPrivilegedUserIsDeniedAndRedirectedWithoutAccessChanges()
            throws Exception {
        User admin = adminUser();
        String passwordId = createPassword();
        Password password = password(passwordId, admin);
        User targetUser = createUser();
        Group targetGroup = createGroup(admin);
        UserAccessControlDAO.getInstance().create(targetUser, password,
                PasswordPermission.MODIFY);
        GroupAccessControlDAO.getInstance().create(targetGroup, password,
                PasswordPermission.MODIFY);

        stubSessionUser(regularUser());
        stubParameters(Map.of(
                "u_" + targetUser.getId() + "_aRM", "N",
                "g_" + targetGroup.getId() + "_aRM", "N"));
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);

        new UpdateAccess().doPost(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE, PRIVILEGED_ERROR);
        verify(response).sendRedirect(EXPLORER_REDIRECT);
        verify(session, never()).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESS_MESSAGE);

        assertNotNull(UserAccessControlDAO.getInstance().get(targetUser, passwordId),
                "A denied request must not delete the existing user access control");
        assertNotNull(GroupAccessControlDAO.getInstance().get(admin, targetGroup, passwordId),
                "A denied request must not delete the existing group access control");
        assertEquals(0, countObjectEvents(passwordId),
                "A denied request must not write object-manipulation audit entries");
    }

    @Test
    public void readOnlyAdminAccessPreventsPasswordLoadingAndAnyUpdate()
            throws Exception {
        User admin = adminUser();
        String passwordId = createPassword();
        Password password = password(passwordId, admin);
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(admin);
        GroupAccessControlDAO gacDAO = GroupAccessControlDAO.getInstance();
        gacDAO.delete(gacDAO.get(adminGroup, passwordId));
        gacDAO.create(adminGroup, password, PasswordPermission.READ);

        User targetUser = createUser();
        stubSessionUser(admin);
        stubParameters(Map.of(
                "id", passwordId,
                "u_" + targetUser.getId() + "_aN", "RM",
                "uh_new-history-user", ""));
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);

        try (MockedStatic<UnfilteredPasswordDAO> passwordDAOs =
                     mockStatic(UnfilteredPasswordDAO.class)) {
            UnfilteredPasswordDAO passwordDAO = mock(UnfilteredPasswordDAO.class);
            passwordDAOs.when(UnfilteredPasswordDAO::getInstance).thenReturn(passwordDAO);

            new UpdateAccess().doPost(request, response);

            verify(passwordDAO, never()).getById(eq(passwordId), any(AccessControl.class));
        }

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE, ADMIN_ACCESS_ERROR);
        verify(response).sendRedirect(EXPLORER_REDIRECT);
        verify(session, never()).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESS_MESSAGE);

        GroupAccessControl adminAccess = gacDAO.get(adminGroup, passwordId);
        assertNotNull(adminAccess.getReadKey(),
                "The test fixture must retain a read-only admin group control");
        assertNull(adminAccess.getModifyKey(),
                "The admin group control must remain read-only");
        assertNull(UserAccessControlDAO.getInstance().get(targetUser, passwordId),
                "A read-only admin control must prevent the user access update");
        assertTrue(UserAccessRoleDAO.getInstance().getAllForItem(passwordId).isEmpty(),
                "A read-only admin control must prevent role changes");
        assertEquals(1, count("SELECT COUNT(*) FROM passwords WHERE password_id = ?",
                passwordId), "The password itself must be untouched");
        assertEquals(0, countObjectEvents(passwordId));
    }

    @Test
    public void unchangedUserAndGroupParametersAreIgnored() throws Exception {
        User admin = adminUser();
        String passwordId = createPassword();
        User targetUser = createUser();
        Group targetGroup = createGroup(admin);

        stubSessionUser(admin);
        stubParameters(Map.of(
                "id", passwordId,
                "u_" + targetUser.getId() + "_aRM", "RM",
                "g_" + targetGroup.getId() + "_aRM", "RM"));
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);

        new UpdateAccess().doPost(request, response);

        assertNull(UserAccessControlDAO.getInstance().get(targetUser, passwordId),
                "An unchanged user parameter must not create an access control");
        assertNull(GroupAccessControlDAO.getInstance().get(admin, targetGroup, passwordId),
                "An unchanged group parameter must not create an access control");
        assertEquals(0, countObjectEvents(passwordId));
        verify(response).sendRedirect("/eps/subadmin/AlterAccess?id=" + passwordId);
    }

    @Test
    public void changedUserPermissionCreatesTheAccessControlAndAuditsIt()
            throws Exception {
        User admin = adminUser();
        String passwordId = createPassword();
        User targetUser = createUser();

        stubSessionUser(admin);
        stubParameters(Map.of(
                "id", passwordId,
                "u_" + targetUser.getId() + "_aN", "RM"));
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);

        new UpdateAccess().doPost(request, response);

        assertNotNull(UserAccessControlDAO.getInstance().get(targetUser, passwordId));
        assertUserAudit(passwordId,
                "Changed the access permissions on the user {user:"
                        + targetUser.getId() + "} to be RM");
        verify(response).sendRedirect("/eps/subadmin/AlterAccess?id=" + passwordId);
    }

    @Test
    public void changedUserPermissionUpdatesAnExistingReadOnlyControlInPlace()
            throws Exception {
        User admin = adminUser();
        String passwordId = createPassword();
        Password password = password(passwordId, admin);
        User targetUser = createUser();
        UserAccessControlDAO.getInstance().create(targetUser, password,
                PasswordPermission.READ);

        stubSessionUser(admin);
        stubParameters(Map.of(
                "id", passwordId,
                "u_" + targetUser.getId() + "_aR", "RM"));
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);

        new UpdateAccess().doPost(request, response);

        assertNotNull(UserAccessControlDAO.getInstance().get(targetUser, passwordId),
                "The update must replace the existing row, not add a second one");
        assertEquals(1, count("SELECT COUNT(*) FROM user_access_control "
                        + "WHERE user_id = ? AND item_id = ?",
                targetUser.getId(), passwordId));
        assertUserAudit(passwordId,
                "Changed the access permissions on the user {user:"
                        + targetUser.getId() + "} to be RM");
    }

    @Test
    public void changedUserPermissionToDeleteRemovesTheControlAndAuditsIt()
            throws Exception {
        User admin = adminUser();
        String passwordId = createPassword();
        Password password = password(passwordId, admin);
        User targetUser = createUser();
        UserAccessControlDAO.getInstance().create(targetUser, password,
                PasswordPermission.MODIFY);

        stubSessionUser(admin);
        stubParameters(Map.of(
                "id", passwordId,
                "u_" + targetUser.getId() + "_aRM", "N"));
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);

        new UpdateAccess().doPost(request, response);

        assertNull(UserAccessControlDAO.getInstance().get(targetUser, passwordId));
        assertEquals(0, count("SELECT COUNT(*) FROM user_access_control "
                        + "WHERE user_id = ? AND item_id = ?",
                targetUser.getId(), passwordId));
        assertUserAudit(passwordId,
                "Removed all permissions for " + targetUser.getUserName());
    }

    @Test
    public void changedGroupPermissionCreatesTheAccessControlAndAuditsIt()
            throws Exception {
        User admin = adminUser();
        String passwordId = createPassword();
        Password password = password(passwordId, admin);
        Group targetGroup = createGroup(admin);

        stubSessionUser(admin);
        stubParameters(Map.of(
                "id", passwordId,
                "g_" + targetGroup.getId() + "_aN", "RM"));
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);

        new UpdateAccess().doPost(request, response);

        assertNotNull(GroupAccessControlDAO.getInstance().get(admin, targetGroup, passwordId));
        assertGroupAudit(passwordId,
                "Changed the access permissions on the group {group:"
                        + targetGroup.getId() + "} to be RM");
        verify(response).sendRedirect("/eps/subadmin/AlterAccess?id=" + passwordId);
    }

    @Test
    public void changedGroupPermissionUpdatesAnExistingReadOnlyControlInPlace()
            throws Exception {
        User admin = adminUser();
        String passwordId = createPassword();
        Password password = password(passwordId, admin);
        Group targetGroup = createGroup(admin);
        GroupAccessControlDAO.getInstance().create(targetGroup, password,
                PasswordPermission.READ);

        stubSessionUser(admin);
        stubParameters(Map.of(
                "id", passwordId,
                "g_" + targetGroup.getId() + "_aR", "RM"));
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);

        new UpdateAccess().doPost(request, response);

        assertNotNull(GroupAccessControlDAO.getInstance().get(admin, targetGroup, passwordId));
        assertEquals(1, count("SELECT COUNT(*) FROM group_access_control "
                        + "WHERE group_id = ? AND item_id = ?",
                targetGroup.getId(), passwordId));
        assertGroupAudit(passwordId,
                "Changed the access permissions on the group {group:"
                        + targetGroup.getId() + "} to be RM");
    }

    @Test
    public void changedGroupPermissionToDeleteRemovesTheControlAndAuditsIt()
            throws Exception {
        User admin = adminUser();
        String passwordId = createPassword();
        Password password = password(passwordId, admin);
        Group targetGroup = createGroup(admin);
        GroupAccessControlDAO.getInstance().create(targetGroup, password,
                PasswordPermission.MODIFY);

        stubSessionUser(admin);
        stubParameters(Map.of(
                "id", passwordId,
                "g_" + targetGroup.getId() + "_aRM", "N"));
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);

        new UpdateAccess().doPost(request, response);

        assertNull(GroupAccessControlDAO.getInstance().get(admin, targetGroup, passwordId));
        assertEquals(0, count("SELECT COUNT(*) FROM group_access_control "
                        + "WHERE group_id = ? AND item_id = ?",
                targetGroup.getId(), passwordId));
        assertGroupAudit(passwordId,
                "Removed all permissions for the group {group:"
                        + targetGroup.getId() + "}");
    }

    @Test
    public void missingGroupFailsWithoutPartialRoleChanges() throws Exception {
        User admin = adminUser();
        String passwordId = createPassword();
        stubSessionUser(admin);
        Map<String, String> parameters = new LinkedHashMap<>();
        parameters.put("id", passwordId);
        parameters.put("g_missing-group_aN", "RM");
        parameters.put("uh_new-history-user", "");
        stubParameters(parameters);

        ServletException thrown = assertThrows(ServletException.class,
                () -> new UpdateAccess().doPost(request, response));

        assertEquals(WRAPPER_MESSAGE, thrown.getMessage());
        assertTrue(thrown.getCause() instanceof RuntimeException);
        assertEquals("One of the specified groups does not exist anymore.",
                thrown.getCause().getMessage());
        assertTrue(UserAccessRoleDAO.getInstance().getAllForItem(passwordId).isEmpty(),
                "The failed request must not apply the pending user role change");
        assertTrue(GroupAccessRoleDAO.getInstance().getAllForItem(passwordId).isEmpty(),
                "The failed request must not apply any group role change");
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void groupWithoutAdminMembershipFailsWithoutPartialRoleChanges()
            throws Exception {
        User admin = adminUser();
        String passwordId = createPassword();
        Group targetGroup = createGroup(admin);
        MembershipDAO.getInstance().delete(admin, targetGroup);
        stubSessionUser(admin);
        Map<String, String> parameters = new LinkedHashMap<>();
        parameters.put("id", passwordId);
        parameters.put("g_" + targetGroup.getId() + "_aN", "RM");
        parameters.put("gr_new-approver-group", "");
        stubParameters(parameters);

        ServletException thrown = assertThrows(ServletException.class,
                () -> new UpdateAccess().doPost(request, response));

        assertEquals(WRAPPER_MESSAGE, thrown.getMessage());
        assertTrue(thrown.getCause() instanceof java.security.GeneralSecurityException);
        assertEquals("You are not allow to alter the rights on the group "
                        + targetGroup.getGroupName() + ".",
                thrown.getCause().getMessage());
        assertTrue(UserAccessRoleDAO.getInstance().getAllForItem(passwordId).isEmpty(),
                "The failed request must not apply the pending user role change");
        assertTrue(GroupAccessRoleDAO.getInstance().getAllForItem(passwordId).isEmpty(),
                "The failed request must not apply the pending group role change");
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void userAndGroupHistoryAndRaApproverRolesUseTheCorrectTablesAndRoleIds()
            throws Exception {
        User admin = adminUser();
        String passwordId = createPassword();
        UserAccessRoleDAO userRoles = UserAccessRoleDAO.getInstance();
        GroupAccessRoleDAO groupRoles = GroupAccessRoleDAO.getInstance();
        userRoles.create(passwordId, "old-history-user", AccessRole.HISTORYVIEWER_ROLE);
        userRoles.create(passwordId, "old-approver-user", AccessRole.APPROVER_ROLE);
        groupRoles.create(passwordId, "old-history-group", AccessRole.HISTORYVIEWER_ROLE);
        groupRoles.create(passwordId, "old-approver-group", AccessRole.APPROVER_ROLE);

        stubSessionUser(admin);
        stubParameters(new LinkedHashMap<>(Map.of(
                "id", passwordId,
                "ouh_old-history-user", "",
                "uh_new-history-user", "",
                "our_old-approver-user", "",
                "ur_new-approver-user", "",
                "ogh_old-history-group", "",
                "gh_new-history-group", "",
                "ogr_old-approver-group", "",
                "gr_new-approver-group", "")));
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);

        new UpdateAccess().doPost(request, response);

        assertEquals(Map.of(
                "new-history-user", AccessRole.HISTORYVIEWER_ROLE,
                "new-approver-user", AccessRole.APPROVER_ROLE), userRoles.getAllForItem(passwordId));
        assertEquals(Map.of(
                "new-history-group", AccessRole.HISTORYVIEWER_ROLE,
                "new-approver-group", AccessRole.APPROVER_ROLE), groupRoles.getAllForItem(passwordId));

        List<String> expectedEvents = List.of(
                "Gave the user {user:new-history-user} the right to view the password history",
                "Removed the right to view the password history from the user {user:old-history-user}",
                "Gave the user {user:new-approver-user} the right to approved restricted access requests",
                "Removed the right to approved restricted access requests from the user {user:old-approver-user}",
                "Gave the group {group:new-history-group} the right to view the password history",
                "Removed the right to view the password history from the group {group:old-history-group}",
                "Gave the group {group:new-approver-group} the right to approved restricted access requests",
                "Removed the right to approved restricted access requests from the group {group:old-approver-group}");
        List<String> actualEvents = eventMessages(passwordId);
        assertEquals(8, actualEvents.size());
        assertTrue(actualEvents.containsAll(expectedEvents),
                "Expected audit messages " + expectedEvents + " but found " + actualEvents);
        verify(response).sendRedirect("/eps/subadmin/AlterAccess?id=" + passwordId);
    }

    @Test
    public void successSetsTheMessageAndRedirectsToAlterAccess() throws Exception {
        User admin = adminUser();
        String passwordId = createPassword();
        stubSessionUser(admin);
        stubParameters(Map.of("id", passwordId));
        when(request.getContextPath()).thenReturn(CONTEXT_PATH);

        new UpdateAccess().doPost(request, response);

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESS_MESSAGE);
        verify(response).sendRedirect("/eps/subadmin/AlterAccess?id=" + passwordId);
        assertEquals(0, countObjectEvents(passwordId),
                "A request with no changes must not write audit entries");
    }

    @Test
    public void daoFailureIsWrappedInServletException() throws Exception {
        User admin = adminUser();
        stubSessionUser(admin);
        stubParameters(Map.of("id", "missing-password"));
        SQLException cause = new SQLException("database unavailable");

        try (MockedStatic<GroupDAO> groupDAOs = mockStatic(GroupDAO.class)) {
            GroupDAO groupDAO = mock(GroupDAO.class);
            groupDAOs.when(GroupDAO::getInstance).thenReturn(groupDAO);
            when(groupDAO.getAdminGroup(admin)).thenThrow(cause);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> new UpdateAccess().doPost(request, response));

            assertEquals(WRAPPER_MESSAGE, thrown.getMessage());
            assertSame(cause, thrown.getCause());
        }

        verify(response, never()).sendRedirect(anyString());
        verify(session, never()).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESS_MESSAGE);
    }

    @Test
    public void securityFailureIsWrappedInServletException() throws Exception {
        when(request.getSession(false)).thenReturn(session);
        when(session.getAttribute(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE))
                .thenReturn(null);

        ServletException thrown = assertThrows(ServletException.class,
                () -> new UpdateAccess().doPost(request, response));

        assertEquals(WRAPPER_MESSAGE, thrown.getMessage());
        assertTrue(thrown.getCause() instanceof ServletException);
        assertEquals("Please log in again to continue using the EPS",
                thrown.getCause().getMessage());
        verify(response, never()).sendRedirect(anyString());
    }

    //------------------------
    // Servlet fixtures.
    //------------------------

    private User adminUser() throws Exception {
        User admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");
        return admin;
    }

    private User regularUser() throws Exception {
        return UserDAO.getInstance().createUser(adminUser(),
                "regular" + nextId(), "Regular User", "password", null);
    }

    private User createUser() throws Exception {
        return UserDAO.getInstance().createUser(adminUser(),
                "target" + nextId(), "Target User", "password", null);
    }

    private Group createGroup(final User creator) throws Exception {
        return GroupDAO.getInstance().create(creator, "target-group-" + nextId());
    }

    private String createPassword() throws Exception {
        return PasswordTestUtils.createPassword(Long.toString(System.nanoTime())
                + TEST_COUNTER.incrementAndGet(), adminUser());
    }

    private Password password(final String passwordId, final User admin)
            throws Exception {
        Password password = PasswordDAO.getInstance().getById(admin, passwordId);
        assertNotNull(password, "The fixture password must exist");
        return password;
    }

    private void stubSessionUser(final User user) {
        lenient().when(request.getSession(false)).thenReturn(session);
        lenient().when(request.getSession(true)).thenReturn(session);
        lenient().when(session.getAttribute(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE))
                .thenReturn(user);
    }

    private void stubParameters(final Map<String, String> parameters) {
        lenient().when(request.getParameterNames()).thenAnswer(invocation ->
                Collections.enumeration(new ArrayList<>(parameters.keySet())));
        for (Map.Entry<String, String> parameter : parameters.entrySet()) {
            lenient().when(request.getParameter(parameter.getKey()))
                    .thenReturn(parameter.getValue());
        }
    }

    //------------------------
    // Database assertions.
    //------------------------

    private void assertUserAudit(final String passwordId, final String message)
            throws SQLException {
        assertEquals(1, countObjectEvents(passwordId));
        assertEquals(List.of(message), eventMessages(passwordId));
    }

    private void assertGroupAudit(final String passwordId, final String message)
            throws SQLException {
        assertEquals(1, countObjectEvents(passwordId));
        assertEquals(List.of(message), eventMessages(passwordId));
    }

    private int countObjectEvents(final String passwordId) throws SQLException {
        return count("SELECT COUNT(*) FROM event_log WHERE item_id = ? AND event IS NOT NULL",
                passwordId);
    }

    private List<String> eventMessages(final String passwordId) throws SQLException {
        List<String> messages = new ArrayList<>();
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "SELECT event FROM event_log WHERE item_id = ? ORDER BY dt_l, event")) {
            ps.setString(1, passwordId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    messages.add(rs.getString(1));
                }
            }
        }
        return messages;
    }

    private int count(final String sql, final String... parameters)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(sql)) {
            for (int i = 0; i < parameters.length; i++) {
                ps.setString(i + 1, parameters[i]);
            }
            try (ResultSet rs = ps.executeQuery()) {
                assertTrue(rs.next());
                return rs.getInt(1);
            }
        }
    }

    private static String nextId() {
        return Long.toString(TEST_COUNTER.incrementAndGet());
    }
}
