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
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.ui.web.utils.SecurityUtils;
import com.enterprisepasswordsafe.ui.web.utils.ServletPaths;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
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
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link ApplyUpgrades} (issue #294): the creation of the missing
 * "All Users" and "Non-viewing Users" groups, adding every existing user to
 * the All Users group (per-user decryption/membership failures are logged
 * but must not abort the upgrade), idempotence when the groups already
 * exist, and the wrapping of outer SQL/security failures in a
 * ServletException without the success message or forward.
 *
 * <p>Note: non-admin access is denied before this servlet ever runs — it is
 * mapped at /admin/ApplyUpgrades and guarded by the RoleFilter instance
 * requiring the {@code user_is_admin} session attribute. That denial is
 * already covered by
 * {@link com.enterprisepasswordsafe.ui.web.servletfilter.RoleFilterTests},
 * so it is not duplicated here.</p>
 */
@ExtendWith(MockitoExtension.class)
public class ApplyUpgradesTests {

    private static final String SUCCESS_MESSAGE = "The upgrades have been performed";

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;
    @Mock
    RequestDispatcher dispatcher;
    @Mock
    User adminUser;
    @Mock
    Group adminGroup;
    @Mock
    Group allUsersGroup;

    private final ApplyUpgrades servlet = new ApplyUpgrades();

    @Test
    public void doGetCreatesMissingGroupsAndAddsEveryExistingUserBeforeForwarding()
            throws Exception {
        GroupDAO groupDAO = mock(GroupDAO.class);
        MembershipDAO membershipDAO = mock(MembershipDAO.class);
        UserDAO userDAO = mock(UserDAO.class);
        User alice = mock(User.class);
        User bob = mock(User.class);

        when(groupDAO.idExists(Group.ALL_USERS_GROUP_ID)).thenReturn(false);
        when(groupDAO.idExists(Group.NON_VIEWING_GROUP_ID)).thenReturn(false);
        when(groupDAO.getAdminGroup(adminUser)).thenReturn(adminGroup);
        when(groupDAO.create(adminUser, Group.ALL_USERS_GROUP_ID, "All Users"))
                .thenReturn(allUsersGroup);
        when(userDAO.getAll()).thenReturn(List.of(alice, bob));
        when(request.getSession(true)).thenReturn(session);
        when(request.getRequestDispatcher(ServletPaths.getExplorerPath())).thenReturn(dispatcher);

        try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class);
                MockedStatic<GroupDAO> groupDAOs = mockStatic(GroupDAO.class);
                MockedStatic<MembershipDAO> membershipDAOs = mockStatic(MembershipDAO.class);
                MockedStatic<UserDAO> userDAOs = mockStatic(UserDAO.class)) {
            securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(adminUser);
            groupDAOs.when(GroupDAO::getInstance).thenReturn(groupDAO);
            membershipDAOs.when(MembershipDAO::getInstance).thenReturn(membershipDAO);
            userDAOs.when(UserDAO::getInstance).thenReturn(userDAO);

            servlet.doGet(request, response);
        }

        // The admin group is fetched first, the All Users group is created,
        // every existing user has its admin access key decrypted and is
        // added to the group, the Non-viewing group is written, and only
        // then are the success message set and the forward to the Explorer
        // performed.
        InOrder order = inOrder(groupDAO, membershipDAO, alice, bob, session, dispatcher);
        order.verify(groupDAO).getAdminGroup(adminUser);
        order.verify(groupDAO).create(adminUser, Group.ALL_USERS_GROUP_ID, "All Users");
        order.verify(alice).decryptAdminAccessKey(adminGroup);
        order.verify(membershipDAO).create(alice, allUsersGroup);
        order.verify(bob).decryptAdminAccessKey(adminGroup);
        order.verify(membershipDAO).create(bob, allUsersGroup);

        ArgumentCaptor<Group> nonViewingGroup = ArgumentCaptor.forClass(Group.class);
        order.verify(groupDAO).write(nonViewingGroup.capture());
        assertEquals(Group.NON_VIEWING_GROUP_ID, nonViewingGroup.getValue().getId());
        assertEquals("Non-viewing Users", nonViewingGroup.getValue().getGroupName());

        order.verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESS_MESSAGE);
        order.verify(dispatcher).forward(request, response);
    }

    @Test
    public void doGetLogsUserFailuresAndStillProcessesTheRemainingUsers()
            throws Exception {
        GroupDAO groupDAO = mock(GroupDAO.class);
        MembershipDAO membershipDAO = mock(MembershipDAO.class);
        UserDAO userDAO = mock(UserDAO.class);
        User alice = mock(User.class);
        User broken = mock(User.class);
        User bob = mock(User.class);
        GeneralSecurityException decryptionFailure =
                new GeneralSecurityException("the admin access key could not be decrypted");

        when(groupDAO.idExists(Group.ALL_USERS_GROUP_ID)).thenReturn(false);
        when(groupDAO.idExists(Group.NON_VIEWING_GROUP_ID)).thenReturn(false);
        when(groupDAO.getAdminGroup(adminUser)).thenReturn(adminGroup);
        when(groupDAO.create(adminUser, Group.ALL_USERS_GROUP_ID, "All Users"))
                .thenReturn(allUsersGroup);
        when(userDAO.getAll()).thenReturn(List.of(alice, broken, bob));
        doThrow(decryptionFailure).when(broken).decryptAdminAccessKey(adminGroup);
        when(broken.getId()).thenReturn("broken-user");
        when(request.getSession(true)).thenReturn(session);
        when(request.getRequestDispatcher(ServletPaths.getExplorerPath())).thenReturn(dispatcher);

        // The servlet logs per-user failures through an anonymous logger,
        // which propagates to the root logger's handlers.
        List<LogRecord> capturedRecords = new ArrayList<>();
        Handler capturingHandler = new Handler() {
            @Override
            public void publish(final LogRecord record) {
                capturedRecords.add(record);
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        Logger rootLogger = Logger.getLogger("");
        rootLogger.addHandler(capturingHandler);
        try {
            try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class);
                    MockedStatic<GroupDAO> groupDAOs = mockStatic(GroupDAO.class);
                    MockedStatic<MembershipDAO> membershipDAOs = mockStatic(MembershipDAO.class);
                    MockedStatic<UserDAO> userDAOs = mockStatic(UserDAO.class)) {
                securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(adminUser);
                groupDAOs.when(GroupDAO::getInstance).thenReturn(groupDAO);
                membershipDAOs.when(MembershipDAO::getInstance).thenReturn(membershipDAO);
                userDAOs.when(UserDAO::getInstance).thenReturn(userDAO);

                servlet.doGet(request, response);
            }
        } finally {
            rootLogger.removeHandler(capturingHandler);
        }

        // The failing user is skipped without a membership write, but the
        // remaining users are still processed.
        verify(alice).decryptAdminAccessKey(adminGroup);
        verify(membershipDAO).create(alice, allUsersGroup);
        verify(bob).decryptAdminAccessKey(adminGroup);
        verify(membershipDAO).create(bob, allUsersGroup);
        verify(membershipDAO, never()).create(eq(broken), any(Group.class));

        // The failure is logged as a warning naming the user, carrying the
        // original exception, and does not abort the upgrade.
        LogRecord failureRecord = capturedRecords.stream()
                .filter(record -> record.getLevel() == Level.WARNING
                        && record.getMessage() != null
                        && record.getMessage().contains("broken-user"))
                .findFirst()
                .orElse(null);
        assertNotNull(failureRecord,
                "The per-user failure should have been logged as a warning");
        assertTrue(failureRecord.getMessage().contains("Error adding broken-user to all users group"),
                "Unexpected log message: " + failureRecord.getMessage());
        assertSame(decryptionFailure, failureRecord.getThrown());

        // The upgrade still completes with the success message and forward.
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESS_MESSAGE);
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void doGetDoesNotRewriteExistingGroups()
            throws Exception {
        GroupDAO groupDAO = mock(GroupDAO.class);
        UserDAO userDAO = mock(UserDAO.class);

        when(groupDAO.idExists(Group.ALL_USERS_GROUP_ID)).thenReturn(true);
        when(groupDAO.idExists(Group.NON_VIEWING_GROUP_ID)).thenReturn(true);
        when(request.getSession(true)).thenReturn(session);
        when(request.getRequestDispatcher(ServletPaths.getExplorerPath())).thenReturn(dispatcher);

        try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class);
                MockedStatic<GroupDAO> groupDAOs = mockStatic(GroupDAO.class);
                MockedStatic<MembershipDAO> membershipDAOs = mockStatic(MembershipDAO.class);
                MockedStatic<UserDAO> userDAOs = mockStatic(UserDAO.class)) {
            securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(adminUser);
            groupDAOs.when(GroupDAO::getInstance).thenReturn(groupDAO);
            userDAOs.when(UserDAO::getInstance).thenReturn(userDAO);

            servlet.doGet(request, response);

            // Neither the user enumeration nor any membership/group writes
            // happen when both groups already exist. The credential sweep is
            // not part of that decision: which accounts are still hashed with
            // MD5 has nothing to do with which system groups exist.
            verify(userDAO, never()).getAll();
            verify(userDAO).requireNewPasswordForSupersededCredentials(adminUser);
            membershipDAOs.verify(MembershipDAO::getInstance, never());
        }

        verify(groupDAO, never()).getAdminGroup(any(User.class));
        verify(groupDAO, never()).create(any(User.class), anyString(), anyString());
        verify(groupDAO, never()).write(any(Group.class));

        // The success message and forward still happen.
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESS_MESSAGE);
        verify(dispatcher).forward(request, response);
    }

    /**
     * An administrator who clicked "apply upgrades" is owed to know what the
     * click did to people: the count of accounts that will be asked for a new
     * password at their next login is in the message, not only in the audit log.
     */
    @Test
    public void theSuccessMessageNamesTheAccountsAskedForANewPassword()
            throws Exception {
        GroupDAO groupDAO = mock(GroupDAO.class);
        UserDAO userDAO = mock(UserDAO.class);

        when(groupDAO.idExists(Group.ALL_USERS_GROUP_ID)).thenReturn(true);
        when(groupDAO.idExists(Group.NON_VIEWING_GROUP_ID)).thenReturn(true);
        when(userDAO.requireNewPasswordForSupersededCredentials(adminUser)).thenReturn(4);
        when(request.getSession(true)).thenReturn(session);
        when(request.getRequestDispatcher(ServletPaths.getExplorerPath())).thenReturn(dispatcher);

        try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class);
                MockedStatic<GroupDAO> groupDAOs = mockStatic(GroupDAO.class);
                MockedStatic<UserDAO> userDAOs = mockStatic(UserDAO.class)) {
            securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(adminUser);
            groupDAOs.when(GroupDAO::getInstance).thenReturn(groupDAO);
            userDAOs.when(UserDAO::getInstance).thenReturn(userDAO);

            servlet.doGet(request, response);
        }

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "The upgrades have been performed. 4 accounts will choose a new password when they next log in.");
    }

    @Test
    public void doGetWrapsSqlFailureInServletExceptionWithoutSuccessMessageOrForward()
            throws Exception {
        GroupDAO groupDAO = mock(GroupDAO.class);
        SQLException databaseFailure = new SQLException("the database went away");

        when(groupDAO.idExists(Group.ALL_USERS_GROUP_ID)).thenThrow(databaseFailure);

        ServletException thrown = assertThrows(ServletException.class, () -> {
            try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class);
                    MockedStatic<GroupDAO> groupDAOs = mockStatic(GroupDAO.class)) {
                securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(adminUser);
                groupDAOs.when(GroupDAO::getInstance).thenReturn(groupDAO);

                servlet.doGet(request, response);
            }
        });

        assertEquals("The upgrades could not be performed", thrown.getMessage());
        assertSame(databaseFailure, thrown.getCause());
        verify(request, never()).getSession(anyBoolean());
        verify(request, never()).getRequestDispatcher(anyString());
    }

    @Test
    public void doGetWrapsSecurityFailureInServletExceptionWithoutSuccessMessageOrForward()
            throws Exception {
        GroupDAO groupDAO = mock(GroupDAO.class);
        GeneralSecurityException groupFailure =
                new GeneralSecurityException("The group already exists");

        when(groupDAO.idExists(Group.ALL_USERS_GROUP_ID)).thenReturn(false);
        when(groupDAO.getAdminGroup(adminUser)).thenReturn(adminGroup);
        when(groupDAO.create(adminUser, Group.ALL_USERS_GROUP_ID, "All Users"))
                .thenThrow(groupFailure);

        ServletException thrown = assertThrows(ServletException.class, () -> {
            try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class);
                    MockedStatic<GroupDAO> groupDAOs = mockStatic(GroupDAO.class)) {
                securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(adminUser);
                groupDAOs.when(GroupDAO::getInstance).thenReturn(groupDAO);

                servlet.doGet(request, response);
            }
        });

        assertEquals("The upgrades could not be performed", thrown.getMessage());
        assertSame(groupFailure, thrown.getCause());
        verify(request, never()).getSession(anyBoolean());
        verify(request, never()).getRequestDispatcher(anyString());
    }

    @Test
    public void doGetWrapsNonViewingGroupWriteFailureInServletException()
            throws Exception {
        GroupDAO groupDAO = mock(GroupDAO.class);
        SQLException writeFailure = new SQLException("could not write the group");

        when(groupDAO.idExists(Group.ALL_USERS_GROUP_ID)).thenReturn(true);
        when(groupDAO.idExists(Group.NON_VIEWING_GROUP_ID)).thenReturn(false);
        doThrow(writeFailure).when(groupDAO).write(any(Group.class));

        ServletException thrown = assertThrows(ServletException.class, () -> {
            try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class);
                    MockedStatic<GroupDAO> groupDAOs = mockStatic(GroupDAO.class)) {
                securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(adminUser);
                groupDAOs.when(GroupDAO::getInstance).thenReturn(groupDAO);

                servlet.doGet(request, response);
            }
        });

        assertEquals("The upgrades could not be performed", thrown.getMessage());
        assertSame(writeFailure, thrown.getCause());
        verify(request, never()).getSession(anyBoolean());
        verify(request, never()).getRequestDispatcher(anyString());
    }

    @Test
    public void getServletInfoDescribesTheServlet() {
        assertEquals("Directs the user to the update login password screen",
                servlet.getServletInfo());
    }
}