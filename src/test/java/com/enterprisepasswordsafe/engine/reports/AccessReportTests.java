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

package com.enterprisepasswordsafe.engine.reports;

import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.database.Group;
import com.enterprisepasswordsafe.database.GroupAccessControlDAO;
import com.enterprisepasswordsafe.database.GroupDAO;
import com.enterprisepasswordsafe.database.MembershipDAO;
import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.database.PasswordDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserAccessControlDAO;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.accesscontrol.PasswordPermission;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Method;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Test cases for {@link AccessReport}: the exact rows emitted for direct
 * and group access, the access-level formatting of every key combination,
 * the rows skipped as invalid, the per-user admin access key decryption and
 * the lifecycle of the report's prepared statements and result sets.
 *
 * <p>The row-emitting tests run against the embedded Derby database so the
 * report's real SQL (the direct user-access-control query, the group
 * join filtered on a non-null read key and the group pre-load) is
 * exercised end to end. The guards that a well-formed database cannot
 * produce — a null group id, a group row with no resolvable access
 * control — are covered with mocked JDBC/DAO fixtures instead, because
 * the schema declares group_access_control.group_id NOT NULL and a GAC
 * row that the report's own query can see always resolves through
 * GroupAccessControlDAO#get(User, Group, String).
 */
public class AccessReportTests {

    private static final String SEPARATOR = ";";

    @BeforeAll
    public static void initialise()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    //---------------- database-backed tests

    /**
     * A user with both a direct (user access control) and a group (group
     * access control) route to different passwords gets one row per route:
     * the direct row carries "None" as its group and the full-access level
     * of the user access control, while the group row carries the group's
     * name and the read-only level of the read-only group control.
     */
    @Test
    public void generateReport_outputsDirectAndGroupRows()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();

        User reportUser = UserDAO.getInstance().createUser(adminUser,
                "repuser" + runId, "Report User", "password",
                "rep" + runId + "@example.com");

        // Direct access: a full-access user access control on one password.
        String directPasswordId = PasswordTestUtils.createPassword(runId + "d", adminUser);
        Password directPassword = PasswordDAO.getInstance().getById(adminUser, directPasswordId);
        UserAccessControlDAO.getInstance().create(reportUser, directPassword, PasswordPermission.MODIFY);

        // Group access: a read-only group access control on another password.
        Group testGroup = GroupDAO.getInstance().create(adminUser, "g" + runId);
        Group decryptedGroup = GroupDAO.getInstance().getByIdDecrypted(testGroup.getId(), adminUser);
        MembershipDAO.getInstance().create(reportUser, testGroup);
        String groupPasswordId = PasswordTestUtils.createPassword(runId + "g", adminUser);
        Password groupPassword = PasswordDAO.getInstance().getById(adminUser, groupPasswordId);
        GroupAccessControlDAO.getInstance().create(decryptedGroup, groupPassword, PasswordPermission.READ);

        List<String> lines = reportRowsFor(adminUser, "repuser" + runId);

        // Direct rows are emitted before group rows for the same user; the
        // direct row's group column is "None" and the group row's is the
        // group's name.
        assertEquals(List.of(
                        "repuser" + runId + ";u" + runId + "d@l" + runId + "d;None;Read-Write",
                        "repuser" + runId + ";u" + runId + "g@l" + runId + "g;g" + runId + ";Read-Only"),
                lines);
    }

    /**
     * Every row the report cannot fully resolve is skipped silently: a
     * direct row whose password row has gone away, a group row whose
     * password row has gone away, a group row referencing a group id that
     * is not in the groups table, and group rows owned by the admin or
     * subadmin group ids.
     */
    @Test
    public void generateReport_skipsInvalidRows()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        User skipUser = UserDAO.getInstance().createUser(adminUser,
                "skipuser" + runId, "Skip User", "password",
                "skip" + runId + "@example.com");

        // (a) A direct row whose password row has been removed: the user
        // access control still resolves an access control, but the password
        // itself is gone, so no row may be emitted.
        String orphanedDirectId = PasswordTestUtils.createPassword(runId + "a", adminUser);
        Password orphanedDirect = PasswordDAO.getInstance().getById(adminUser, orphanedDirectId);
        UserAccessControlDAO.getInstance().create(skipUser, orphanedDirect, PasswordPermission.MODIFY);
        deletePasswordRow(orphanedDirectId);

        // (b) A group row whose password row has been removed: the group
        // access control resolves, but the password lookup returns null.
        String orphanedGroupId = PasswordTestUtils.createPassword(runId + "b", adminUser);
        Password orphanedGroup = PasswordDAO.getInstance().getById(adminUser, orphanedGroupId);
        Group orphanGroup = GroupDAO.getInstance().create(adminUser, "og" + runId);
        Group decryptedOrphanGroup = GroupDAO.getInstance().getByIdDecrypted(orphanGroup.getId(), adminUser);
        MembershipDAO.getInstance().create(skipUser, orphanGroup);
        GroupAccessControlDAO.getInstance().create(decryptedOrphanGroup, orphanedGroup, PasswordPermission.READ);
        deletePasswordRow(orphanedGroupId);

        // (c) A group row referencing a group id that is absent from the
        // groups table (the report pre-loads all groups and looks the id up
        // in that map).
        String ghostPasswordId = PasswordTestUtils.createPassword(runId + "c", adminUser);
        Password ghostPassword = PasswordDAO.getInstance().getById(adminUser, ghostPasswordId);
        Group ghostGroup = new Group("9" + runId, "ghost" + runId, true);
        MembershipDAO.getInstance().create(skipUser, ghostGroup);
        GroupAccessControlDAO.getInstance().create(ghostGroup, ghostPassword, PasswordPermission.READ);

        // (d) A group row owned by the admin group: creating the password
        // already wrote the admin group's group access control for it, and
        // joining the user to the admin group makes the report's group join
        // return that row — it must be skipped by group id, not emitted.
        PasswordTestUtils.createPassword(runId + "d", adminUser);
        MembershipDAO.getInstance().create(adminUser, skipUser, Group.ADMIN_GROUP_ID);

        // (e) A group row owned by the subadmin group: skipped by group id
        // in the same way.
        String subadminPasswordId = PasswordTestUtils.createPassword(runId + "e", adminUser);
        Password subadminPassword = PasswordDAO.getInstance().getById(adminUser, subadminPasswordId);
        Group subadminGroup = new Group(Group.SUBADMIN_GROUP_ID, "subadmin", true);
        MembershipDAO.getInstance().create(skipUser, subadminGroup);
        GroupAccessControlDAO.getInstance().create(subadminGroup, subadminPassword, PasswordPermission.READ);

        List<String> lines = reportRowsFor(adminUser, "skipuser" + runId);

        assertTrue(lines.isEmpty(),
                "No row should be emitted for the skip user's unresolvable or reserved-group rows, got: " + lines);
    }

    //---------------- constructDetails formatting

    /**
     * The access level column is driven purely by the two keys the resolved
     * access control carries: no read key reads "NONE", a read key without
     * a modify key reads "Read-Only", and both keys read "Read-Write". The
     * group column reads "None" for direct access and the group's name for
     * group access.
     */
    @Test
    public void constructDetails_formatsAllAccessLevels()
            throws Exception {
        Method constructDetails = AccessReport.class.getDeclaredMethod(
                "constructDetails", User.class, Password.class, Group.class, String.class);
        constructDetails.setAccessible(true);
        AccessReport report = AccessReport.getInstance();

        User user = mock(User.class);
        when(user.getUserName()).thenReturn("alice");
        Password password = mock(Password.class);
        when(password.getUsername()).thenReturn("bob");
        when(password.getLocation()).thenReturn("hq");
        Group group = new Group("g1", "Engineering");

        // No read key at all: no access.
        when(password.getReadKey()).thenReturn(null);
        assertEquals("alice;bob@hq;None;NONE",
                (String) constructDetails.invoke(report, user, password, null, SEPARATOR));

        // A read key but no modify key: read-only access.
        when(password.getReadKey()).thenReturn(mock(PublicKey.class));
        when(password.getModifyKey()).thenReturn(null);
        assertEquals("alice;bob@hq;None;Read-Only",
                (String) constructDetails.invoke(report, user, password, null, SEPARATOR));

        // Both keys present: read-write access.
        when(password.getModifyKey()).thenReturn(mock(PrivateKey.class));
        assertEquals("alice;bob@hq;None;Read-Write",
                (String) constructDetails.invoke(report, user, password, null, SEPARATOR));

        // With a group, the group's name replaces "None" in the group column.
        assertEquals("alice;bob@hq;Engineering;Read-Write",
                (String) constructDetails.invoke(report, user, password, group, SEPARATOR));
    }

    //---------------- singleton

    @Test
    public void getInstanceReturnsTheSharedInstance() {
        assertSame(AccessReport.getInstance(), AccessReport.getInstance());
    }

    //---------------- mocked-JDBC tests

    /**
     * Every user the DAO returns has its admin access key decrypted through
     * the admin group before its access is reported, and both prepared
     * statements and both result sets are closed once the report completes.
     */
    @Test
    public void generateReport_handlesEveryUserAndClosesResources()
            throws Exception {
        User reportUser = mock(User.class);
        Group adminGroup = new Group(Group.ADMIN_GROUP_ID, "Admin");
        User firstUser = mock(User.class);
        User secondUser = mock(User.class);
        when(firstUser.getId()).thenReturn("user-1");
        when(secondUser.getId()).thenReturn("user-2");

        try (MockedStatic<GroupDAO> groupDAOs = mockStatic(GroupDAO.class);
                MockedStatic<UserDAO> userDAOs = mockStatic(UserDAO.class);
                MockedStatic<BOMFactory> bomFactory = mockStatic(BOMFactory.class);
                MockedStatic<PasswordDAO> passwordDAOs = mockStatic(PasswordDAO.class)) {
            GroupDAO groupDao = mock(GroupDAO.class);
            groupDAOs.when(GroupDAO::getInstance).thenReturn(groupDao);
            when(groupDao.getAll()).thenReturn(List.of(new Group("g1", "Group One")));
            when(groupDao.getAdminGroup(reportUser)).thenReturn(adminGroup);

            UserDAO userDao = mock(UserDAO.class);
            userDAOs.when(UserDAO::getInstance).thenReturn(userDao);
            when(userDao.getAll()).thenReturn(List.of(firstUser, secondUser));

            PasswordDAO passwordDao = mock(PasswordDAO.class);
            passwordDAOs.when(PasswordDAO::getInstance).thenReturn(passwordDao);

            Connection connection = mock(Connection.class);
            PreparedStatement uacPS = mock(PreparedStatement.class);
            PreparedStatement gacPS = mock(PreparedStatement.class);
            ResultSet uacRS = mock(ResultSet.class);
            ResultSet gacRS = mock(ResultSet.class);
            bomFactory.when(BOMFactory::getCurrentConntection).thenReturn(connection);
            when(connection.prepareStatement(contains("user_access_control"))).thenReturn(uacPS);
            when(connection.prepareStatement(contains("group_access_control"))).thenReturn(gacPS);
            when(uacPS.executeQuery()).thenReturn(uacRS);
            when(gacPS.executeQuery()).thenReturn(gacRS);
            when(uacRS.next()).thenReturn(false);
            when(gacRS.next()).thenReturn(false);

            StringWriter output = new StringWriter();
            AccessReport.getInstance().generateReport(reportUser, new PrintWriter(output), SEPARATOR);

            assertTrue(output.toString().isEmpty(),
                    "No rows should be emitted, got: " + output);
            verify(firstUser).decryptAdminAccessKey(adminGroup);
            verify(secondUser).decryptAdminAccessKey(adminGroup);
            verify(uacPS).close();
            verify(gacPS).close();
            // The prepared statements are reused for every user, so each
            // user's pass opens and closes its own result sets.
            verify(uacRS, times(2)).close();
            verify(gacRS, times(2)).close();
        }
    }

    /**
     * A database with no reportable users produces no output at all, and
     * the report's prepared statements are still closed.
     */
    @Test
    public void generateReport_emptyUserListProducesEmptyOutput()
            throws Exception {
        User reportUser = mock(User.class);
        Group adminGroup = new Group(Group.ADMIN_GROUP_ID, "Admin");

        try (MockedStatic<GroupDAO> groupDAOs = mockStatic(GroupDAO.class);
                MockedStatic<UserDAO> userDAOs = mockStatic(UserDAO.class);
                MockedStatic<BOMFactory> bomFactory = mockStatic(BOMFactory.class);
                MockedStatic<PasswordDAO> passwordDAOs = mockStatic(PasswordDAO.class)) {
            GroupDAO groupDao = mock(GroupDAO.class);
            groupDAOs.when(GroupDAO::getInstance).thenReturn(groupDao);
            when(groupDao.getAll()).thenReturn(List.of());
            when(groupDao.getAdminGroup(reportUser)).thenReturn(adminGroup);

            UserDAO userDao = mock(UserDAO.class);
            userDAOs.when(UserDAO::getInstance).thenReturn(userDao);
            when(userDao.getAll()).thenReturn(List.of());

            passwordDAOs.when(PasswordDAO::getInstance).thenReturn(mock(PasswordDAO.class));

            Connection connection = mock(Connection.class);
            PreparedStatement uacPS = mock(PreparedStatement.class);
            PreparedStatement gacPS = mock(PreparedStatement.class);
            bomFactory.when(BOMFactory::getCurrentConntection).thenReturn(connection);
            when(connection.prepareStatement(contains("user_access_control"))).thenReturn(uacPS);
            when(connection.prepareStatement(contains("group_access_control"))).thenReturn(gacPS);

            StringWriter output = new StringWriter();
            AccessReport.getInstance().generateReport(reportUser, new PrintWriter(output), SEPARATOR);

            assertTrue(output.toString().isEmpty(),
                    "An empty user list should produce no output, got: " + output);
            verify(uacPS, never()).executeQuery();
            verify(gacPS, never()).executeQuery();
            verify(uacPS).close();
            verify(gacPS).close();
        }
    }

    /**
     * When the direct-access query fails, the exception propagates and both
     * prepared statements are still closed.
     */
    @Test
    public void generateReport_closesResourcesWhenQueryFails()
            throws Exception {
        User reportUser = mock(User.class);
        Group adminGroup = new Group(Group.ADMIN_GROUP_ID, "Admin");

        try (MockedStatic<GroupDAO> groupDAOs = mockStatic(GroupDAO.class);
                MockedStatic<UserDAO> userDAOs = mockStatic(UserDAO.class);
                MockedStatic<BOMFactory> bomFactory = mockStatic(BOMFactory.class);
                MockedStatic<PasswordDAO> passwordDAOs = mockStatic(PasswordDAO.class)) {
            GroupDAO groupDao = mock(GroupDAO.class);
            groupDAOs.when(GroupDAO::getInstance).thenReturn(groupDao);
            when(groupDao.getAll()).thenReturn(List.of());
            when(groupDao.getAdminGroup(reportUser)).thenReturn(adminGroup);

            UserDAO userDao = mock(UserDAO.class);
            userDAOs.when(UserDAO::getInstance).thenReturn(userDao);
            when(userDao.getAll()).thenReturn(List.of(mock(User.class)));

            passwordDAOs.when(PasswordDAO::getInstance).thenReturn(mock(PasswordDAO.class));

            Connection connection = mock(Connection.class);
            PreparedStatement uacPS = mock(PreparedStatement.class);
            PreparedStatement gacPS = mock(PreparedStatement.class);
            bomFactory.when(BOMFactory::getCurrentConntection).thenReturn(connection);
            when(connection.prepareStatement(contains("user_access_control"))).thenReturn(uacPS);
            when(connection.prepareStatement(contains("group_access_control"))).thenReturn(gacPS);
            when(uacPS.executeQuery()).thenThrow(new SQLException("query failed"));

            StringWriter output = new StringWriter();
            assertThrows(SQLException.class, () -> AccessReport.getInstance()
                    .generateReport(reportUser, new PrintWriter(output), SEPARATOR));

            verify(uacPS).close();
            verify(gacPS).close();
        }
    }

    /**
     * A group row whose access control cannot be resolved for the user
     * (the GroupAccessControlDAO resolves nothing for the group/item pair)
     * is skipped: no row is emitted and the password is never looked up.
     */
    @Test
    public void generateReport_skipsGroupRowsWithNullAccessControl()
            throws Exception {
        User reportUser = mock(User.class);
        Group adminGroup = new Group(Group.ADMIN_GROUP_ID, "Admin");
        User someUser = mock(User.class);
        when(someUser.getId()).thenReturn("user-1");
        Group groupOne = new Group("g1", "Group One");

        try (MockedStatic<GroupDAO> groupDAOs = mockStatic(GroupDAO.class);
                MockedStatic<UserDAO> userDAOs = mockStatic(UserDAO.class);
                MockedStatic<GroupAccessControlDAO> gacDAOs = mockStatic(GroupAccessControlDAO.class);
                MockedStatic<BOMFactory> bomFactory = mockStatic(BOMFactory.class);
                MockedStatic<PasswordDAO> passwordDAOs = mockStatic(PasswordDAO.class)) {
            GroupDAO groupDao = mock(GroupDAO.class);
            groupDAOs.when(GroupDAO::getInstance).thenReturn(groupDao);
            when(groupDao.getAll()).thenReturn(List.of(groupOne));
            when(groupDao.getAdminGroup(reportUser)).thenReturn(adminGroup);

            UserDAO userDao = mock(UserDAO.class);
            userDAOs.when(UserDAO::getInstance).thenReturn(userDao);
            when(userDao.getAll()).thenReturn(List.of(someUser));

            GroupAccessControlDAO gacDao = mock(GroupAccessControlDAO.class);
            gacDAOs.when(GroupAccessControlDAO::getInstance).thenReturn(gacDao);
            // The DAO resolves no access control for the group/item pair.
            when(gacDao.get(someUser, groupOne, "item-1")).thenReturn(null);

            PasswordDAO passwordDao = mock(PasswordDAO.class);
            passwordDAOs.when(PasswordDAO::getInstance).thenReturn(passwordDao);

            Connection connection = mock(Connection.class);
            PreparedStatement uacPS = mock(PreparedStatement.class);
            PreparedStatement gacPS = mock(PreparedStatement.class);
            ResultSet uacRS = mock(ResultSet.class);
            ResultSet gacRS = mock(ResultSet.class);
            bomFactory.when(BOMFactory::getCurrentConntection).thenReturn(connection);
            when(connection.prepareStatement(contains("user_access_control"))).thenReturn(uacPS);
            when(connection.prepareStatement(contains("group_access_control"))).thenReturn(gacPS);
            when(uacPS.executeQuery()).thenReturn(uacRS);
            when(gacPS.executeQuery()).thenReturn(gacRS);
            when(uacRS.next()).thenReturn(false);
            when(gacRS.next()).thenReturn(true, false);
            when(gacRS.getString(1)).thenReturn("g1");
            when(gacRS.getString(2)).thenReturn("item-1");

            StringWriter output = new StringWriter();
            AccessReport.getInstance().generateReport(reportUser, new PrintWriter(output), SEPARATOR);

            assertTrue(output.toString().isEmpty(),
                    "A row with no resolvable access control must not be emitted, got: " + output);
            verify(gacDao).get(someUser, groupOne, "item-1");
            verifyNoInteractions(passwordDao);
        }
    }

    /**
     * Characterises the current behaviour for a group row carrying a null
     * group id: the report dereferences the id without a null check and
     * throws a NullPointerException rather than skipping the row or
     * reporting a clean error. The schema declares group_access_control's
     * group id NOT NULL, so only a mocked result set can exhibit this;
     * the test pins the actual behaviour (and that the statement and result
     * set are still closed when it happens).
     */
    @Test
    public void generateReport_handlesNullGroupId()
            throws Exception {
        User reportUser = mock(User.class);
        Group adminGroup = new Group(Group.ADMIN_GROUP_ID, "Admin");

        try (MockedStatic<GroupDAO> groupDAOs = mockStatic(GroupDAO.class);
                MockedStatic<UserDAO> userDAOs = mockStatic(UserDAO.class);
                MockedStatic<BOMFactory> bomFactory = mockStatic(BOMFactory.class);
                MockedStatic<PasswordDAO> passwordDAOs = mockStatic(PasswordDAO.class)) {
            GroupDAO groupDao = mock(GroupDAO.class);
            groupDAOs.when(GroupDAO::getInstance).thenReturn(groupDao);
            when(groupDao.getAll()).thenReturn(List.of(new Group("g1", "Group One")));
            when(groupDao.getAdminGroup(reportUser)).thenReturn(adminGroup);

            UserDAO userDao = mock(UserDAO.class);
            userDAOs.when(UserDAO::getInstance).thenReturn(userDao);
            when(userDao.getAll()).thenReturn(List.of(mock(User.class)));

            passwordDAOs.when(PasswordDAO::getInstance).thenReturn(mock(PasswordDAO.class));

            Connection connection = mock(Connection.class);
            PreparedStatement uacPS = mock(PreparedStatement.class);
            PreparedStatement gacPS = mock(PreparedStatement.class);
            ResultSet uacRS = mock(ResultSet.class);
            ResultSet gacRS = mock(ResultSet.class);
            bomFactory.when(BOMFactory::getCurrentConntection).thenReturn(connection);
            when(connection.prepareStatement(contains("user_access_control"))).thenReturn(uacPS);
            when(connection.prepareStatement(contains("group_access_control"))).thenReturn(gacPS);
            when(uacPS.executeQuery()).thenReturn(uacRS);
            when(gacPS.executeQuery()).thenReturn(gacRS);
            when(uacRS.next()).thenReturn(false);
            // One group row whose group id column reads back as null.
            when(gacRS.next()).thenReturn(true, false);

            StringWriter output = new StringWriter();
            assertThrows(NullPointerException.class, () -> AccessReport.getInstance()
                    .generateReport(reportUser, new PrintWriter(output), SEPARATOR));

            verify(uacPS).close();
            verify(gacPS).close();
            verify(gacRS).close();
        }
    }

    //---------------- helpers

    /**
     * Runs the report for the given user and returns only the rows emitted
     * for the named report user, so that rows belonging to other users in
     * the database (the seeded admin user, or users left behind by earlier
     * tests in the class) cannot affect the assertions.
     */
    private List<String> reportRowsFor(final User user, final String reportUserName)
            throws SQLException, GeneralSecurityException, IOException {
        StringWriter output = new StringWriter();
        PrintWriter writer = new PrintWriter(output);
        AccessReport.getInstance().generateReport(user, writer, SEPARATOR);
        writer.flush();
        String rowPrefix = reportUserName + SEPARATOR;
        return output.toString().lines()
                .filter(line -> line.startsWith(rowPrefix))
                .collect(Collectors.toList());
    }

    private void deletePasswordRow(final String passwordId)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection()
                .prepareStatement("DELETE FROM passwords WHERE password_id = ?")) {
            ps.setString(1, passwordId);
            ps.executeUpdate();
        }
    }

    private User getAdminUser()
            throws SQLException, GeneralSecurityException {
        User admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");
        return admin;
    }
}