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

package com.enterprisepasswordsafe.database.actions;

import com.enterprisepasswordsafe.database.AccessControledObject;
import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.database.DatabaseAccessManager;
import com.enterprisepasswordsafe.database.Group;
import com.enterprisepasswordsafe.database.GroupAccessControlDAO;
import com.enterprisepasswordsafe.database.GroupDAO;
import com.enterprisepasswordsafe.database.HierarchyNode;
import com.enterprisepasswordsafe.database.HierarchyNodeDAO;
import com.enterprisepasswordsafe.database.HierarchyNodePermissionDAO;
import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.database.PasswordDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserAccessControlDAO;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.accesscontrol.AccessControl;
import com.enterprisepasswordsafe.engine.accesscontrol.GroupAccessControl;
import com.enterprisepasswordsafe.engine.accesscontrol.PasswordPermission;
import com.enterprisepasswordsafe.engine.accesscontrol.UserAccessControl;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.permissions.PermissionSetter;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.mockito.MockedConstruction;
import org.mockito.Mockito;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * Test cases for {@link ChangePermissionsAction}: the defensive copy it
 * takes of the inherited node defaults, the access control it needs before
 * it will touch a password, and the delete/store/commit sequence it runs.
 */
public class ChangePermissionsActionTests {

    @BeforeAll
    public static void initialise()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @Test
    public void testConstructorMergesDefaultsInheritedFromParentNodes()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);
        User targetUser = createUser(adminGroup, runId);
        Group targetGroup = createGroup(adminUser, runId);

        HierarchyNode parent = storeNode("Parent " + runId, HierarchyNode.ROOT_NODE_ID);
        HierarchyNode child = storeNode("Child " + runId, parent.getNodeId());

        HierarchyNodePermissionDAO defaults = new HierarchyNodePermissionDAO();

        // The parent grants the user modify access and the group read
        // access. The child sets defaults of its own as well, to pin down
        // where the inherited walk starts.
        Map<String, PasswordPermission> parentUsers = new HashMap<>();
        parentUsers.put(targetUser.getId(), PasswordPermission.MODIFY);
        Map<String, PasswordPermission> parentGroups = new HashMap<>();
        parentGroups.put(targetGroup.getId(), PasswordPermission.READ);
        defaults.setDefaultPermissionsForNode(parent.getNodeId(), parentUsers, parentGroups);

        Map<String, PasswordPermission> childUsers = new HashMap<>();
        childUsers.put(targetUser.getId(), PasswordPermission.READ);
        Map<String, PasswordPermission> childGroups = new HashMap<>();
        childGroups.put(targetGroup.getId(), PasswordPermission.MODIFY);
        defaults.setDefaultPermissionsForNode(child.getNodeId(), childUsers, childGroups);

        Map<String, PasswordPermission> userPermissions = new HashMap<>();
        Map<String, PasswordPermission> groupPermissions = new HashMap<>();

        new ChangePermissionsAction(adminGroup, child, userPermissions, groupPermissions);

        // The maps handed to the action are populated in place with the
        // defaults inherited from the node's ancestors. The walk starts at
        // node.getParentId(), so the node's own defaults are not applied
        // and the parent's values are the ones the action carries.
        Assertions.assertEquals(
                Map.of(targetUser.getId(), PasswordPermission.MODIFY), userPermissions,
                "Inheritance should start at the node's parent");
        Assertions.assertEquals(
                Map.of(targetGroup.getId(), PasswordPermission.READ), groupPermissions);
    }

    @Test
    public void testConstructorInheritsDefaultsFromWholeAncestorChain()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);
        User inheritedUser = createUser(adminGroup, runId + "i");
        Group inheritedGroup = createGroup(adminUser, runId + "g");
        User nearerUser = createUser(adminGroup, runId + "n");

        HierarchyNode root = HierarchyNodeDAO.getInstance().getById(HierarchyNode.ROOT_NODE_ID);
        HierarchyNode topLevel = storeNode("Top " + runId, root.getNodeId());
        HierarchyNode middle = storeNode("Middle " + runId, topLevel.getNodeId());
        HierarchyNode leaf = storeNode("Leaf " + runId, middle.getNodeId());

        HierarchyNodePermissionDAO defaults = new HierarchyNodePermissionDAO();

        Map<String, PasswordPermission> topLevelUsers = new HashMap<>();
        topLevelUsers.put(inheritedUser.getId(), PasswordPermission.MODIFY);
        Map<String, PasswordPermission> topLevelGroups = new HashMap<>();
        topLevelGroups.put(inheritedGroup.getId(), PasswordPermission.READ);
        defaults.setDefaultPermissionsForNode(topLevel.getNodeId(), topLevelUsers, topLevelGroups);

        Map<String, PasswordPermission> middleUsers = new HashMap<>();
        middleUsers.put(nearerUser.getId(), PasswordPermission.READ);
        defaults.setDefaultPermissionsForNode(middle.getNodeId(), middleUsers, new HashMap<>());

        Map<String, PasswordPermission> userPermissions = new HashMap<>();
        Map<String, PasswordPermission> groupPermissions = new HashMap<>();

        new ChangePermissionsAction(adminGroup, leaf, userPermissions, groupPermissions);

        // Permissions from every ancestor are inherited, nearest first.
        Assertions.assertEquals(Map.of(
                inheritedUser.getId(), PasswordPermission.MODIFY,
                nearerUser.getId(), PasswordPermission.READ), userPermissions);
        Assertions.assertEquals(
                Map.of(inheritedGroup.getId(), PasswordPermission.READ), groupPermissions);
    }

    @Test
    public void testConstructorSnapshotsPermissionMaps()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);
        User snapshotUser = createUser(adminGroup, runId + "s");
        Group snapshotGroup = createGroup(adminUser, runId + "t");
        HierarchyNode node =
                storeNode("Snapshot " + runId,
                        HierarchyNodeDAO.getInstance().getById(HierarchyNode.ROOT_NODE_ID)
                                .getNodeId());

        Map<String, PasswordPermission> userPermissions = new HashMap<>();
        userPermissions.put(snapshotUser.getId(), PasswordPermission.MODIFY);
        Map<String, PasswordPermission> groupPermissions = new HashMap<>();
        groupPermissions.put(snapshotGroup.getId(), PasswordPermission.READ);

        ChangePermissionsAction action =
                new ChangePermissionsAction(adminGroup, node, userPermissions, groupPermissions);

        Map<String, PasswordPermission> expectedUsers = Map.copyOf(userPermissions);
        Map<String, PasswordPermission> expectedGroups = Map.copyOf(groupPermissions);

        // Mutating the caller's maps after construction must not change
        // what the action will apply.
        userPermissions.clear();
        userPermissions.put(snapshotGroup.getId(), PasswordPermission.MODIFY);
        groupPermissions.clear();

        Assertions.assertEquals(expectedUsers, readPermissionMap(action, "userPermissions"));
        Assertions.assertEquals(expectedGroups, readPermissionMap(action, "groupPermissions"));

        // The snapshot is an unmodifiable copy, so it cannot be tampered
        // with through the action either.
        Assertions.assertThrows(UnsupportedOperationException.class,
                () -> readPermissionMap(action, "userPermissions")
                        .put(snapshotGroup.getId(), PasswordPermission.MODIFY));
        Assertions.assertThrows(UnsupportedOperationException.class,
                () -> readPermissionMap(action, "groupPermissions")
                        .put(snapshotUser.getId(), PasswordPermission.MODIFY));
    }

    @Test
    public void testProcessWithoutAdminGroupAccessControlChangesNothing()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);
        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);

        GroupAccessControlDAO gacDAO = GroupAccessControlDAO.getInstance();
        GroupAccessControl adminGac = gacDAO.get(adminGroup, password);
        Assertions.assertNotNull(adminGac,
                "Fixture should start with an admin group access control");
        gacDAO.delete(adminGac);
        Assertions.assertNull(gacDAO.get(adminGroup, password),
                "Fixture should have no admin group access control left");

        User targetUser = createUser(adminGroup, runId);
        Group targetGroup = createGroup(adminUser, runId);
        Map<String, PasswordPermission> userPermissions = new HashMap<>();
        userPermissions.put(targetUser.getId(), PasswordPermission.MODIFY);
        Map<String, PasswordPermission> groupPermissions = new HashMap<>();
        groupPermissions.put(targetGroup.getId(), PasswordPermission.READ);

        ChangePermissionsAction action = new ChangePermissionsAction(
                adminGroup,
                HierarchyNodeDAO.getInstance().getById(HierarchyNode.ROOT_NODE_ID),
                userPermissions, groupPermissions);

        // The action logs through Logger.getAnonymousLogger(), which hands
        // out a fresh logger each time but parents it to the root logger,
        // so the root logger is where the record can be captured.
        CapturingHandler handler = new CapturingHandler();
        Logger rootLogger = Logger.getLogger("");
        rootLogger.addHandler(handler);
        try {
            action.process(HierarchyNodeDAO.getInstance().getById(HierarchyNode.ROOT_NODE_ID),
                    password);
        } finally {
            rootLogger.removeHandler(handler);
        }

        Assertions.assertEquals(1, handler.severeRecords.size(),
                "A missing admin group access control should be logged at SEVERE");
        Assertions.assertTrue(
                handler.severeRecords.get(0).getMessage().startsWith("No admin GAC for "),
                "Unexpected log message: " + handler.severeRecords.get(0).getMessage());

        // Nothing was deleted or stored: the access control that existed
        // before the action ran is still there, and neither of the
        // requested permissions was written.
        Assertions.assertNotNull(UserAccessControlDAO.getInstance().get(adminUser, passwordId),
                "The existing user access control should not have been deleted");
        Assertions.assertEquals(1,
                countAccessControlRows("user_access_control", "user_id",
                        adminUser.getId(), passwordId));
        Assertions.assertEquals(0,
                countAccessControlRows("user_access_control", "user_id",
                        targetUser.getId(), passwordId));
        Assertions.assertEquals(0,
                countAccessControlRows("group_access_control", "group_id",
                        targetGroup.getId(), passwordId));
    }

    @Test
    public void testProcessReplacesExistingPermissionsAndCommits()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);
        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);
        HierarchyNode node =
                HierarchyNodeDAO.getInstance().getById(HierarchyNode.ROOT_NODE_ID);

        // Sanity check on the fixture: the admin's access controls are
        // both present before the action runs.
        Assertions.assertNotNull(UserAccessControlDAO.getInstance().get(adminUser, passwordId));
        Assertions.assertNotNull(
                GroupAccessControlDAO.getInstance().get(adminGroup, passwordId));

        User targetUser = createUser(adminGroup, runId + "u");
        Group targetGroup = createGroup(adminUser, runId + "g");
        Map<String, PasswordPermission> userPermissions = new HashMap<>();
        userPermissions.put(targetUser.getId(), PasswordPermission.MODIFY);
        Map<String, PasswordPermission> groupPermissions = new HashMap<>();
        groupPermissions.put(targetGroup.getId(), PasswordPermission.READ);

        ChangePermissionsAction action =
                new ChangePermissionsAction(adminGroup, node, userPermissions, groupPermissions);

        RecordingConnectionHandler handler = new RecordingConnectionHandler(null);
        withProxiedConnection(handler, () -> action.process(node, password));

        // Everything that was in place before the action ran has been
        // cleared out and the requested permissions stored in their place
        // (issue #366: with overwrite=true the setter must write the new
        // controls rather than leaving the password with none).
        Assertions.assertEquals(0,
                countAccessControlRows("user_access_control", "user_id",
                        adminUser.getId(), passwordId),
                "The pre-existing user access control should have been deleted");
        Assertions.assertEquals(1,
                countAccessControlRows("user_access_control", "user_id",
                        targetUser.getId(), passwordId),
                "The requested user access control should have been stored");
        Assertions.assertEquals(1,
                countAccessControlRows("group_access_control", "group_id",
                        targetGroup.getId(), passwordId),
                "The requested group access control should have been stored");
        // GroupAccessControlDAO.deleteAllForItem() deliberately spares the
        // admin group's row, so the admin's route to the password survives
        // the wipe.
        Assertions.assertEquals(1,
                countAccessControlRows("group_access_control", "group_id",
                        adminGroup.getId(), passwordId),
                "The admin group's access control should be left in place");
        Assertions.assertEquals(1, handler.commitCount,
                "The new permissions should be committed in one transaction");
    }

    @Test
    public void testProcessOverwriteReplacesExistingAccessControls()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);
        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);
        HierarchyNode node =
                HierarchyNodeDAO.getInstance().getById(HierarchyNode.ROOT_NODE_ID);

        User targetUser = createUser(adminGroup, runId + "u");
        targetUser = UserDAO.getInstance().getByIdDecrypted(targetUser.getId(), adminGroup);
        Group targetGroup = createGroup(adminUser, runId + "g");
        User otherUser = createUser(adminGroup, runId + "o");
        otherUser = UserDAO.getInstance().getByIdDecrypted(otherUser.getId(), adminGroup);

        // Pre-existing controls: the target user and group hold READ, and
        // another user holds READ as well.
        UserAccessControlDAO.getInstance().create(targetUser, password, PasswordPermission.READ);
        GroupAccessControlDAO.getInstance().create(targetGroup, password, PasswordPermission.READ);
        UserAccessControlDAO.getInstance().create(otherUser, password, PasswordPermission.READ);

        Map<String, PasswordPermission> userPermissions = new HashMap<>();
        userPermissions.put(targetUser.getId(), PasswordPermission.MODIFY);
        Map<String, PasswordPermission> groupPermissions = new HashMap<>();
        groupPermissions.put(targetGroup.getId(), PasswordPermission.MODIFY);

        ChangePermissionsAction action =
                new ChangePermissionsAction(adminGroup, node, userPermissions, groupPermissions);
        action.process(node, password);

        // The requested controls have been stored in place of the old READ
        // ones — with overwrite=true the password must not be left with no
        // access controls after the delete (issue #366 data-loss scenario).
        UserAccessControl replacedUac =
                UserAccessControlDAO.getInstance().get(targetUser, password);
        Assertions.assertNotNull(replacedUac,
                "The requested user access control should have been stored");
        Assertions.assertNotNull(replacedUac.getReadKey());
        Assertions.assertNotNull(replacedUac.getModifyKey(),
                "MODIFY permission should store a modify key");

        GroupAccessControl replacedGac =
                GroupAccessControlDAO.getInstance().get(targetGroup, password);
        Assertions.assertNotNull(replacedGac,
                "The requested group access control should have been stored");
        Assertions.assertNotNull(replacedGac.getReadKey());
        Assertions.assertNotNull(replacedGac.getModifyKey(),
                "MODIFY permission should store a modify key");

        // Controls for entities absent from the new maps were deleted.
        Assertions.assertNull(UserAccessControlDAO.getInstance().get(otherUser, password),
                "Access controls not requested in the new maps should have been deleted");
        Assertions.assertNull(UserAccessControlDAO.getInstance().get(adminUser, passwordId),
                "The admin user's control is deleted and not re-requested");
        // The admin group's control is deliberately spared by the delete.
        Assertions.assertNotNull(GroupAccessControlDAO.getInstance().get(adminGroup, password));
    }

    @Test
    public void testProcessStoresRequestedPermissionsWithOverwriteAndCommits()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);
        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);
        HierarchyNode node =
                HierarchyNodeDAO.getInstance().getById(HierarchyNode.ROOT_NODE_ID);

        User targetUser = createUser(adminGroup, runId + "u");
        Group targetGroup = createGroup(adminUser, runId + "g");
        Map<String, PasswordPermission> userPermissions = new HashMap<>();
        userPermissions.put(targetUser.getId(), PasswordPermission.MODIFY);
        Map<String, PasswordPermission> groupPermissions = new HashMap<>();
        groupPermissions.put(targetGroup.getId(), PasswordPermission.READ);

        ChangePermissionsAction action =
                new ChangePermissionsAction(adminGroup, node, userPermissions, groupPermissions);

        RecordingConnectionHandler handler = new RecordingConnectionHandler(null);
        try (MockedConstruction<PermissionSetter> setters =
                     Mockito.mockConstruction(PermissionSetter.class)) {
            withProxiedConnection(handler, () -> action.process(node, password));

            // Exactly one permission setter is built for the password.
            Assertions.assertEquals(1, setters.constructed().size());
            PermissionSetter setter = setters.constructed().get(0);

            // Both maps are handed over as the snapshotted copies, and both
            // with overwrite requested so the wiped permissions are replaced
            // rather than merged with whatever is left.
            Mockito.verify(setter).storeUserPermissions(
                    Mockito.any(AccessControl.class), Mockito.eq(password),
                    Mockito.eq(Map.of(targetUser.getId(), PasswordPermission.MODIFY)),
                    Mockito.eq(true));
            Mockito.verify(setter).storeGroupPermissions(
                    Mockito.any(AccessControl.class), Mockito.eq(password),
                    Mockito.eq(Map.of(targetGroup.getId(), PasswordPermission.READ)),
                    Mockito.eq(true));
            Mockito.verifyNoMoreInteractions(setter);
        }

        Assertions.assertEquals(1, handler.commitCount,
                "The action should commit once the permissions are stored");
    }

    @Test
    public void testProcessRejectsObjectsThatAreNotPasswords()
            throws Exception {
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);
        HierarchyNode node =
                HierarchyNodeDAO.getInstance().getById(HierarchyNode.ROOT_NODE_ID);

        ChangePermissionsAction action = new ChangePermissionsAction(
                adminGroup, node, new HashMap<>(), new HashMap<>());

        AccessControledObject notAPassword = new AccessControledObject() {
            @Override
            public String getId() {
                return "not-a-password";
            }

            @Override
            public PublicKey getReadKey() {
                return null;
            }

            @Override
            public PrivateKey getModifyKey() {
                return null;
            }

            @Override
            public boolean isLoggable() {
                return false;
            }
        };

        // The action casts its object to Password up front, so anything
        // else fails fast rather than being silently ignored.
        Assertions.assertThrows(ClassCastException.class,
                () -> action.process(node, notAPassword));
    }

    @Test
    public void testConstructorWithNodeWithoutParentLeavesMapsUnchanged()
            throws Exception {
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);

        // The root node has no parent, so there is nothing to inherit.
        HierarchyNode root = HierarchyNodeDAO.getInstance().getById(HierarchyNode.ROOT_NODE_ID);
        Assertions.assertNull(root.getParentId());

        Map<String, PasswordPermission> userPermissions = new HashMap<>();
        userPermissions.put("some-user", PasswordPermission.MODIFY);
        Map<String, PasswordPermission> groupPermissions = new HashMap<>();

        new ChangePermissionsAction(adminGroup, root, userPermissions, groupPermissions);

        Assertions.assertEquals(Map.of("some-user", PasswordPermission.MODIFY), userPermissions);
        Assertions.assertTrue(groupPermissions.isEmpty());
    }

    @Test
    public void testConstructorRejectsNullPermissionMaps()
            throws Exception {
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);
        HierarchyNode root = HierarchyNodeDAO.getInstance().getById(HierarchyNode.ROOT_NODE_ID);

        Assertions.assertThrows(NullPointerException.class,
                () -> new ChangePermissionsAction(adminGroup, root, null, new HashMap<>()));
        Assertions.assertThrows(NullPointerException.class,
                () -> new ChangePermissionsAction(adminGroup, root, new HashMap<>(), null));
    }

    @Test
    public void testProcessPropagatesDeleteFailureWithoutCommitting()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);
        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);
        HierarchyNode node =
                HierarchyNodeDAO.getInstance().getById(HierarchyNode.ROOT_NODE_ID);

        User targetUser = createUser(adminGroup, runId + "u");
        Map<String, PasswordPermission> userPermissions = new HashMap<>();
        userPermissions.put(targetUser.getId(), PasswordPermission.MODIFY);

        ChangePermissionsAction action = new ChangePermissionsAction(
                adminGroup, node, userPermissions, new HashMap<>());

        RecordingConnectionHandler handler =
                new RecordingConnectionHandler("user_access_control");
        withProxiedConnection(handler, () -> {
            SQLException failure = Assertions.assertThrows(SQLException.class,
                    () -> action.process(node, password));
            Assertions.assertEquals("Injected delete failure", failure.getMessage(),
                    "The delete failure should be propagated to the caller");
            Assertions.assertEquals(0, handler.commitCount,
                    "Nothing should be committed when the delete fails");
            Assertions.assertEquals(1, handler.failedStatements,
                    "The delete should have been attempted exactly once");
        });
    }

    private User getAdminUser()
            throws SQLException, GeneralSecurityException {
        User admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");
        return admin;
    }

    private User createUser(final Group adminGroup, final String runId)
            throws GeneralSecurityException, NoSuchAlgorithmException, SQLException {
        String userName = "u" + runId;
        User user = new User(userName, "password", "User " + runId,
                userName + "@example.com");
        UserDAO.getInstance().write(user, adminGroup, "password");
        return user;
    }

    private Group createGroup(final User adminUser, final String runId)
            throws Exception {
        Group newGroup = GroupDAO.getInstance().create(adminUser, "g" + runId);
        return GroupDAO.getInstance().getByIdDecrypted(newGroup.getId(), adminUser);
    }

    private HierarchyNode storeNode(final String name, final String parentId)
            throws SQLException {
        HierarchyNode node =
                new HierarchyNode(name, parentId, HierarchyNode.CONTAINER_NODE);
        HierarchyNodeDAO.getInstance().store(node);
        return node;
    }

    private int countAccessControlRows(final String table, final String actorColumn,
                                       final String actorId, final String itemId)
            throws SQLException {
        String sql = "SELECT COUNT(*) FROM " + table
                + " WHERE " + actorColumn + " = ? AND item_id = ?";
        try (PreparedStatement ps =
                     BOMFactory.getCurrentConntection().prepareStatement(sql)) {
            ps.setString(1, actorId);
            ps.setString(2, itemId);
            try (ResultSet rs = ps.executeQuery()) {
                Assertions.assertTrue(rs.next());
                return rs.getInt(1);
            }
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, PasswordPermission> readPermissionMap(final ChangePermissionsAction action,
                                                              final String fieldName)
            throws NoSuchFieldException, IllegalAccessException {
        // The action holds no accessor for the permissions it snapshotted
        // in its constructor, so the defensive copy is read directly.
        Field field = ChangePermissionsAction.class.getDeclaredField(fieldName);
        field.setAccessible(true);
        return (Map<String, PasswordPermission>) field.get(action);
    }

    /**
     * Log handler capturing the records logged while an action runs.
     */

    private static final class CapturingHandler extends Handler {

        private final List<LogRecord> severeRecords = new ArrayList<>();

        @Override
        public void publish(final LogRecord record) {
            if (record.getLevel().intValue() >= Level.SEVERE.intValue()) {
                severeRecords.add(record);
            }
        }

        @Override
        public void flush() {
            // Nothing buffered.
        }

        @Override
        public void close() {
            // Nothing to release.
        }
    }

    /**
     * Swap the connection the DAOs draw from for a wrapping proxy while the
     * given body runs, restoring the real connection afterwards.
     */

    private void withProxiedConnection(final RecordingConnectionHandler handler,
                                       final ThrowingRunnable body)
            throws Exception {
        DatabaseAccessManager accessManager = BOMFactory.getInstance();
        Connection realConnection = accessManager.getConnection();
        handler.attach(realConnection);
        Connection proxiedConnection = (Connection) Proxy.newProxyInstance(
                Connection.class.getClassLoader(),
                new Class<?>[] { Connection.class },
                handler);

        Field connectionField = DatabaseAccessManager.class.getDeclaredField("connection");
        connectionField.setAccessible(true);
        connectionField.set(accessManager, proxiedConnection);
        try {
            body.run();
        } finally {
            connectionField.set(accessManager, realConnection);
        }
    }

    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    /**
     * Connection wrapper that counts commits and, when given a table name,
     * fails every statement deleting from that table — standing in for a
     * database that rejects the delete the action performs.
     */

    private static final class RecordingConnectionHandler implements InvocationHandler {

        private final String failingTable;

        private Connection delegate;

        private int commitCount;
        private int failedStatements;

        private RecordingConnectionHandler(final String failingTable) {
            this.failingTable = failingTable;
        }

        private void attach(final Connection delegate) {
            this.delegate = delegate;
        }

        @Override
        public Object invoke(final Object proxy, final Method method, final Object[] args)
                throws Throwable {
            String methodName = method.getName();
            if ("commit".equals(methodName)) {
                commitCount++;
                return method.invoke(delegate, args);
            }

            if (methodName.startsWith("prepareStatement")
                    && args != null && args.length > 0
                    && args[0] instanceof String) {
                String sql = ((String) args[0]).toLowerCase();
                if (failingTable != null
                        && sql.contains("delete") && sql.contains(failingTable)) {
                    return Proxy.newProxyInstance(
                            PreparedStatement.class.getClassLoader(),
                            new Class<?>[] { PreparedStatement.class },
                            new FailingStatementHandler());
                }
            }

            try {
                return method.invoke(delegate, args);
            } catch (InvocationTargetException e) {
                throw e.getCause();
            }
        }

        /**
         * Statement wrapper failing every execution with the injected
         * failure.
         */

        private final class FailingStatementHandler implements InvocationHandler {

            @Override
            public Object invoke(final Object proxy, final Method method, final Object[] args)
                    throws Throwable {
                String methodName = method.getName();
                if (methodName.startsWith("execute")) {
                    failedStatements++;
                    throw new SQLException("Injected delete failure");
                }
                if ("toString".equals(methodName)) {
                    return "FailingStatement";
                }
                if ("hashCode".equals(methodName)) {
                    return System.identityHashCode(proxy);
                }
                if ("equals".equals(methodName)) {
                    return proxy == (args == null ? null : args[0]);
                }
                return null;
            }
        }
    }
}