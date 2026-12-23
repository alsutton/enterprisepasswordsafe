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

package com.enterprisepasswordsafe.database;

import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.util.Set;

/**
 * Test cases for the access summaries built by
 * {@link UserAccessControlDAO#getSummaries(AccessControledObject)} and
 * {@link GroupAccessControlDAO#getSummaries(AccessControledObject)}: that
 * they reflect each actor's access and roles, and that they are computed
 * with one statement per table rather than two statements per actor.
 */
public class AccessSummariesTests extends EmbeddedDatabaseTestBase {

    @Test
    public void testUserSummariesReflectAccessAndRoles()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);

        // storeNewPassword() gives the admin user a full-access user access
        // control and the admin group a full-access group one.
        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);

        // A user with no access controls at all.
        User noAccessUser = createUser(runId + "-none", "No Access User");

        // A user with a read-only access control (read key set, modify key
        // null) — inserted directly, since the summaries only look at the
        // null-ness of the keys, never their contents.
        User readOnlyUser = createUser(runId + "-readonly", "Read Only User");
        try (PreparedStatement ps = BOMFactory.getCurrentConntection()
                .prepareStatement("INSERT INTO user_access_control"
                        + "(user_id, item_id, rkey, mkey) VALUES (?, ?, ?, ?)")) {
            ps.setString(1, readOnlyUser.getId());
            ps.setString(2, passwordId);
            ps.setBytes(3, new byte[] { 1, 2, 3 });
            ps.setBytes(4, null);
            ps.executeUpdate();
        }

        // An approver role for the admin user.
        UserAccessRoleDAO.getInstance().create(
                passwordId, adminUser.getId(), AccessRole.APPROVER_ROLE);

        Set<AccessSummary> summaries =
                UserAccessControlDAO.getInstance().getSummaries(password);

        AccessSummary adminSummary = findSummary(summaries, adminUser.getId());
        Assertions.assertNotNull(adminSummary);
        Assertions.assertTrue(adminSummary.isReadable());
        Assertions.assertTrue(adminSummary.isModifiable());
        Assertions.assertTrue(adminSummary.isRestrictedAccessApprover(),
                "The approver role should be reflected in the summary");
        Assertions.assertFalse(adminSummary.isHistoryViewer());

        AccessSummary noAccessSummary = findSummary(summaries, noAccessUser.getId());
        Assertions.assertNotNull(noAccessSummary);
        Assertions.assertFalse(noAccessSummary.isReadable());
        Assertions.assertFalse(noAccessSummary.isModifiable());
        Assertions.assertFalse(noAccessSummary.isRestrictedAccessApprover());
        Assertions.assertFalse(noAccessSummary.isHistoryViewer());

        AccessSummary readOnlySummary = findSummary(summaries, readOnlyUser.getId());
        Assertions.assertNotNull(readOnlySummary);
        Assertions.assertTrue(readOnlySummary.isReadable(),
                "A row with a read key should be readable");
        Assertions.assertFalse(readOnlySummary.isModifiable(),
                "A row without a modify key should not be modifiable");
    }

    @Test
    public void testGroupSummariesReflectAccessAndRoles()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);

        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);

        // A history-viewer role for the admin group.
        GroupAccessRoleDAO.getInstance().create(
                passwordId, adminGroup.getId(), AccessRole.HISTORYVIEWER_ROLE);

        Set<AccessSummary> summaries =
                GroupAccessControlDAO.getInstance().getSummaries(password);

        AccessSummary adminSummary = findSummary(summaries, adminGroup.getId());
        Assertions.assertNotNull(adminSummary);
        Assertions.assertTrue(adminSummary.isReadable());
        Assertions.assertTrue(adminSummary.isModifiable());
        Assertions.assertFalse(adminSummary.isRestrictedAccessApprover());
        Assertions.assertTrue(adminSummary.isHistoryViewer(),
                "The history-viewer role should be reflected in the summary");
    }

    @Test
    public void testSummariesUseConstantNumberOfStatements()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();

        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);

        // Extra actors so that a per-actor query pattern would be clearly
        // more expensive than the batched one: with the admin user and
        // group plus these, the old code would run 8 statements for the
        // user summaries and 4 for the group summaries.
        for (int i = 0; i < 3; i++) {
            createUser(runId + "-extra" + i, "Extra User " + i);
        }
        GroupDAO.getInstance().create(adminUser, "Extra Group " + runId);

        int userStatements = countAccessControlStatementsWhileRunning(
                "user_access_control", "user_access_roles",
                () -> UserAccessControlDAO.getInstance().getSummaries(password));
        Assertions.assertEquals(2, userStatements,
                "User summaries should use one statement per table, not one pair per user");

        int groupStatements = countAccessControlStatementsWhileRunning(
                "group_access_control", "group_access_roles",
                () -> GroupAccessControlDAO.getInstance().getSummaries(password));
        Assertions.assertEquals(2, groupStatements,
                "Group summaries should use one statement per table, not one pair per group");
    }

    private User createUser(final String userName, final String fullName)
            throws Exception {
        User user = new User(userName, "password", fullName, userName + "@example.com");
        Group adminGroup = new Group(Group.ADMIN_GROUP_ID, "Password Safe Administrators", true);
        UserDAO.getInstance().write(user, adminGroup, "password");
        return user;
    }

    private AccessSummary findSummary(final Set<AccessSummary> summaries, final String actorId) {
        for (AccessSummary summary : summaries) {
            if (summary.getId().equals(actorId)) {
                return summary;
            }
        }
        return null;
    }

    /**
     * Run the given action with the current database connection swapped for
     * a counting proxy, and return how many times statements touching the
     * named access-control tables were executed while it ran.
     *
     * <p>Executions are counted rather than statement preparations: the
     * per-actor pattern this guards against re-binds one statement per
     * actor and executes it once per actor, so it is the executions that
     * are the round trips.
     */

    private int countAccessControlStatementsWhileRunning(
            final String accessControlTable, final String accessRolesTable,
            final ThrowingRunnable action) throws Exception {
        DatabaseAccessManager accessManager = BOMFactory.getInstance();
        Connection realConnection = accessManager.getConnection();

        StatementCountingHandler handler =
                new StatementCountingHandler(realConnection, accessControlTable, accessRolesTable);
        Connection countingConnection = (Connection) Proxy.newProxyInstance(
                Connection.class.getClassLoader(),
                new Class<?>[] { Connection.class },
                handler);

        Field connectionField = DatabaseAccessManager.class.getDeclaredField("connection");
        connectionField.setAccessible(true);
        connectionField.set(accessManager, countingConnection);
        try {
            action.run();
        } finally {
            connectionField.set(accessManager, realConnection);
        }

        return handler.statementCount;
    }

    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    /**
     * Invocation handler that delegates everything to the real connection
     * but wraps statements whose SQL touches the given tables in a proxy
     * that counts their executions. Statements for anything else (the
     * actor listings, configuration reads) are not access-summary lookups
     * and are not counted.
     */

    private static final class StatementCountingHandler implements InvocationHandler {

        private final Connection delegate;
        private final String accessControlTable;
        private final String accessRolesTable;

        private int statementCount;

        private StatementCountingHandler(final Connection delegate,
                final String accessControlTable, final String accessRolesTable) {
            this.delegate = delegate;
            this.accessControlTable = accessControlTable;
            this.accessRolesTable = accessRolesTable;
        }

        @Override
        public Object invoke(final Object proxy, final Method method, final Object[] args)
                throws Throwable {
            if ("prepareStatement".equals(method.getName())
                    && args != null && args.length > 0 && args[0] instanceof String) {
                String sql = (String) args[0];
                PreparedStatement realStatement =
                        (PreparedStatement) method.invoke(delegate, args);
                if (realStatement == null
                        || !(sql.contains(accessControlTable) || sql.contains(accessRolesTable))) {
                    return realStatement;
                }

                return Proxy.newProxyInstance(
                        PreparedStatement.class.getClassLoader(),
                        new Class<?>[] { PreparedStatement.class },
                        new StatementExecutionCountingHandler(realStatement, this));
            }

            try {
                return method.invoke(delegate, args);
            } catch (InvocationTargetException e) {
                throw e.getCause();
            }
        }
    }

    /**
     * Invocation handler that delegates everything to a real prepared
     * statement but counts its executions (executeQuery, executeUpdate,
     * execute, executeBatch and friends).
     */

    private static final class StatementExecutionCountingHandler implements InvocationHandler {

        private final PreparedStatement delegate;
        private final StatementCountingHandler owner;

        private StatementExecutionCountingHandler(final PreparedStatement delegate,
                final StatementCountingHandler owner) {
            this.delegate = delegate;
            this.owner = owner;
        }

        @Override
        public Object invoke(final Object proxy, final Method method, final Object[] args)
                throws Throwable {
            if (method.getName().startsWith("execute")) {
                owner.statementCount++;
            }

            try {
                return method.invoke(delegate, args);
            } catch (InvocationTargetException e) {
                throw e.getCause();
            }
        }
    }
}
