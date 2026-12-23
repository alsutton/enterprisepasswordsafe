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

import com.enterprisepasswordsafe.engine.accesscontrol.UserAccessControl;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

/**
 * Test cases for the access-control-aware password listing in
 * {@link PasswordStoreManipulator}: which passwords a user can see, that
 * they come back decrypted, and that the access-control lookups behind the
 * listing are batched rather than performed per password.
 */
public class PasswordStoreManipulatorTests extends EmbeddedDatabaseTestBase {

    /**
     * Mirrors the expiry-details query: every password in the database,
     * with the fields needed to build a Password object.
     */

    private static final String ALL_PASSWORDS_SQL =
            "SELECT " + PasswordStoreManipulator.PASSWORD_FIELDS + " FROM passwords pass";

    @Test
    public void testGetMultipleReturnsAccessiblePasswordsAndSkipsInaccessible()
            throws SQLException, GeneralSecurityException, IOException {
        User adminUser = getAdminUser();
        String runId = Long.toString(System.nanoTime());

        // Three passwords the admin user holds an explicit user access
        // control for.
        List<String> userAccessIds = new ArrayList<>();
        List<String> userAccessUsernames = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            userAccessIds.add(PasswordTestUtils.createPassword(runId + i, adminUser));
            userAccessUsernames.add("u" + runId + i);
        }

        // One password reachable only through the admin group's group
        // access control: its user access control row is removed, so the
        // group route is the only one left.
        String groupAccessId = PasswordTestUtils.createPassword(runId + "3", adminUser);
        String groupAccessUsername = "u" + runId + "3";
        UserAccessControl uac = UserAccessControlDAO.getInstance().get(adminUser, groupAccessId);
        Assertions.assertNotNull(uac, "Fixture should start with a user access control");
        UserAccessControlDAO.getInstance().delete(uac);

        // One password with every access control removed: the admin user
        // has no route to it at all.
        String inaccessibleId = PasswordTestUtils.createPassword(runId + "4", adminUser);
        removeAccessControls(inaccessibleId);

        List<Password> results =
                PasswordDAO.getInstance().getMultiple(adminUser, ALL_PASSWORDS_SQL);

        List<String> resultIds = new ArrayList<>();
        for (Password result : results) {
            resultIds.add(result.getId());
        }

        for (int i = 0; i < userAccessIds.size(); i++) {
            Assertions.assertTrue(resultIds.contains(userAccessIds.get(i)),
                    "Password with explicit user access should be listed");
            Password found = findPassword(results, userAccessIds.get(i));
            Assertions.assertNotNull(found);
            // The username is only populated by decryption, so this also
            // proves the password properties were decrypted.
            Assertions.assertEquals(userAccessUsernames.get(i), found.getUsername());
        }

        Assertions.assertTrue(resultIds.contains(groupAccessId),
                "Password with group access only should be listed");
        Password groupAccessed = findPassword(results, groupAccessId);
        Assertions.assertNotNull(groupAccessed);
        Assertions.assertEquals(groupAccessUsername, groupAccessed.getUsername());

        Assertions.assertFalse(resultIds.contains(inaccessibleId),
                "Password with no access controls should not be listed");
    }

    @Test
    public void testGetMultipleBatchesAccessControlLookups()
            throws SQLException, GeneralSecurityException, IOException,
            IllegalAccessException, NoSuchFieldException {
        User adminUser = getAdminUser();
        String runId = Long.toString(System.nanoTime());

        // An 11-password fixture: ten the admin user holds explicit user
        // access controls for, and one with every access control removed.
        List<String> accessibleIds = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            accessibleIds.add(PasswordTestUtils.createPassword(runId + i, adminUser));
        }
        String inaccessibleId = PasswordTestUtils.createPassword(runId + "x", adminUser);
        removeAccessControls(inaccessibleId);

        // Restrict the listing to this test's fixture so that the
        // statement count does not depend on what other tests sharing this
        // JVM's in-memory database have created.
        StringBuilder sql = new StringBuilder(ALL_PASSWORDS_SQL);
        sql.append(" WHERE pass.password_id IN (");
        for (int i = 0; i < accessibleIds.size(); i++) {
            if (i > 0) {
                sql.append(", ");
            }
            sql.append('\'').append(accessibleIds.get(i)).append('\'');
        }
        sql.append(", '").append(inaccessibleId).append("')");

        int statementCount = countStatementsWhileRunning(() -> {
            List<Password> results =
                    PasswordDAO.getInstance().getMultiple(adminUser, sql.toString());
            Assertions.assertEquals(accessibleIds.size(), results.size(),
                    "All accessible fixture passwords should be listed");
        });

        // Access-control statements expected: one batched user-access-
        // control query, plus one each for the full-access and read-only
        // group-access-control passes over the single item left over. The
        // per-password path this replaced issued one user-access-control
        // statement per accessible password plus three for the inaccessible
        // one — 13 for this fixture. (Statements for the listing itself,
        // the permission-precedence configuration and the per-decryption
        // audit-level configuration are not access-control lookups and are
        // deliberately not counted.)
        Assertions.assertTrue(statementCount <= 4,
                "Access-control lookups should be batched, not per-password, but "
                        + statementCount + " access-control statements were executed "
                        + "for " + (accessibleIds.size() + 1) + " passwords");
    }

    private void removeAccessControls(final String itemId) throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection()
                .prepareStatement("DELETE FROM user_access_control WHERE item_id = ?")) {
            ps.setString(1, itemId);
            ps.executeUpdate();
        }

        try (PreparedStatement ps = BOMFactory.getCurrentConntection()
                .prepareStatement("DELETE FROM group_access_control WHERE item_id = ?")) {
            ps.setString(1, itemId);
            ps.executeUpdate();
        }
    }

    private Password findPassword(final List<Password> passwords, final String id) {
        for (Password password : passwords) {
            if (password.getId().equals(id)) {
                return password;
            }
        }
        return null;
    }

    /**
     * Run the given action with the current database connection swapped for
     * a counting proxy, and return how many access-control statements were
     * executed while it ran.
     */

    private int countStatementsWhileRunning(final ThrowingRunnable action)
            throws SQLException, GeneralSecurityException, IOException,
            IllegalAccessException, NoSuchFieldException {
        DatabaseAccessManager accessManager = BOMFactory.getInstance();
        Connection realConnection = accessManager.getConnection();

        StatementCountingHandler handler = new StatementCountingHandler(realConnection);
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
        void run() throws SQLException, GeneralSecurityException, IOException;
    }

    /**
     * Invocation handler that delegates everything to the real connection
     * but counts statements that touch the access-control tables. Other
     * statements (the listing itself, configuration reads) are not
     * access-control lookups and are not counted.
     */

    private static final class StatementCountingHandler implements InvocationHandler {

        private final Connection delegate;

        private int statementCount;

        private StatementCountingHandler(final Connection delegate) {
            this.delegate = delegate;
        }

        @Override
        public Object invoke(final Object proxy, final Method method, final Object[] args)
                throws Throwable {
            String methodName = method.getName();
            if (methodName.startsWith("prepareStatement")) {
                Object sql = args != null && args.length > 0 ? args[0] : null;
                if (sql instanceof String
                        && (((String) sql).contains("user_access_control")
                        || ((String) sql).contains("group_access_control"))) {
                    statementCount++;
                }
            } else if (methodName.startsWith("createStatement")) {
                // No SQL text to inspect; count it to be conservative.
                statementCount++;
            }

            try {
                return method.invoke(delegate, args);
            } catch (InvocationTargetException e) {
                throw e.getCause();
            }
        }
    }
}