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

import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.when;

/**
 * Test cases for {@link UserDAO}.
 */
public class UserDAOTests {

    @BeforeAll
    public static void initialise()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @Test
    public void testDeleteRemovesMembershipsAndAccessControls()
            throws Exception {
        seedUserData("delete_user", "group_delete", "node_delete");

        UserDAO.getInstance().delete(mockUser("delete_user"));

        assertEquals(0, count("SELECT COUNT(*) FROM user_access_control WHERE user_id = 'delete_user'"));
        assertEquals(0, count("SELECT COUNT(*) FROM membership WHERE user_id = 'delete_user'"));
        assertEquals(0, count("SELECT COUNT(*) FROM hierarchy_access_control WHERE user_id = 'delete_user'"));
        assertEquals("D", string("SELECT disabled FROM application_users WHERE user_id = 'delete_user'"));
    }

    @Test
    public void testDeleteIsAtomicWhenACleanupStatementFails()
            throws Exception {
        seedUserData("atomic_user", "group_atomic", "node_atomic");

        // Make the second of the four cleanup statements (the
        // hierarchy_access_control delete) fail: with the statements
        // running outside a transaction, the user_access_control row
        // deleted by the first statement would already be committed,
        // leaving the user half-deleted. The whole sequence must roll
        // back instead.
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement()) {
            stmt.execute("DROP TABLE hierarchy_access_control");
        }

        try {
            assertThrows(SQLException.class,
                    () -> UserDAO.getInstance().delete(mockUser("atomic_user")));

            assertEquals(1, count("SELECT COUNT(*) FROM user_access_control WHERE user_id = 'atomic_user'"));
            assertEquals(1, count("SELECT COUNT(*) FROM membership WHERE user_id = 'atomic_user'"));
            assertNull(string("SELECT disabled FROM application_users WHERE user_id = 'atomic_user'"));
        } finally {
            // Recreate the table (column types as rendered by the
            // Derby DAL: TYPE_ID -> VARCHAR(20), TYPE_BLOB -> BLOB)
            // so later tests in this class see the normal schema.
            try (Statement stmt = BOMFactory.getCurrentConntection().createStatement()) {
                stmt.execute("CREATE TABLE hierarchy_access_control "
                        + "(node_id VARCHAR(20) NOT NULL, user_id VARCHAR(20), setting BLOB)");
            }
        }
    }

    private static User mockUser(final String userId) {
        User user = Mockito.mock(User.class);
        when(user.getId()).thenReturn(userId);
        return user;
    }

    private static void seedUserData(final String userId, final String groupId, final String nodeId)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO application_users (user_id, user_name, full_name) VALUES (?, ?, ?)")) {
            ps.setString(1, userId);
            ps.setString(2, userId);
            ps.setString(3, userId);
            ps.executeUpdate();
        }
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO user_access_control (user_id, item_id) VALUES (?, ?)")) {
            ps.setString(1, userId);
            ps.setString(2, "item_" + userId);
            ps.executeUpdate();
        }
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO membership (group_id, user_id) VALUES (?, ?)")) {
            ps.setString(1, groupId);
            ps.setString(2, userId);
            ps.executeUpdate();
        }
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO hierarchy_access_control (node_id, user_id) VALUES (?, ?)")) {
            ps.setString(1, nodeId);
            ps.setString(2, userId);
            ps.executeUpdate();
        }
    }

    private static int count(final String sql)
            throws SQLException {
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {
            rs.next();
            return rs.getInt(1);
        }
    }

    private static String string(final String sql)
            throws SQLException {
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {
            return rs.next() ? rs.getString(1) : null;
        }
    }
}