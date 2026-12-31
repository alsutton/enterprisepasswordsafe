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

package com.enterprisepasswordsafe.database.schema;

import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.database.HierarchyNode;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.HashMap;
import java.util.Map;

/**
 * Test cases for the legacy password-location migration in
 * {@link HierarchyTable}.
 *
 * <p>The migration runs when upgrading a database from a schema older
 * than {@link SchemaVersion#SCHEMA_201112}: it turns the free-text
 * {@code passwords.location} column into hierarchy container nodes, one
 * per distinct location, with an object node per password underneath.
 *
 * <p>Regression coverage for issue #369: the first row of a non-empty
 * {@code passwords} table used to dereference the still-null
 * {@code lastLocation} cursor, failing the whole upgrade with
 * {@code SQLException("Error migrating password locations")} caused by
 * a {@link NullPointerException}.
 */
public class HierarchyTableLocationMigrationTest {

    /** Any schema version older than SCHEMA_201112 triggers the migration. */
    private static final long PRE_HIERARCHY_SCHEMA = SchemaVersion.SCHEMA_201112 - 1;

    @BeforeAll
    public static void initialise()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @Test
    public void testMigrateLocationsHandlesFirstRowOfNonEmptyTable()
            throws Exception {
        resetToLegacyState();

        insertLegacyPassword("mig-pw-1", "/Servers/Web");
        insertLegacyPassword("mig-pw-2", "/Servers/Web");
        insertLegacyPassword("mig-pw-3", "/Databases");

        // Before the fix this threw SQLException("Error migrating
        // password locations") caused by a NullPointerException.
        HierarchyTable.getInstance().updateSchema(PRE_HIERARCHY_SCHEMA);

        Map<String, String> containers = queryToMap(
                "SELECT name, node_id FROM hierarchy"
                + " WHERE type = " + HierarchyNode.CONTAINER_NODE
                + " AND parent_id = '" + HierarchyNode.ROOT_NODE_ID + "'");
        Assertions.assertEquals(2, containers.size(),
                "One container per distinct location, hanging off the root");
        Assertions.assertTrue(containers.containsKey("/Servers/Web"));
        Assertions.assertTrue(containers.containsKey("/Databases"));

        Map<String, String> objects = queryToMap(
                "SELECT name, parent_id FROM hierarchy"
                + " WHERE type = " + HierarchyNode.OBJECT_NODE);

        Assertions.assertEquals(3, objects.size());
        // Passwords sharing a location share the same container node.
        Assertions.assertEquals(containers.get("/Servers/Web"), objects.get("mig-pw-1"));
        Assertions.assertEquals(containers.get("/Servers/Web"), objects.get("mig-pw-2"));
        Assertions.assertEquals(containers.get("/Databases"), objects.get("mig-pw-3"));
    }

    @Test
    public void testMigrateLocationsWithEmptyPasswordsTableSucceeds()
            throws Exception {
        resetToLegacyState();

        HierarchyTable.getInstance().updateSchema(PRE_HIERARCHY_SCHEMA);

        // The hierarchy table is recreated even with no rows to migrate.
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement();
             ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM hierarchy")) {
            Assertions.assertTrue(rs.next());
            Assertions.assertEquals(0, rs.getInt(1));
        }
    }

    /**
     * Drop the (current-schema) hierarchy table and clear the passwords
     * table so the legacy migration path runs from scratch.
     */
    private void resetToLegacyState() throws SQLException {
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement()) {
            stmt.executeUpdate("DROP TABLE hierarchy");
            stmt.executeUpdate("DELETE FROM passwords");
        }
    }

    private void insertLegacyPassword(final String passwordId, final String location)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO passwords (password_id, location) VALUES (?, ?)")) {
            ps.setString(1, passwordId);
            ps.setString(2, location);
            ps.executeUpdate();
        }
    }

    /**
     * Runs a two-column query and returns the first column mapped to the
     * second, for easy assertions.
     */
    private Map<String, String> queryToMap(final String sql)
            throws SQLException {
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {
            Map<String, String> result = new HashMap<>();
            while (rs.next()) {
                result.put(rs.getString(1), rs.getString(2));
            }
            return result;
        }
    }
}