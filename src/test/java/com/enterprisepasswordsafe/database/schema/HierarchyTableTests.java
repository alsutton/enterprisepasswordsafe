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
import com.enterprisepasswordsafe.database.DatabaseAccessManager;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Test cases for the hierarchy table's legacy-location migration, the
 * pre-201112 upgrade step that creates the hierarchy table and turns the
 * {@code passwords.location} values into hierarchy container and object
 * nodes.
 *
 * <p>The happy-path migration of actual rows is deliberately not covered
 * here: {@code migrateLocations()} dereferences its {@code lastLocation}
 * cursor before assigning it, so migrating a database that already holds
 * passwords fails with a wrapped {@link NullPointerException} (a regression
 * introduced when the reference comparison {@code lastLocation != name}
 * was replaced with {@code !lastLocation.equals(name)}). The tests below
 * therefore cover everything that is reachable without that defect: the
 * empty-database migration and both failure-handling paths of the step.
 */
public class HierarchyTableTests {

    @BeforeAll
    public static void initialise()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @Test
    public void testMigrateLocationsWithNoRowsPerformsNoInserts()
            throws Exception {
        // Simulate a database that predates the hierarchy table: drop it,
        // then run the upgrade step from a legacy schema version. The step
        // must recreate the table; with an empty passwords table there is
        // nothing to migrate, so no rows may be inserted.
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement()) {
            stmt.executeUpdate("DROP TABLE hierarchy");
        }

        HierarchyTable.getInstance().updateSchema(
                SchemaVersion.normalizeSchemaVersion(SchemaVersion.SCHEMA_20041114));

        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement();
             ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM hierarchy")) {
            Assertions.assertTrue(rs.next());
            Assertions.assertEquals(0, rs.getInt(1),
                    "migrateLocations() inserted rows even though passwords had none");
        }
    }

    @Test
    public void testSqlExceptionDuringMigrationIsPreserved()
            throws Exception {
        // A SQLException raised by the migration SQL must be propagated
        // unchanged: the migration must not disguise the original database
        // error behind its own wrapper.
        SQLException dbFailure = new SQLException("insert into hierarchy failed");
        Connection failingConnection = mock(Connection.class);
        when(failingConnection.prepareStatement(anyString())).thenThrow(dbFailure);

        SQLException thrown = Assertions.assertThrows(SQLException.class,
                () -> invokeMigrateLocations(failingConnection));

        Assertions.assertSame(dbFailure, thrown,
                "the original SQLException must be preserved, not wrapped");
    }

    @Test
    public void testUnexpectedFailureDuringMigrationIsWrapped()
            throws Exception {
        // Any other failure must be wrapped in a SQLException that names
        // the migration step and keeps the original error as its cause.
        IllegalStateException driverFailure = new IllegalStateException("unexpected driver failure");
        Connection failingConnection = mock(Connection.class);
        when(failingConnection.prepareStatement(anyString()))
                .thenReturn(mock(PreparedStatement.class));
        when(failingConnection.createStatement()).thenThrow(driverFailure);

        SQLException thrown = Assertions.assertThrows(SQLException.class,
                () -> invokeMigrateLocations(failingConnection));

        Assertions.assertEquals("Error migrating password locations", thrown.getMessage());
        Assertions.assertSame(driverFailure, thrown.getCause(),
                "the wrapping SQLException must carry the original failure as its cause");
    }

    /**
     * Runs the private migrateLocations() upgrade step against the given
     * connection, swapping it into the thread's DatabaseAccessManager for
     * the duration of the call (the same technique SchemaTableTests uses to
     * guard the connection used by the schema tables).
     */
    private static void invokeMigrateLocations(final Connection connection)
            throws Exception {
        DatabaseAccessManager accessManager = BOMFactory.getInstance();
        Field connectionField = DatabaseAccessManager.class.getDeclaredField("connection");
        connectionField.setAccessible(true);
        Connection realConnection = accessManager.getConnection();
        connectionField.set(accessManager, connection);
        try {
            Method migrateLocations = HierarchyTable.class.getDeclaredMethod("migrateLocations");
            migrateLocations.setAccessible(true);
            try {
                migrateLocations.invoke(HierarchyTable.getInstance());
            } catch (InvocationTargetException e) {
                Throwable cause = e.getCause();
                if (cause instanceof Exception exception) {
                    throw exception;
                }
                throw e;
            }
        } finally {
            connectionField.set(accessManager, realConnection);
        }
    }
}