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
import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.ConfigurationOption;
import com.enterprisepasswordsafe.database.dbpool.DatabasePoolFactory;
import com.enterprisepasswordsafe.engine.Repositories;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.sql.SQLException;
import java.sql.Statement;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Test cases for {@link SchemaVersion#update()} covering every table that
 * makes up the schema.
 *
 * <p>{@code create()} and {@code update()} used to keep separate
 * hand-written lists of tables and had drifted: seven tables (the hierarchy
 * access-control tables, the three integration-module tables, IP zones and
 * password history) were registered for fresh installs but skipped during
 * upgrades, so databases upgraded in place never got those tables created
 * or migrated. Both operations now iterate a single {@code TABLES} list;
 * this test fails if any of those tables is ever dropped from upgrades
 * again.
 */
public class SchemaVersionUpgradeTest {

    /**
     * Tables that update() used to skip entirely. These are recreated by
     * their table's createTableIfNotPresent() upgrade step, so dropping
     * them simulates a database that predates them.
     */
    private static final String[] PREVIOUSLY_SKIPPED_TABLES = {
            "hierarchy_access_control",
            "hierarchy_group_access_control",
            "intmodules",
            "intmodules_scripts",
            "intmodules_conf",
            "ip_zones",
    };

    @BeforeAll
    public static void initialise()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @BeforeEach
    public void setTestMockRepositories() {
        // The embedded test pool is created directly by
        // TestJDBCConfiguration rather than through DatabasePoolFactory, so
        // the factory reports itself unconfigured. SchemaVersion.update()
        // treats an unconfigured factory as "no database yet" and would call
        // create(); force it to report configured so the upgrade path runs
        // against the real embedded database.
        DatabasePoolFactory databasePoolFactory = mock(DatabasePoolFactory.class);
        when(databasePoolFactory.isConfigured()).thenReturn(true);
        Repositories.databasePoolFactory = databasePoolFactory;
    }

    @Test
    public void testUpdateRecreatesTablesMissingFromLegacyDatabase()
            throws Exception {
        // Simulate a database upgraded from a schema that predates the
        // seven previously-skipped tables: drop six of them outright and
        // drop a column of the seventh (password_history upgrades are
        // column-level), then mark the schema as a legacy date-based
        // version so that update() applies every upgrade step.
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement()) {
            for (String table : PREVIOUSLY_SKIPPED_TABLES) {
                stmt.executeUpdate("DROP TABLE " + table);
            }
            stmt.executeUpdate("ALTER TABLE password_history DROP COLUMN password_data");
        }

        ConfigurationDAO.getInstance().set(ConfigurationOption.SCHEMA_VERSION,
                Long.toString(SchemaVersion.SCHEMA_20041114));

        new SchemaVersion().update();

        for (String table : PREVIOUSLY_SKIPPED_TABLES) {
            Assertions.assertDoesNotThrow(
                    () -> queryTable(table),
                    () -> "SchemaVersion.update() did not recreate " + table);
        }
        Assertions.assertDoesNotThrow(
                () -> queryColumn("password_history", "password_data"),
                () -> "SchemaVersion.update() did not restore the password_data column");

        Assertions.assertEquals(SchemaVersion.CURRENT_SCHEMA,
                ConfigurationDAO.getInstance().getLongValue(ConfigurationOption.SCHEMA_VERSION));
    }

    private static void queryTable(final String table) throws SQLException {
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement();
             var rs = stmt.executeQuery("SELECT * FROM " + table)) {
            Assertions.assertNotNull(rs.getMetaData());
        }
    }

    private static void queryColumn(final String table, final String column) throws SQLException {
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement();
             var rs = stmt.executeQuery("SELECT " + column + " FROM " + table)) {
            Assertions.assertNotNull(rs.getMetaData());
        }
    }
}
