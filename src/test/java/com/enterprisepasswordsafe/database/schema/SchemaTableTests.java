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
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;

/**
 * Test cases for the shared schema-table boilerplate: that every table
 * follows the DAO singleton idiom, and that the guard hoisted into
 * {@link AbstractTable#updateSchema(long)} keeps upgrades a no-op against
 * a database that is already at (or ahead of) the current schema.
 */
public class SchemaTableTests {

    @BeforeAll
    public static void initialise()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @Test
    public void testGetInstanceReturnsSharedInstances()
            throws Exception {
        // The tables are singletons, like the DAOs: getInstance() must
        // hand out the one shared instance rather than allocating a new
        // throwaway object per call (SchemaVersion.create()/update() used
        // to allocate 25/18 of them per boot).
        Assertions.assertSame(UsersTable.getInstance(), UsersTable.getInstance());
        Assertions.assertSame(UserAccessControl.getInstance(), UserAccessControl.getInstance());
        Assertions.assertSame(UserAccessRoles.getInstance(), UserAccessRoles.getInstance());
        Assertions.assertSame(UserIPZones.getInstance(), UserIPZones.getInstance());
        Assertions.assertSame(AuthenticationSourcesTable.getInstance(), AuthenticationSourcesTable.getInstance());
        Assertions.assertSame(ConfigurationTable.getInstance(), ConfigurationTable.getInstance());
        Assertions.assertSame(EventLogTable.getInstance(), EventLogTable.getInstance());
        Assertions.assertSame(GroupAccessControlTable.getInstance(), GroupAccessControlTable.getInstance());
        Assertions.assertSame(GroupAccessRolesTable.getInstance(), GroupAccessRolesTable.getInstance());
        Assertions.assertSame(GroupsTable.getInstance(), GroupsTable.getInstance());
        Assertions.assertSame(HierarchyAccessControlTable.getInstance(), HierarchyAccessControlTable.getInstance());
        Assertions.assertSame(HierarchyGroupAccessControlTable.getInstance(), HierarchyGroupAccessControlTable.getInstance());
        Assertions.assertSame(HierarchyPasswordDefaultsTable.getInstance(), HierarchyPasswordDefaultsTable.getInstance());
        Assertions.assertSame(HierarchyTable.getInstance(), HierarchyTable.getInstance());
        Assertions.assertSame(IntegrationModulesConfigurationTable.getInstance(), IntegrationModulesConfigurationTable.getInstance());
        Assertions.assertSame(IntegrationModulesScriptsTable.getInstance(), IntegrationModulesScriptsTable.getInstance());
        Assertions.assertSame(IntegrationModulesTable.getInstance(), IntegrationModulesTable.getInstance());
        Assertions.assertSame(IPZonesTable.getInstance(), IPZonesTable.getInstance());
        Assertions.assertSame(LocationsTable.getInstance(), LocationsTable.getInstance());
        Assertions.assertSame(MembershipTable.getInstance(), MembershipTable.getInstance());
        Assertions.assertSame(PasswordHistoryTable.getInstance(), PasswordHistoryTable.getInstance());
        Assertions.assertSame(PasswordRestrictionsTable.getInstance(), PasswordRestrictionsTable.getInstance());
        Assertions.assertSame(PasswordsTable.getInstance(), PasswordsTable.getInstance());
        Assertions.assertSame(RestrictedAccessApproversTable.getInstance(), RestrictedAccessApproversTable.getInstance());
        Assertions.assertSame(RestrictedAccessRequestsTable.getInstance(), RestrictedAccessRequestsTable.getInstance());

        // The registry must hold those same shared instances, so that the
        // tables used to create and upgrade the schema are the singletons.
        for (AbstractTable table : SchemaVersion.TABLES) {
            Method getInstance = table.getClass().getDeclaredMethod("getInstance");
            getInstance.setAccessible(true);
            Assertions.assertSame(getInstance.invoke(null), table,
                    () -> "The registry entry for " + table.getTableName()
                            + " is not the shared instance returned by getInstance()");
        }
    }

    @Test
    public void testUpdateSchemaIsNoOpWhenSchemaIsCurrent()
            throws Exception {
        // The guard is a final template method on AbstractTable, so every
        // table skips its upgrades when the database is already at the
        // current schema — no table-specific guard can be forgotten. Run
        // every registered table against a connection that fails the test
        // if a single statement is prepared or created.
        DatabaseAccessManager accessManager = BOMFactory.getInstance();
        Connection realConnection = accessManager.getConnection();

        NoSqlConnectionHandler handler = new NoSqlConnectionHandler(realConnection);
        Connection guardedConnection = (Connection) Proxy.newProxyInstance(
                Connection.class.getClassLoader(),
                new Class<?>[] { Connection.class },
                handler);

        Field connectionField = DatabaseAccessManager.class.getDeclaredField("connection");
        connectionField.setAccessible(true);
        connectionField.set(accessManager, guardedConnection);
        try {
            for (AbstractTable table : SchemaVersion.TABLES) {
                table.updateSchema(SchemaVersion.CURRENT_SCHEMA);
                table.updateSchema(SchemaVersion.CURRENT_SCHEMA + 1);
            }
        } finally {
            connectionField.set(accessManager, realConnection);
        }
    }

    /**
     * Invocation handler that delegates everything to the real connection
     * but throws if the code under test tries to execute any SQL.
     */

    private static final class NoSqlConnectionHandler implements InvocationHandler {

        private final Connection delegate;

        private NoSqlConnectionHandler(final Connection delegate) {
            this.delegate = delegate;
        }

        @Override
        public Object invoke(final Object proxy, final Method method, final Object[] args)
                throws Throwable {
            String methodName = method.getName();
            if (methodName.startsWith("prepareStatement")
                    || methodName.startsWith("prepareCall")
                    || methodName.startsWith("createStatement")) {
                throw new SQLException("SQL was executed against a database that is"
                        + " already at schema " + SchemaVersion.CURRENT_SCHEMA
                        + "; the AbstractTable.updateSchema guard should have"
                        + " prevented it");
            }

            try {
                return method.invoke(delegate, args);
            } catch (InvocationTargetException e) {
                throw e.getCause();
            }
        }
    }
}