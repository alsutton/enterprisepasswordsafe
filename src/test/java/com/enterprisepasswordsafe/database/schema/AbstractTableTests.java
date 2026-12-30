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
import com.enterprisepasswordsafe.database.vendorspecific.DALInterface;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for the shared schema-table boilerplate in {@link AbstractTable}:
 * how {@code create()} propagates and wraps DAL failures, how
 * {@code createIfNotPresent()}, {@code createTableIfNotPresent()} and
 * {@code renameColumn()} decide whether there is work to do (via the
 * package-private column probe) and how each path wraps non-SQL errors.
 *
 * <p>The DAL and the connection are mocked so the tests pin the control
 * flow and the exact error messages without needing a database.
 */
public class AbstractTableTests {

    private static final String TABLE_NAME = "TestAbstractTable";

    /**
     * A minimal concrete table so the shared boilerplate can be exercised
     * without touching a registered (real) table.
     */
    private static final class TestTable extends AbstractTable {

        @Override
        public String getTableName() {
            return TABLE_NAME;
        }

        @Override
        ColumnSpecification[] getAllColumns() {
            return new ColumnSpecification[] {
                new ColumnSpecification("id", ColumnSpecification.TYPE_INT),
                new ColumnSpecification("name", ColumnSpecification.TYPE_SHORT_STRING),
            };
        }

        @Override
        IndexSpecification[] getAllIndexes() {
            return new IndexSpecification[0];
        }

        @Override
        protected void applyUpgrades(final long schemaID) {
            // No upgrades for the test table.
        }
    }

    /**
     * Stubs {@link BOMFactory} so the table under test talks to the given
     * DAL and column-probe connection.
     */
    private MockedStatic<BOMFactory> stubBom(final DALInterface dal,
            final Connection connection) {
        MockedStatic<BOMFactory> bom = mockStatic(BOMFactory.class);
        bom.when(BOMFactory::getDatabaseAbstractionLayer).thenReturn(dal);
        bom.when(BOMFactory::getCurrentConntection).thenReturn(connection);
        return bom;
    }

    /**
     * A connection whose column probe reports a single column with the
     * given name as rendered by the database (deliberately not the same
     * case as the queried name, to pin the case-insensitive comparison).
     */
    private Connection connectionWithColumn(final String renderedColumnName)
            throws SQLException {
        Connection connection = mock(Connection.class);
        Statement statement = mock(Statement.class);
        ResultSet resultSet = mock(ResultSet.class);
        ResultSetMetaData metaData = mock(ResultSetMetaData.class);
        when(connection.createStatement()).thenReturn(statement);
        when(statement.executeQuery(anyString())).thenReturn(resultSet);
        when(resultSet.getMetaData()).thenReturn(metaData);
        when(metaData.getColumnCount()).thenReturn(1);
        when(metaData.getColumnName(anyInt())).thenReturn(renderedColumnName);
        return connection;
    }

    /**
     * A connection whose column probe fails, as it would for a table or
     * column that does not exist: {@code columnExists()} must treat an
     * SQLException as "not there" rather than propagating it.
     */
    private Connection connectionWithFailingProbe() throws SQLException {
        Connection connection = mock(Connection.class);
        Statement statement = mock(Statement.class);
        when(connection.createStatement()).thenReturn(statement);
        when(statement.executeQuery(anyString()))
                .thenThrow(new SQLException("no such column"));
        return connection;
    }

    @Test
    public void createRethrowsSqlExceptionFromTheDal()
            throws Exception {
        DALInterface dal = mock(DALInterface.class);
        SQLException failure = new SQLException("the disk is on fire");
        doThrow(failure).when(dal).createTable(any(TableSpecification.class));

        try (MockedStatic<BOMFactory> bom = stubBom(dal, null)) {
            SQLException thrown = assertThrows(SQLException.class,
                    () -> new TestTable().create());
            assertSame(failure, thrown,
                    "A SQLException from the DAL must be rethrown unchanged");
        }
    }

    @Test
    public void createWrapsNonSqlDalFailures()
            throws Exception {
        DALInterface dal = mock(DALInterface.class);
        RuntimeException failure = new RuntimeException("boom");
        doThrow(failure).when(dal).createTable(any(TableSpecification.class));

        try (MockedStatic<BOMFactory> bom = stubBom(dal, null)) {
            SQLException thrown = assertThrows(SQLException.class,
                    () -> new TestTable().create());
            assertEquals("Exception creating " + TABLE_NAME, thrown.getMessage());
            assertSame(failure, thrown.getCause());
        }
    }

    @Test
    public void createIfNotPresentSkipsAnExistingColumn()
            throws Exception {
        DALInterface dal = mock(DALInterface.class);
        // The probe reports the column as "NAME" while the upgrade asks
        // about "name": the comparison must be case-insensitive.
        Connection connection = connectionWithColumn("NAME");

        try (MockedStatic<BOMFactory> bom = stubBom(dal, connection)) {
            new TestTable().createIfNotPresent(
                    new ColumnSpecification("name", ColumnSpecification.TYPE_SHORT_STRING));
        }

        verify(dal, never()).addColumn(anyString(), any(ColumnSpecification.class));
    }

    @Test
    public void createIfNotPresentAddsAMissingColumn()
            throws Exception {
        DALInterface dal = mock(DALInterface.class);
        ColumnSpecification column =
                new ColumnSpecification("notes", ColumnSpecification.TYPE_LONG_STRING);

        try (MockedStatic<BOMFactory> bom =
                stubBom(dal, connectionWithFailingProbe())) {
            new TestTable().createIfNotPresent(column);
        }

        verify(dal).addColumn(TABLE_NAME, column);
    }

    @Test
    public void createIfNotPresentWrapsNonSqlFailures()
            throws Exception {
        DALInterface dal = mock(DALInterface.class);
        RuntimeException failure = new RuntimeException("boom");
        ColumnSpecification column =
                new ColumnSpecification("notes", ColumnSpecification.TYPE_LONG_STRING);
        doThrow(failure).when(dal).addColumn(anyString(), any(ColumnSpecification.class));

        try (MockedStatic<BOMFactory> bom =
                stubBom(dal, connectionWithFailingProbe())) {
            SQLException thrown = assertThrows(SQLException.class,
                    () -> new TestTable().createIfNotPresent(column));
            assertEquals("Error enabling notes on " + TABLE_NAME, thrown.getMessage());
            assertSame(failure, thrown.getCause());
        }
    }

    @Test
    public void createIfNotPresentRethrowsSqlFailuresFromAddColumn()
            throws Exception {
        DALInterface dal = mock(DALInterface.class);
        SQLException failure = new SQLException("column already exists");
        ColumnSpecification column =
                new ColumnSpecification("notes", ColumnSpecification.TYPE_LONG_STRING);
        doThrow(failure).when(dal).addColumn(anyString(), any(ColumnSpecification.class));

        try (MockedStatic<BOMFactory> bom =
                stubBom(dal, connectionWithFailingProbe())) {
            SQLException thrown = assertThrows(SQLException.class,
                    () -> new TestTable().createIfNotPresent(column));
            assertSame(failure, thrown);
        }
    }

    @Test
    public void createTableIfNotPresentReturnsFalseForAnExistingIdColumn()
            throws Exception {
        DALInterface dal = mock(DALInterface.class);
        Connection connection = connectionWithColumn("ID");

        boolean created;
        try (MockedStatic<BOMFactory> bom = stubBom(dal, connection)) {
            created = new TestTable()
                    .createTableIfNotPresent(new ColumnSpecification("id",
                            ColumnSpecification.TYPE_INT));
        }

        assertFalse(created,
                "An existing id column means the table is already present");
        verify(dal, never()).createTable(any(TableSpecification.class));
    }

    @Test
    public void createTableIfNotPresentCreatesTheTableAndReturnsTrue()
            throws Exception {
        DALInterface dal = mock(DALInterface.class);

        boolean created;
        try (MockedStatic<BOMFactory> bom =
                stubBom(dal, connectionWithFailingProbe())) {
            created = new TestTable()
                    .createTableIfNotPresent(new ColumnSpecification("id",
                            ColumnSpecification.TYPE_INT));
        }

        assertTrue(created, "A missing id column means the table was created");
        verify(dal).createTable(any(TableSpecification.class));
    }

    @Test
    public void createTableIfNotPresentPropagatesTheWrappedCreateFailure()
            throws Exception {
        // create() already wraps non-SQL DAL failures into a SQLException,
        // so createTableIfNotPresent() must rethrow that wrapped exception
        // unchanged rather than wrapping it a second time.
        DALInterface dal = mock(DALInterface.class);
        RuntimeException failure = new RuntimeException("boom");
        doThrow(failure).when(dal).createTable(any(TableSpecification.class));

        try (MockedStatic<BOMFactory> bom =
                stubBom(dal, connectionWithFailingProbe())) {
            SQLException thrown = assertThrows(SQLException.class,
                    () -> new TestTable().createTableIfNotPresent(
                            new ColumnSpecification("id", ColumnSpecification.TYPE_INT)));
            assertEquals("Exception creating " + TABLE_NAME, thrown.getMessage());
            assertSame(failure, thrown.getCause());
        }
    }

    @Test
    public void renameColumnNoOpsWithoutThePasswordIdColumn()
            throws Exception {
        DALInterface dal = mock(DALInterface.class);

        try (MockedStatic<BOMFactory> bom =
                stubBom(dal, connectionWithFailingProbe())) {
            new TestTable().renameColumn(
                    new ColumnSpecification("password_id", ColumnSpecification.TYPE_ID));
        }

        verify(dal, never()).renameColumn(anyString(), anyString(), anyString(), anyInt());
    }

    @Test
    public void renameColumnRenamesThePasswordIdColumn()
            throws Exception {
        DALInterface dal = mock(DALInterface.class);
        Connection connection = connectionWithColumn("PASSWORD_ID");

        try (MockedStatic<BOMFactory> bom = stubBom(dal, connection)) {
            new TestTable().renameColumn(
                    new ColumnSpecification("owner_id", ColumnSpecification.TYPE_ID));
        }

        verify(dal).renameColumn(eq(TABLE_NAME), eq("password_id"),
                eq("owner_id"), eq(ColumnSpecification.TYPE_ID));
    }

    @Test
    public void renameColumnWrapsNonSqlFailures()
            throws Exception {
        DALInterface dal = mock(DALInterface.class);
        RuntimeException failure = new RuntimeException("boom");
        doThrow(failure).when(dal).renameColumn(anyString(), anyString(),
                anyString(), anyInt());

        try (MockedStatic<BOMFactory> bom =
                stubBom(dal, connectionWithColumn("PASSWORD_ID"))) {
            SQLException thrown = assertThrows(SQLException.class,
                    () -> new TestTable().renameColumn(
                            new ColumnSpecification("password_id", ColumnSpecification.TYPE_ID)));
            assertEquals("Error during column rename.", thrown.getMessage());
            assertSame(failure, thrown.getCause());
        }
    }

    @Test
    public void renameColumnRethrowsSqlFailures()
            throws Exception {
        DALInterface dal = mock(DALInterface.class);
        SQLException failure = new SQLException("rename denied");
        doThrow(failure).when(dal).renameColumn(anyString(), anyString(),
                anyString(), anyInt());

        try (MockedStatic<BOMFactory> bom =
                stubBom(dal, connectionWithColumn("PASSWORD_ID"))) {
            SQLException thrown = assertThrows(SQLException.class,
                    () -> new TestTable().renameColumn(
                            new ColumnSpecification("password_id", ColumnSpecification.TYPE_ID)));
            assertSame(failure, thrown);
        }
    }
}