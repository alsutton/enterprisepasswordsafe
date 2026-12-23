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

import java.sql.*;

public abstract class AbstractTable {

	public void create()
		throws SQLException {
		TableSpecification spec = new TableSpecification(getTableName());
		for(ColumnSpecification column : getAllColumns()) {
			spec.addColumnSpecification(column);
		}
		for(IndexSpecification index : getAllIndexes()) {
			spec.addIndexSpecification(index);
		}
		try {
			BOMFactory.getDatabaseAbstractionLayer().createTable(spec);
		} catch(SQLException sqle) {
			throw sqle;
		} catch(Exception ex) {
			throw new SQLException("Exception creating "+getTableName(), ex);
		}
	}

	/**
	 * Upgrade this table's schema from the given database schema version.
	 *
	 * <p>This is a final template method: the early-return guard for
	 * databases that are already at (or ahead of) the current schema lives
	 * here, once, so no table can forget it or guard differently. Tables
	 * implement {@link #applyUpgrades(long)} and need contain only the
	 * upgrade steps for versions older than the current one.
	 */

	public final void updateSchema(final long schemaID)
		throws SQLException {
		if(schemaID >= SchemaVersion.CURRENT_SCHEMA) {
			return;
		}

		applyUpgrades(schemaID);
	}

	/**
	 * Apply the upgrades this table needs to bring a database at
	 * {@code schemaID} — always a version older than the current schema —
	 * up to date.
	 */

	protected abstract void applyUpgrades(final long schemaID)
		throws SQLException;

	public abstract String getTableName();

	abstract ColumnSpecification[] getAllColumns();

	abstract IndexSpecification[] getAllIndexes();

	void createIfNotPresent(final ColumnSpecification column)
		throws SQLException {
		if(columnExists(column.getName())) {
			return;
		}

		try {
			BOMFactory.getDatabaseAbstractionLayer().addColumn(getTableName(), column);
		} catch(SQLException sqlex) {
			throw sqlex;
		} catch(Exception ex) {
			throw new SQLException("Error enabling "+column.getName()+" on "+getTableName(), ex);
		}
	}

	boolean createTableIfNotPresent(final ColumnSpecification idColumn)
		throws SQLException {

		if(columnExists(idColumn.getName())) {
			return false;
		}

		try {
			create();
			return true;
		} catch(SQLException sqlex) {
			throw sqlex;
		} catch(Exception ex) {
			throw new SQLException("Error creating "+getTableName(), ex);
		}
	}

	void renameColumn(final ColumnSpecification columnSpecification)
		throws SQLException {
		if(!columnExists("password_id")) {
			return;
		}

		try {
			BOMFactory.getDatabaseAbstractionLayer().renameColumn(getTableName(),
                    "password_id", columnSpecification.getName(), columnSpecification.getType() );
		} catch(SQLException sqlex) {
			throw sqlex;
		} catch(Exception ex) {
			throw new SQLException("Error during column rename.", ex);
		}
	}

	private boolean columnExists(final String name)
		throws SQLException {
		StringBuilder query = new StringBuilder(128);
		query.append("select ");
		query.append(name);
		query.append(" from ");
		query.append(getTableName());

		Connection conn = BOMFactory.getCurrentConntection();
		try(Statement stmt = conn.createStatement()) {
			try(ResultSet rs = stmt.executeQuery(query.toString())) {
				ResultSetMetaData rsm = rs.getMetaData();
				for(int i = 1 ; i <= rsm.getColumnCount() ; i++) {
					if(name.equalsIgnoreCase(rsm.getColumnName(i))) {
						return true;
					}
				}

				return false;
			}
		} catch(SQLException sqle) {
			return false;
		}
	}
}
