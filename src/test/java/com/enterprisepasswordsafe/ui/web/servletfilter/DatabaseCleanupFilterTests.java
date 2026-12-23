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

package com.enterprisepasswordsafe.ui.web.servletfilter;

import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.database.dbpool.DatabasePoolFactory;
import com.enterprisepasswordsafe.engine.Repositories;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Test cases for {@link DatabaseCleanupFilter}: an open transaction must
 * be rolled back (not committed) when the filtered request failed, and
 * committed on the clean path.
 */
public class DatabaseCleanupFilterTests {

    @BeforeAll
    public static void initialise()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    private DatabasePoolFactory originalPoolFactory;

    @BeforeEach
    public void reportTheTestPoolAsConfigured() {
        // forceTestingConfiguration() registers the "pwsafe" pool with
        // the DBCP driver directly, without going through the factory
        // singleton, so the factory would report "not configured" and
        // the filter would skip its cleanup entirely. Tell the truth.
        originalPoolFactory = Repositories.databasePoolFactory;
        Repositories.databasePoolFactory = new DatabasePoolFactory() {
            @Override
            public boolean isConfigured() {
                return true;
            }
        };
    }

    @AfterEach
    public void restorePoolFactory() {
        Repositories.databasePoolFactory = originalPoolFactory;
    }

    @Test
    public void testOpenTransactionIsRolledBackWhenTheRequestFails()
            throws Exception {
        FilterChain chain = chainLeavingOpenTransaction("cleanup_rollback_probe", true);

        assertThrows(ServletException.class,
                () -> new DatabaseCleanupFilter().doFilter(Mockito.mock(ServletRequest.class),
                        Mockito.mock(ServletResponse.class), chain));

        // The uncommitted insert must have been rolled back, not
        // committed by the cleanup filter: the request failed, so its
        // partial work must not be persisted.
        assertEquals(0, countRows("cleanup_rollback_probe"));
    }

    @Test
    public void testOpenTransactionIsCommittedWhenTheRequestSucceeds()
            throws Exception {
        FilterChain chain = chainLeavingOpenTransaction("cleanup_commit_probe", false);

        new DatabaseCleanupFilter().doFilter(Mockito.mock(ServletRequest.class),
                Mockito.mock(ServletResponse.class), chain);

        // The clean path keeps its existing behaviour: an open
        // transaction left by request code is committed when the
        // connection is cleaned up.
        assertEquals(1, countRows("cleanup_commit_probe"));
    }

    /**
     * A chain that opens a transaction, inserts a row and leaves the
     * transaction open, optionally failing like a servlet that threw
     * part-way through a multi-write operation.
     */
    private static FilterChain chainLeavingOpenTransaction(final String propertyName, final boolean fail) {
        return (request, response) -> {
            try {
                Connection connection = BOMFactory.getCurrentConntection();
                connection.setAutoCommit(false);
                try (PreparedStatement ps = connection.prepareStatement(
                        "INSERT INTO configuration (property_name, property_value) VALUES (?, ?)")) {
                    ps.setString(1, propertyName);
                    ps.setString(2, "x");
                    ps.executeUpdate();
                }
            } catch (SQLException e) {
                throw new ServletException(e);
            }
            if (fail) {
                throw new ServletException("Simulated request failure");
            }
        };
    }

    private static int countRows(final String propertyName)
            throws SQLException {
        Connection connection = BOMFactory.getCurrentConntection();
        if (!connection.getAutoCommit()) {
            // Normalise the (pooled) connection back to auto-commit so
            // the assertion query is not left inside a transaction.
            connection.setAutoCommit(true);
        }
        try (Statement stmt = connection.createStatement();
             ResultSet rs = stmt.executeQuery(
                     "SELECT COUNT(*) FROM configuration WHERE property_name = '" + propertyName + "'")) {
            rs.next();
            return rs.getInt(1);
        }
    }
}