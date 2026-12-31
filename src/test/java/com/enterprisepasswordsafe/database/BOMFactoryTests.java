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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.sql.Connection;

import static org.junit.jupiter.api.Assertions.assertSame;

/** Tests for the current-connection accessors on {@link BOMFactory}. */
public class BOMFactoryTests {

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @AfterEach
    public void closeCurrentConnection() {
        BOMFactory.closeCurrent();
    }

    @Test
    public void currentConnectionAliasAndLegacyMethodReturnTheSameConnection() throws Exception {
        Connection connection = BOMFactory.getCurrentConnection();
        try {
            assertSame(connection, BOMFactory.getCurrentConntection());
            assertSame(connection, BOMFactory.getInstance().getConnection());
        } finally {
            connection.close();
        }
    }
}
