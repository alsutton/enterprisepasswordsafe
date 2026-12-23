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

package com.enterprisepasswordsafe.database.vendorspecific;

import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.database.vendorspecific.implementations.ApacheDerbyDAL;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;

import java.sql.Connection;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;

/**
 * Tests that a DAL never holds on to a database connection.
 *
 * <p>The DAL used to latch whichever connection it saw first (either via
 * setConnection or via its lazy getConnection path), so after a pool
 * reconnection replaced the {@link BOMFactory} connection the cached DAL
 * kept the closed one and every subsequent schema operation failed with
 * "connection closed". getConnection must now resolve the current
 * connection every time.
 */
public class AbstractDALConnectionTests {

    @Test
    public void testGetConnectionAlwaysUsesCurrentConnection() throws Exception {
        DALInterface dal = new ApacheDerbyDAL();
        Connection firstConnection = mock(Connection.class);
        Connection replacementConnection = mock(Connection.class);

        try (MockedStatic<BOMFactory> bomFactory = mockStatic(BOMFactory.class)) {
            bomFactory.when(BOMFactory::getCurrentConntection)
                    .thenReturn(firstConnection, replacementConnection);

            Assertions.assertSame(firstConnection, dal.getConnection());

            // The pool has reconnected and BOMFactory now hands out a new
            // connection; the DAL must not keep serving the stale one.
            Assertions.assertSame(replacementConnection, dal.getConnection());
        }
    }
}