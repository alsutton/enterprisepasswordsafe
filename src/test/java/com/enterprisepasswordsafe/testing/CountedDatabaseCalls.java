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

package com.enterprisepasswordsafe.testing;

import com.enterprisepasswordsafe.database.BOMFactory;
import org.mockito.MockedStatic;
import org.mockito.stubbing.Answer;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.concurrent.atomic.AtomicInteger;

import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mockStatic;

/**
 * Counts the statements the application prepares against the database while a
 * block of code runs.
 *
 * <p>How many round trips a request makes is a property worth holding still: a
 * lookup added to an authentication path is a round trip added to every one of
 * them, and no other test says so when it happens. Every DAO asks
 * {@link BOMFactory} for its connection, so while the block runs the
 * connections handed out are wrapped to count each {@code prepareStatement}.
 * That counts what the application asks the database to do, which is the thing
 * that costs, rather than how often a Java method was entered.</p>
 */
public final class CountedDatabaseCalls {

    /**
     * The application code to count database calls for.
     */
    public interface Block {
        void run() throws Exception;
    }

    private CountedDatabaseCalls() {
        super();
    }

    /**
     * Runs the block and returns the number of statements prepared during it.
     */
    public static int statementsPreparedDuring(final Block block)
            throws Exception {
        AtomicInteger prepared = new AtomicInteger();

        Answer<Object> countedConnection = invocation -> countingConnection(prepared);
        try (MockedStatic<BOMFactory> bomFactory = mockStatic(BOMFactory.class, CALLS_REAL_METHODS)) {
            // Every DAO, plus the legacy spelling of the method name that some
            // of them still call.
            bomFactory.when(() -> BOMFactory.getCurrentConnection()).thenAnswer(countedConnection);
            bomFactory.when(() -> BOMFactory.getCurrentConntection()).thenAnswer(countedConnection);

            block.run();
        }

        return prepared.get();
    }

    /**
     * The thread's real connection, wrapped so that preparing a statement on it
     * is noticed. The real connection is reached through the access manager
     * rather than through {@link BOMFactory} itself, which is what is being
     * counted here.
     */
    private static Connection countingConnection(final AtomicInteger prepared)
            throws SQLException {
        Connection realConnection = BOMFactory.getInstance().getConnection();

        return (Connection) Proxy.newProxyInstance(
                CountedDatabaseCalls.class.getClassLoader(),
                new Class<?>[]{Connection.class},
                (proxy, method, args) -> {
                    if ("prepareStatement".equals(method.getName())) {
                        prepared.incrementAndGet();
                    }

                    try {
                        return method.invoke(realConnection, args);
                    } catch (InvocationTargetException ex) {
                        // The caller sees what the connection reported, not the
                        // reflection wrapper around it.
                        throw ex.getCause();
                    }
                });
    }
}
