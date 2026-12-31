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

package com.enterprisepasswordsafe.engine.jaas;

import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.security.auth.Subject;
import javax.security.auth.login.FailedLoginException;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for {@link DatabaseLoginModule}'s authentication failure contract.
 */
public class DatabaseLoginModuleTests {

    private static final String INVALID_CREDENTIALS_MESSAGE =
            "The details specified were not correct";

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @Test
    public void incorrectPasswordRetainsFailedLoginException() {
        DatabaseLoginModule module = moduleWithCredentials("admin", "incorrect");

        FailedLoginException failure = assertThrows(FailedLoginException.class, module::login);

        assertEquals(FailedLoginException.class, failure.getClass());
        assertEquals(INVALID_CREDENTIALS_MESSAGE, failure.getMessage());
        assertFalse(module.loginOK);
    }

    @Test
    public void unknownUserRetainsFailedLoginException() {
        DatabaseLoginModule module = moduleWithCredentials("no-such-user", "incorrect");

        FailedLoginException failure = assertThrows(FailedLoginException.class, module::login);

        assertEquals(FailedLoginException.class, failure.getClass());
        assertEquals(INVALID_CREDENTIALS_MESSAGE, failure.getMessage());
        assertFalse(module.loginOK);
    }

    @Test
    public void correctPasswordStillLogsIn() throws Exception {
        DatabaseLoginModule module = moduleWithCredentials("admin", "admin");

        assertTrue(module.login());
        assertTrue(module.loginOK);
    }

    private static DatabaseLoginModule moduleWithCredentials(final String username,
                                                              final String password) {
        DatabaseLoginModule module = new DatabaseLoginModule();
        module.initialize(new Subject(),
                new WebLoginCallbackHandler(username, password.toCharArray()), Map.of(), Map.of());
        return module;
    }
}
