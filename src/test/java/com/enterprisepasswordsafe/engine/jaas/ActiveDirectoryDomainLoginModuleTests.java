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

import org.junit.jupiter.api.Test;

import javax.security.auth.Subject;
import javax.security.auth.callback.Callback;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.callback.NameCallback;
import javax.security.auth.callback.PasswordCallback;
import javax.security.auth.login.FailedLoginException;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Test cases for {@link ActiveDirectoryDomainLoginModule}.
 */
public class ActiveDirectoryDomainLoginModuleTests {

    @Test
    public void testLoginFailsWhenBindFails() {
        // Port 1 has nothing listening on it, so the LDAP bind fails
        // immediately with a connection refused error.
        Map<String, String> options = Map.of(
                ActiveDirectoryDomainLoginModule.DOMAIN_PARAMETERNAME, "example.com",
                ActiveDirectoryDomainLoginModule.DOMAIN_CONTROLLER_PARAMETERNAME, "localhost:1");

        ActiveDirectoryDomainLoginModule module = new ActiveDirectoryDomainLoginModule();
        module.initialize(new Subject(), usernamePasswordCallbackHandler(), Map.of(), options);

        // Regression: canBindTo() used to return true regardless of the bind
        // outcome, so login() reported success for a failed authentication
        // instead of throwing FailedLoginException.
        assertThrows(FailedLoginException.class, module::login);
    }

    private static CallbackHandler usernamePasswordCallbackHandler() {
        return callbacks -> {
            for (Callback callback : callbacks) {
                if (callback instanceof NameCallback nameCallback) {
                    nameCallback.setName("testuser");
                } else if (callback instanceof PasswordCallback passwordCallback) {
                    passwordCallback.setPassword("testpassword".toCharArray());
                }
            }
        };
    }
}