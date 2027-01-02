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

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import javax.security.auth.callback.Callback;
import javax.security.auth.callback.NameCallback;
import javax.security.auth.callback.PasswordCallback;
import javax.security.auth.callback.UnsupportedCallbackException;

/**
 * Tests for the JAAS callback handler.
 *
 * <p>The interesting property is ownership of the password: a login reads a
 * credential that this process must not keep, so the handler is built on the
 * caller's characters and hands them out without ever making a {@code String} of
 * them. What it does to those characters afterwards — and, just as much, what it
 * must not do to a credential a login module already received — is what keeps a
 * login working while leaving nothing readable behind.</p>
 */
public class WebLoginCallbackHandlerTests {

    private static final String PASSWORD = "the-password";

    @Test
    public void testCredentialsAreHandedToTheCallbacks() throws Exception {
        WebLoginCallbackHandler handler =
                new WebLoginCallbackHandler("a-user", PASSWORD.toCharArray());

        NameCallback nameCallback = new NameCallback("Username");
        PasswordCallback passwordCallback = new PasswordCallback("Password", false);
        handler.handle(new Callback[]{nameCallback, passwordCallback});

        Assertions.assertEquals("a-user", nameCallback.getName());
        Assertions.assertArrayEquals(PASSWORD.toCharArray(), passwordCallback.getPassword(),
                "A login module must be given the password");
    }

    /**
     * Closing erases the array this handler was built on. It cannot unmake the
     * credential for a login that has already read one, because a
     * {@code PasswordCallback} clones on the way in and on the way out — which is
     * precisely what lets the caller destroy its copy the moment authentication
     * is over instead of holding a password for the life of the process.
     */
    @Test
    public void testClosingErasesThePasswordTheHandlerOwns() throws Exception {
        char[] password = PASSWORD.toCharArray();
        WebLoginCallbackHandler handler = new WebLoginCallbackHandler("a-user", password);

        PasswordCallback passwordCallback = new PasswordCallback("Password", false);
        handler.handle(new Callback[]{passwordCallback});

        handler.close();

        Assertions.assertArrayEquals(new char[password.length], password,
                "The characters this handler was given must be erased");
        Assertions.assertArrayEquals(PASSWORD.toCharArray(), passwordCallback.getPassword(),
                "A credential already handed to a login module must be unaffected");
    }

    @Test
    public void testACallbackThatIsNotCredentialsIsRefused() {
        WebLoginCallbackHandler handler = new WebLoginCallbackHandler("a-user", PASSWORD.toCharArray());

        Assertions.assertThrows(UnsupportedCallbackException.class,
                () -> handler.handle(new Callback[]{new Callback() { }}));
    }
}
