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

import javax.security.auth.callback.*;
import java.util.Arrays;

/**
 * The JAAS callback handler.
 *
 * <p>The password is kept as the characters it arrived in: a login credential
 * that becomes a {@code String} cannot be erased afterwards, and this process
 * is expected to run for weeks. Nothing done here copies it into one.</p>
 */

public final class WebLoginCallbackHandler implements CallbackHandler, AutoCloseable {

    /**
     * The username for this callback handler.
     */

    private final String username;

    /**
     * The password for this callback handler.
     */

    private final char[] password;

    /**
     * Constructor. Stores information.
     *
     * @param newUsername The username to store.
     * @param newPassword The password to store. The array belongs to this
     *        handler from here: it is never copied into a {@code String}, and
     *        {@link #close()} erases it, so a caller that did not mean to hand
     *        it over should pass a copy.
     */

    public WebLoginCallbackHandler(final String newUsername, final char[] newPassword) {
        username = newUsername;
        password = newPassword;
    }

    /**
     * Handle the callbacks for the authenticator.
     *
     * @param callbacks
     *            The array of callbacks that need to be satisfied.
     *
     * @throws UnsupportedCallbackException Thrown if a callback is passed that is not known.
     */

    public void handle(final Callback[] callbacks)
            throws UnsupportedCallbackException {
        for (Callback thisCallback : callbacks) {
            switch (thisCallback) {
                case NameCallback nameCallback -> nameCallback.setName(username);
                case PasswordCallback passwordCallback -> passwordCallback.setPassword(password);
                default -> throw new UnsupportedCallbackException(thisCallback,
                        "Unsupported Callback.");
            }
        }

    }

    /**
     * Erases the password this handler was given.
     *
     * <p>Nothing about a login that has already happened depends on the array:
     * {@code PasswordCallback} clones the password on the way in and hands out a
     * clone on the way out, so a login module never sees this one. It exists so
     * that the caller which allocated the password can destroy it, rather than
     * leaving a user's credential readable in the heap for the life of the
     * process.</p>
     */
    @Override
    public void close() {
        if (password != null) {
            Arrays.fill(password, '\0');
        }
    }

}
