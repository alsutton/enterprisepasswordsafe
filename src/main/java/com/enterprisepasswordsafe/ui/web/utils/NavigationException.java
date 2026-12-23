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

package com.enterprisepasswordsafe.ui.web.utils;

/**
 * Signals that request processing should stop and the response should
 * navigate to another resource. The action carried with the exception
 * states how: an HTTP redirect (the destination is relative to the
 * request's context path) or a server-side forward (the destination
 * keeps the current request's attributes, so pages that depend on
 * attributes the thrower has just set must use FORWARD).
 *
 * <p>This replaces the former RedirectException/ForwardException pair,
 * which both extended Throwable purely to dodge catch (Exception)
 * clauses and whose names did not match what the catch sites actually
 * did with them. Extending RuntimeException keeps the unwind-to-the-
 * handler control flow without polluting every helper's signature with
 * throws clauses.</p>
 *
 * @see ServletUtils#handleNavigation
 */

public class NavigationException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /**
     * How the navigation described by a NavigationException is performed.
     */

    public enum Action {
        /**
         * Send an HTTP redirect to the destination (prefixed with the
         * request's context path). The destination is fetched with a
         * fresh request, so only session-stored state survives.
         */
        REDIRECT,

        /**
         * Forward to the destination within the current request, keeping
         * all request attributes the thrower has set.
         */
        FORWARD
    }

    private final Action action;
    private final String destination;

    public NavigationException(final Action action, final String destination) {
        super("Navigate (" + action + ") to " + destination);
        this.action = action;
        this.destination = destination;
    }

    public Action getAction() {
        return action;
    }

    public String getDestination() {
        return destination;
    }
}