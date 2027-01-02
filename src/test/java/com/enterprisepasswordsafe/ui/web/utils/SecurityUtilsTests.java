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

import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.ui.web.servlets.LoginAuthenticationServlet;
import org.junit.jupiter.api.Test;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for the web layer's idea of who is logged in.
 *
 * <p>The one that matters here is what happens on the way out. A logged-in user
 * carries their decrypted access key, which is the key to every password they can
 * read; a session that is going away should not leave that key reachable in the
 * heap of a process that runs for weeks.</p>
 */
public class SecurityUtilsTests {

    @Test
    public void clearingTheLoggedInUserDestroysTheirAccessKey() {
        User loggedUser = mock(User.class);
        HttpSession session = mock(HttpSession.class);
        HttpServletRequest request = mock(HttpServletRequest.class);

        when(request.getSession()).thenReturn(session);
        when(session.getAttribute(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE))
                .thenReturn(loggedUser);

        SecurityUtils.clearLoggedInUserDetails(request);

        verify(session).invalidate();
        verify(loggedUser).clearAccessKey();
    }

    /**
     * Clearing is also what the error filter calls after a request has gone
     * badly wrong, when there may be no logged-in user at all. Dropping the
     * session is still correct; reaching for a key that was never there is not.
     */
    @Test
    public void clearingWithoutALoggedInUserStillEndsTheSession() {
        HttpSession session = mock(HttpSession.class);
        HttpServletRequest request = mock(HttpServletRequest.class);

        when(request.getSession()).thenReturn(session);
        when(session.getAttribute(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE))
                .thenReturn(null);

        SecurityUtils.clearLoggedInUserDetails(request);

        verify(session).invalidate();
    }
}
