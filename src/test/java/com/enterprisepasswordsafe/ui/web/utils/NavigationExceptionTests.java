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

import org.junit.jupiter.api.Test;

import javax.servlet.RequestDispatcher;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for the shared navigation handling: a NavigationException's
 * declared action decides whether the request is redirected (with the
 * context path prefixed) or forwarded, and the exception itself is an
 * unchecked type so helpers can raise it without throws-clause
 * pollution.
 */

public class NavigationExceptionTests {

    @Test
    public void testForwardActionForwardsToTheDestination() throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpServletResponse response = mock(HttpServletResponse.class);
        RequestDispatcher dispatcher = mock(RequestDispatcher.class);
        when(request.getRequestDispatcher("/system/ra_reason.jsp")).thenReturn(dispatcher);

        ServletUtils.getInstance().handleNavigation(request, response,
                new NavigationException(NavigationException.Action.FORWARD, "/system/ra_reason.jsp"));

        verify(request).getRequestDispatcher("/system/ra_reason.jsp");
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void testRedirectActionRedirectsToTheContextPathPrefixedDestination() throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpServletResponse response = mock(HttpServletResponse.class);
        when(request.getContextPath()).thenReturn("/eps");

        ServletUtils.getInstance().handleNavigation(request, response,
                new NavigationException(NavigationException.Action.REDIRECT, "/Login"));

        verify(response).sendRedirect("/eps/Login");
        verify(request, never()).getRequestDispatcher(anyString());
    }

    @Test
    public void testNavigationExceptionIsUncheckedAndCarriesActionAndDestination() {
        NavigationException navigation =
                new NavigationException(NavigationException.Action.FORWARD, "/system/EditPassword");

        assertInstanceOf(RuntimeException.class, navigation);
        assertEquals(NavigationException.Action.FORWARD, navigation.getAction());
        assertEquals("/system/EditPassword", navigation.getDestination());
    }
}