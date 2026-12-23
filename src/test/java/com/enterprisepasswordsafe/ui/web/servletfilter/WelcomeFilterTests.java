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

package com.enterprisepasswordsafe.ui.web.servletfilter;

import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import javax.servlet.FilterChain;
import javax.servlet.RequestDispatcher;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * Tests for {@link WelcomeFilter}.
 */
public class WelcomeFilterTests {

    @Test
    public void testTrailingSlashRequestsForwardToTheirOwnAreasWelcomePage()
            throws Exception {
        WelcomeFilter filter = new WelcomeFilter();
        ServletResponse response = Mockito.mock(HttpServletResponse.class);
        FilterChain chain = Mockito.mock(FilterChain.class);

        // The first trailing-slash request ever seen: /admin/.
        HttpServletRequest adminRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(adminRequest.getServletPath()).thenReturn("/admin/");
        RequestDispatcher adminDispatcher = Mockito.mock(RequestDispatcher.class);
        Mockito.when(adminRequest.getRequestDispatcher("/admin/index.jsp"))
                .thenReturn(adminDispatcher);

        // A later trailing-slash request in a different area: /system/.
        // Its own welcome page must be used, not whatever the first
        // request latched onto.
        HttpServletRequest systemRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(systemRequest.getServletPath()).thenReturn("/system/");
        RequestDispatcher systemDispatcher = Mockito.mock(RequestDispatcher.class);
        Mockito.when(systemRequest.getRequestDispatcher("/system/index.jsp"))
                .thenReturn(systemDispatcher);
        // If the filter reuses the first request's destination (the bug
        // this test pins down), the /system/ request would be forwarded
        // through this dispatcher instead.
        RequestDispatcher staleDispatcher = Mockito.mock(RequestDispatcher.class);
        Mockito.when(systemRequest.getRequestDispatcher("/admin/index.jsp"))
                .thenReturn(staleDispatcher);

        filter.doFilter(adminRequest, response, chain);
        filter.doFilter(systemRequest, response, chain);

        Mockito.verify(adminDispatcher).forward(adminRequest, response);
        Mockito.verify(systemDispatcher).forward(systemRequest, response);
        Mockito.verify(staleDispatcher, Mockito.never()).forward(Mockito.any(), Mockito.any());
        // Trailing-slash requests are forwarded, never passed down the chain.
        Mockito.verify(chain, Mockito.never()).doFilter(Mockito.any(), Mockito.any());
    }

    @Test
    public void testNonTrailingSlashRequestsPassDownTheChain()
            throws Exception {
        WelcomeFilter filter = new WelcomeFilter();
        HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
        Mockito.when(request.getServletPath()).thenReturn("/admin/Users");
        ServletResponse response = Mockito.mock(HttpServletResponse.class);
        FilterChain chain = Mockito.mock(FilterChain.class);

        filter.doFilter(request, response, chain);

        Mockito.verify(chain).doFilter(request, response);
        Mockito.verify(request, Mockito.never()).getRequestDispatcher(Mockito.anyString());
    }

    @Test
    public void testRootTrailingSlashForwardsToRootWelcomePage()
            throws Exception {
        WelcomeFilter filter = new WelcomeFilter();
        ServletResponse response = Mockito.mock(HttpServletResponse.class);
        FilterChain chain = Mockito.mock(FilterChain.class);

        HttpServletRequest rootRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(rootRequest.getServletPath()).thenReturn("/");
        RequestDispatcher rootDispatcher = Mockito.mock(RequestDispatcher.class);
        Mockito.when(rootRequest.getRequestDispatcher("/index.jsp"))
                .thenReturn(rootDispatcher);

        filter.doFilter(rootRequest, response, chain);

        Mockito.verify(rootDispatcher).forward(rootRequest, response);
    }
}
