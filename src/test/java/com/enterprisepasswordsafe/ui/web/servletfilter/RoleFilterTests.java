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

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link RoleFilter}, the web.xml-parameterised replacement for
 * the former AdminFilter/SubadminFilter pair.
 */
public class RoleFilterTests {

    private static RoleFilter filterRequiring(final String sessionAttribute,
            final String areaName) {
        final FilterConfig config = mock(FilterConfig.class);
        when(config.getInitParameter(RoleFilter.REQUIRED_SESSION_ATTRIBUTE_PARAM))
                .thenReturn(sessionAttribute);
        when(config.getInitParameter(RoleFilter.AREA_NAME_PARAM)).thenReturn(areaName);

        final RoleFilter filter = new RoleFilter();
        filter.init(config);
        return filter;
    }

    @Test
    public void testAllowsThroughWhenSessionHasTheRequiredAttribute() throws Exception {
        final HttpServletRequest request = mock(HttpServletRequest.class);
        final HttpServletResponse response = mock(HttpServletResponse.class);
        final FilterChain chain = mock(FilterChain.class);
        final HttpSession session = mock(HttpSession.class);
        when(request.getSession()).thenReturn(session);
        when(session.getAttribute("user_is_admin")).thenReturn(Boolean.TRUE);

        filterRequiring("user_is_admin", "admin").doFilter(request, response, chain);

        verify(chain).doFilter(request, response);
        verify(response, never()).sendError(anyInt());
    }

    @Test
    public void testDeniesWith403WhenSessionLacksTheRequiredAttribute() throws Exception {
        final HttpServletRequest request = mock(HttpServletRequest.class);
        final HttpServletResponse response = mock(HttpServletResponse.class);
        final FilterChain chain = mock(FilterChain.class);
        final HttpSession session = mock(HttpSession.class);
        when(request.getSession()).thenReturn(session);
        when(session.getAttribute("user_is_subadmin")).thenReturn(null);

        filterRequiring("user_is_subadmin", "subadmin").doFilter(request, response, chain);

        verify(chain, never()).doFilter(any(), any());
        verify(response).sendError(HttpServletResponse.SC_FORBIDDEN);
    }

    @Test
    public void testEachFilterOnlyChecksItsOwnAttribute() throws Exception {
        // The parameterisation must not leak between areas: a plain admin
        // (user_is_admin set) must not be let into a subadmin-guarded area
        // merely because the filter knows about admin flags.
        final HttpServletRequest request = mock(HttpServletRequest.class);
        final HttpServletResponse response = mock(HttpServletResponse.class);
        final FilterChain chain = mock(FilterChain.class);
        final HttpSession session = mock(HttpSession.class);
        when(request.getSession()).thenReturn(session);
        when(session.getAttribute("user_is_admin")).thenReturn(Boolean.TRUE);
        when(session.getAttribute("user_is_subadmin")).thenReturn(null);

        filterRequiring("user_is_subadmin", "subadmin").doFilter(request, response, chain);

        verify(chain, never()).doFilter(any(), any());
        verify(response).sendError(HttpServletResponse.SC_FORBIDDEN);
    }

    @Test
    public void testDeniesSessionWithoutAdminFlagOnAdminAreaFilter() throws Exception {
        // Issue #286: /admin/ViewSystem (and the rest of /admin/*) is
        // guarded by the RoleFilter instance requiring user_is_admin. A
        // session without that flag must be denied with 403 before the
        // chain — and therefore before the servlet touches any database
        // metadata — runs.
        final HttpServletRequest request = mock(HttpServletRequest.class);
        final HttpServletResponse response = mock(HttpServletResponse.class);
        final FilterChain chain = mock(FilterChain.class);
        final HttpSession session = mock(HttpSession.class);
        when(request.getSession()).thenReturn(session);
        when(session.getAttribute("user_is_admin")).thenReturn(null);

        filterRequiring("user_is_admin", "admin").doFilter(request, response, chain);

        verify(chain, never()).doFilter(any(), any());
        verify(response).sendError(HttpServletResponse.SC_FORBIDDEN);
    }

    @Test
    public void testInitFailsFastWithoutRequiredInitParams() {
        final FilterConfig noParams = mock(FilterConfig.class);
        when(noParams.getInitParameter(any())).thenReturn(null);

        Assertions.assertThrows(IllegalStateException.class,
                () -> new RoleFilter().init(noParams));

        final FilterConfig emptyAttribute = mock(FilterConfig.class);
        when(emptyAttribute.getInitParameter(RoleFilter.REQUIRED_SESSION_ATTRIBUTE_PARAM))
                .thenReturn("");
        when(emptyAttribute.getInitParameter(RoleFilter.AREA_NAME_PARAM))
                .thenReturn("admin");
        Assertions.assertThrows(IllegalStateException.class,
                () -> new RoleFilter().init(emptyAttribute));

        final FilterConfig emptyAreaName = mock(FilterConfig.class);
        when(emptyAreaName.getInitParameter(RoleFilter.REQUIRED_SESSION_ATTRIBUTE_PARAM))
                .thenReturn("user_is_admin");
        when(emptyAreaName.getInitParameter(RoleFilter.AREA_NAME_PARAM))
                .thenReturn("");
        Assertions.assertThrows(IllegalStateException.class,
                () -> new RoleFilter().init(emptyAreaName));
    }
}