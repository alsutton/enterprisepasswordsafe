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
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link ServletUtils} as the single owner of the nodeId lookup:
 * the documented precedence (request attribute, then request parameter,
 * then session attribute) and the session-only write path.
 */
@ExtendWith(MockitoExtension.class)
public class ServletUtilsTests {

    @Mock
    HttpServletRequest request;
    @Mock
    HttpSession session;

    private final ServletUtils servletUtils = ServletUtils.getInstance();

    /**
     * The session may hold a different value; the request parameter must
     * win. The session stubs are lenient because the parameter short-circuits
     * the lookup before the session is ever consulted.
     */
    @Test
    public void parameterOverridesTheSessionValue() {
        lenient().when(request.getSession(false)).thenReturn(session);
        lenient().when(session.getAttribute(ServletUtils.NODE_ID_PARAMETER))
                .thenReturn("session-node");
        when(request.getParameter(ServletUtils.NODE_ID_PARAMETER))
                .thenReturn("parameter-node");

        assertEquals("parameter-node", servletUtils.getNodeId(request));
    }

    /**
     * The parameter stub is lenient because the request attribute
     * short-circuits the lookup before the parameter is consulted.
     */
    @Test
    public void attributeOverridesTheParameter() {
        when(request.getAttribute(ServletUtils.NODE_ID_PARAMETER))
                .thenReturn("attribute-node");
        lenient().when(request.getParameter(ServletUtils.NODE_ID_PARAMETER))
                .thenReturn("parameter-node");

        assertEquals("attribute-node", servletUtils.getNodeId(request));
    }

    @Test
    public void fallsBackToTheSessionWhenNoParameterIsSupplied() {
        when(request.getSession(false)).thenReturn(session);
        when(session.getAttribute(ServletUtils.NODE_ID_PARAMETER))
                .thenReturn("session-node");

        assertEquals("session-node", servletUtils.getNodeId(request));
    }

    @Test
    public void emptyParameterFallsBackToTheSession() {
        when(request.getParameter(ServletUtils.NODE_ID_PARAMETER)).thenReturn("");
        when(request.getSession(false)).thenReturn(session);
        when(session.getAttribute(ServletUtils.NODE_ID_PARAMETER))
                .thenReturn("session-node");

        assertEquals("session-node", servletUtils.getNodeId(request));
    }

    @Test
    public void noSessionIsCreatedForALookup() {
        when(request.getSession(false)).thenReturn(null);

        assertNull(servletUtils.getNodeId(request));
    }

    @Test
    public void setCurrentNodeIdWritesToTheSessionAndReadsBack() {
        when(request.getSession()).thenReturn(session);

        servletUtils.setCurrentNodeId(request, "node-1");

        verify(session).setAttribute(ServletUtils.NODE_ID_PARAMETER, "node-1");

        when(request.getSession(false)).thenReturn(session);
        when(session.getAttribute(ServletUtils.NODE_ID_PARAMETER))
                .thenReturn("node-1");

        assertEquals("node-1", servletUtils.getNodeId(request));
    }
}