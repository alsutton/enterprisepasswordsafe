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

package com.enterprisepasswordsafe.ui.web.servlets;

import com.enterprisepasswordsafe.database.HierarchyNode;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.ui.web.utils.ServletUtils;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.RequestDispatcher;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for the node ID lookup in {@link SearchServlet}. The servlet now
 * goes through {@link ServletUtils#getNodeId}, so a node ID supplied with
 * the search request takes precedence over the session's current node,
 * while a session-only value is still used when the request carries none.
 *
 * <p>
 * The "searchAll" request attribute is the observable: it is set only when
 * the node ID could not be resolved to a hierarchy node.
 * </p>
 */
@ExtendWith(MockitoExtension.class)
public class SearchServletTests {

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;
    @Mock
    RequestDispatcher dispatcher;

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    /**
     * A node ID supplied with the request must win over the session's
     * current node. The session holds a node that does not exist, so the
     * pre-fix behaviour (session only) falls back to "search all"; the
     * fixed behaviour finds the root node named by the parameter instead.
     *
     * <p>
     * The two nodeId stubs are lenient because the pre-fix servlet reads
     * only the session value and the post-fix servlet reads only the
     * parameter — each stub is live for exactly one of the behaviours.
     * </p>
     */
    @Test
    public void parameterNodeIdOverridesTheSessionNodeId() throws Exception {
        User admin = adminUser();
        when(request.getSession(false)).thenReturn(session);
        when(session.getAttribute(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE))
                .thenReturn(admin);
        lenient().when(session.getAttribute(ServletUtils.NODE_ID_PARAMETER))
                .thenReturn("no-such-node");
        lenient().when(request.getParameter(ServletUtils.NODE_ID_PARAMETER))
                .thenReturn(HierarchyNode.ROOT_NODE_ID);
        when(request.getRequestDispatcher("/system/adv_search.jsp"))
                .thenReturn(dispatcher);

        new SearchServlet().doPost(request, response);

        verify(request, never()).setAttribute("searchAll", Boolean.TRUE);
        verify(dispatcher).forward(request, response);
    }

    /**
     * Characterisation: with no parameter or attribute, the session's node
     * ID is still used, and a resolvable one does not trigger the
     * "search all" fallback. Passes both before and after the fix.
     */
    @Test
    public void sessionNodeIdIsUsedWhenNoParameterIsSupplied() throws Exception {
        User admin = adminUser();
        when(request.getSession(false)).thenReturn(session);
        when(session.getAttribute(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE))
                .thenReturn(admin);
        when(session.getAttribute(ServletUtils.NODE_ID_PARAMETER))
                .thenReturn(HierarchyNode.ROOT_NODE_ID);
        when(request.getRequestDispatcher("/system/adv_search.jsp"))
                .thenReturn(dispatcher);

        new SearchServlet().doPost(request, response);

        verify(request, never()).setAttribute("searchAll", Boolean.TRUE);
        verify(dispatcher).forward(request, response);
    }

    private User adminUser() throws Exception {
        User admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");
        return admin;
    }
}