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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.RequestDispatcher;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for the navigation and error-handling contract that {@link
 * BaseServlet} provides to every servlet that extends it: the
 * {@code forwardTo}/{@code redirectTo} helpers, the {@code getErrorPage}
 * hook, and the catch-all in {@code service}.
 */
@ExtendWith(MockitoExtension.class)
public class BaseServletTests {

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;
    @Mock
    RequestDispatcher dispatcher;

    /**
     * A servlet with no error-page hook — only {@code doGet}, so it
     * exercises the catch-all in {@code service} without any of the new
     * API. This is the shape every pre-existing servlet had.
     */
    private static class PlainServlet extends BaseServlet {

        private ServletException servletFailure;

        @Override
        protected void doGet(final HttpServletRequest request, final HttpServletResponse response)
                throws ServletException {
            if (servletFailure != null) {
                throw servletFailure;
            }
        }

        @Override
        public void log(final String message, final Throwable t) {
            // No container in unit tests: GenericServlet.log would need an
            // initialised ServletConfig, which the container always provides
            // before service() in production but not here.
        }
    }

    /**
     * A servlet that publishes an error page through the {@code
     * getErrorPage} hook.
     */
    private static class HookedServlet extends BaseServlet {

        private String errorPage;
        private RuntimeException runtimeFailure;

        @Override
        protected String getErrorPage(final HttpServletRequest request) {
            return errorPage;
        }

        @Override
        protected void doGet(final HttpServletRequest request, final HttpServletResponse response) {
            if (runtimeFailure != null) {
                throw runtimeFailure;
            }
        }

        @Override
        public void log(final String message, final Throwable t) {
            // See PlainServlet.log.
        }
    }

    /**
     * A servlet that records what gets logged, so the tests can assert the
     * catch-all logs exactly once (without needing a servlet container).
     */
    private static class LoggingServlet extends BaseServlet {

        private final List<String> loggedMessages = new ArrayList<>();

        @Override
        protected void doGet(final HttpServletRequest request, final HttpServletResponse response) {
            throw new IllegalStateException("kaboom");
        }

        @Override
        public void log(final String message, final Throwable t) {
            loggedMessages.add(message);
        }
    }

    @Test
    public void forwardToForwardsToTheGivenPath() throws Exception {
        PlainServlet servlet = new PlainServlet();
        when(request.getRequestDispatcher("/admin/add_authsource_configure.jsp")).thenReturn(dispatcher);

        servlet.forwardTo(request, response, "/admin/add_authsource_configure.jsp");

        verify(dispatcher).forward(request, response);
    }

    @Test
    public void redirectToPrefixesTheContextPath() throws Exception {
        PlainServlet servlet = new PlainServlet();
        when(request.getContextPath()).thenReturn("/eps");

        servlet.redirectTo(request, response, "/admin/ViewGroups");

        verify(response).sendRedirect("/eps/admin/ViewGroups");
    }

    @Test
    public void servicePublishesTheErrorPageAsARequestAttribute() throws Exception {
        HookedServlet servlet = new HookedServlet();
        servlet.errorPage = "/admin/AuthSources";
        when(request.getMethod()).thenReturn("GET");

        servlet.service(request, response);

        verify(request).setAttribute("error_page", "/admin/AuthSources");
    }

    @Test
    public void serviceWithoutAnErrorPageLeavesTheAttributeUnset() throws Exception {
        HookedServlet servlet = new HookedServlet();
        when(request.getMethod()).thenReturn("GET");

        servlet.service(request, response);

        verify(request, never()).setAttribute(anyString(), any());
    }

    @Test
    public void escapingServletExceptionIsTurnedIntoARedirectToTheDefaultPage() throws Exception {
        PlainServlet servlet = new PlainServlet();
        servlet.servletFailure = new ServletException("boom");
        when(request.getMethod()).thenReturn("GET");
        when(request.getContextPath()).thenReturn("/eps");
        when(request.getRequestURI()).thenReturn("/eps/system/ChangePassword");
        when(request.getSession(true)).thenReturn(session);

        servlet.service(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE, "boom");
        verify(response).sendRedirect("/eps" + BaseServlet.DEFAULT_URL);
    }

    @Test
    public void escapingRuntimeExceptionIsTurnedIntoARedirectToTheErrorPage() throws Exception {
        HookedServlet servlet = new HookedServlet();
        servlet.errorPage = "/admin/AuthSources";
        servlet.runtimeFailure = new IllegalStateException("kaboom");
        when(request.getMethod()).thenReturn("GET");
        when(request.getContextPath()).thenReturn("/eps");
        when(request.getSession(true)).thenReturn(session);

        servlet.service(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE, "kaboom");
        verify(response).sendRedirect("/eps/admin/AuthSources");
    }

    @Test
    public void escapingExceptionIsLoggedOnceWithTheRequestUri() throws Exception {
        LoggingServlet servlet = new LoggingServlet();
        when(request.getMethod()).thenReturn("GET");
        when(request.getContextPath()).thenReturn("/eps");
        when(request.getRequestURI()).thenReturn("/eps/system/SearchServlet");
        when(request.getSession(true)).thenReturn(session);

        servlet.service(request, response);

        assertEquals(1, servlet.loggedMessages.size());
        assertTrue(servlet.loggedMessages.get(0).contains("/eps/system/SearchServlet"));
    }

    @Test
    public void escapingExceptionIsRethrownWhenTheResponseIsAlreadyCommitted() throws Exception {
        PlainServlet servlet = new PlainServlet();
        servlet.servletFailure = new ServletException("boom");
        when(request.getMethod()).thenReturn("GET");
        when(response.isCommitted()).thenReturn(true);

        assertThrows(ServletException.class, () -> servlet.service(request, response));

        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void committedResponseGuardsTheSameExceptionInstance() throws Exception {
        // Sanity: the rethrow above preserves the original exception rather
        // than wrapping it in something else.
        PlainServlet servlet = new PlainServlet();
        ServletException original = new ServletException("boom");
        servlet.servletFailure = original;
        when(request.getMethod()).thenReturn("GET");
        when(response.isCommitted()).thenReturn(true);

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.service(request, response));

        assertSame(original, thrown);
    }
}