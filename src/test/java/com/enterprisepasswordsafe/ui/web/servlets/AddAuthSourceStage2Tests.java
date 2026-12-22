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

import com.enterprisepasswordsafe.engine.jaas.EPSJAASConfiguration;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.RequestDispatcher;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link AddAuthSourceStage2}: the type-to-module lookup is now
 * delegated to {@code AuthenticationSourceModuleFactory}, and the
 * configuration form attributes are set via {@link AuthSourceFormSupport}.
 */
@ExtendWith(MockitoExtension.class)
public class AddAuthSourceStage2Tests {

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    RequestDispatcher dispatcher;

    /**
     * Characterisation: an unknown type must surface as the same
     * ServletException the servlet threw before the factory was introduced,
     * so ErrorCatcherFilter keeps rendering the same user-visible error.
     */
    @Test
    public void unknownSourceTypeBecomesAServletException() {
        when(request.getParameter("type")).thenReturn("NotAType");

        ServletException ex = assertThrows(ServletException.class,
                () -> new AddAuthSourceStage2().doGet(request, response));

        assertEquals("Unknown source type.", ex.getMessage());
    }

    /**
     * Characterisation: a known type must populate the configuration form
     * attributes and forward to the configuration page.
     */
    @Test
    public void knownTypeRendersTheConfigurationForm() throws Exception {
        when(request.getParameter("type"))
                .thenReturn(EPSJAASConfiguration.RFC2307_APPLICATION_CONFIGURATION);
        when(request.getRequestDispatcher("/admin/add_authsource_configure.jsp"))
                .thenReturn(dispatcher);

        new AddAuthSourceStage2().doGet(request, response);

        verify(request).setAttribute(eq("type"),
                eq(EPSJAASConfiguration.RFC2307_APPLICATION_CONFIGURATION));
        verify(request).setAttribute(eq("name"), eq(""));
        verify(request).setAttribute(eq("id"), eq(""));
        verify(request).setAttribute(eq("parameters"), any());
        verify(request).setAttribute(eq("notes"), any());
        verify(dispatcher).forward(request, response);
    }
}