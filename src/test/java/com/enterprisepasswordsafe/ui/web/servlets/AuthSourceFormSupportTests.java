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

import com.enterprisepasswordsafe.engine.jaas.AuthenticationSourceConfigurationOption;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.http.HttpServletRequest;

import java.util.HashSet;
import java.util.Set;

import static org.mockito.Mockito.verify;

/**
 * Tests for {@link AuthSourceFormSupport}: the configuration form must
 * receive all five attributes the JSPs consume.
 */
@ExtendWith(MockitoExtension.class)
public class AuthSourceFormSupportTests {

    @Mock
    HttpServletRequest request;

    @Test
    public void setsTheAttributesTheConfigurationFormConsumes() {
        Set<AuthenticationSourceConfigurationOption> parameters = new HashSet<>();

        AuthSourceFormSupport.setConfigurationFormAttributes(request, "LDAPBind",
                "My source", "src-1", parameters, "Some notes.");

        verify(request).setAttribute("type", "LDAPBind");
        verify(request).setAttribute("name", "My source");
        verify(request).setAttribute("id", "src-1");
        verify(request).setAttribute("parameters", parameters);
        verify(request).setAttribute("notes", "Some notes.");
    }
}