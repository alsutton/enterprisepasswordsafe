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

import javax.servlet.http.HttpServletRequest;
import java.util.Set;

/**
 * Shared support for the authentication source configuration pages.
 *
 * <p>
 * The add and edit flows both render the same configuration form
 * (add_authsource_configure.jsp / edit_authsource_configure.jsp) from the
 * same set of request attributes, and both return users to the
 * authentication sources list; this class keeps those details in one place
 * instead of duplicated across the servlets.
 * </p>
 */
public final class AuthSourceFormSupport {

    /**
     * The page users are returned to after adding or editing an
     * authentication source, and when one cannot be loaded.
     */
    public static final String AUTH_SOURCES_PAGE = "/admin/AuthSources";

    private AuthSourceFormSupport() {
        // Static support class; not instantiable.
    }

    /**
     * Sets the request attributes the authentication source configuration
     * form consumes.
     *
     * @param request
     *            The request to set the attributes on.
     * @param type
     *            The JAAS type of the source.
     * @param name
     *            The name of the source.
     * @param id
     *            The id of the source.
     * @param parameters
     *            The configuration options to pre-populate the form with.
     * @param notes
     *            The configuration notes to display with the form.
     */
    public static void setConfigurationFormAttributes(final HttpServletRequest request,
            final String type, final String name, final String id,
            final Set<AuthenticationSourceConfigurationOption> parameters,
            final String notes) {
        request.setAttribute("type", type);
        request.setAttribute("name", name);
        request.setAttribute("id", id);
        request.setAttribute("parameters", parameters);
        request.setAttribute("notes", notes);
    }
}