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

import java.io.IOException;
import java.util.logging.Logger;

import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

/**
 * Filter that guards an area of the UI behind a role flag stored in the
 * session.
 *
 * <p>This replaces the former near-identical {@code AdminFilter} and
 * {@code SubadminFilter} pair, which differed only in the session
 * attribute they required and the area name in the denial log message.
 * One instance is declared per protected area in {@code web.xml}:
 *
 * <pre>
 * &lt;filter&gt;
 *   &lt;filter-name&gt;AdminFilter&lt;/filter-name&gt;
 *   &lt;filter-class&gt;com.enterprisepasswordsafe.ui.web.servletfilter.RoleFilter&lt;/filter-class&gt;
 *   &lt;init-param&gt;
 *     &lt;param-name&gt;requiredSessionAttribute&lt;/param-name&gt;
 *     &lt;param-value&gt;user_is_admin&lt;/param-value&gt;
 *   &lt;/init-param&gt;
 *   &lt;init-param&gt;
 *     &lt;param-name&gt;areaName&lt;/param-name&gt;
 *     &lt;param-value&gt;admin&lt;/param-value&gt;
 *   &lt;/init-param&gt;
 * &lt;/filter&gt;
 * </pre>
 */
public final class RoleFilter implements Filter {

    /**
     * Name of the init-param holding the session attribute that must be
     * present for the request to be allowed through (e.g.
     * {@code user_is_admin} or {@code user_is_subadmin}).
     */
    public static final String REQUIRED_SESSION_ATTRIBUTE_PARAM = "requiredSessionAttribute";

    /**
     * Name of the init-param holding the human-readable name of the
     * protected area, used in the denial log message.
     */
    public static final String AREA_NAME_PARAM = "areaName";

    private String requiredSessionAttribute;
    private String areaName;

    /**
     * Initialise the filter from its web.xml init-params. Fails fast if
     * either parameter is missing, so a misconfigured deployment cannot
     * silently guard nothing.
     *
     * @param config The configuration of the filter.
     */
    @Override
    public void init(final FilterConfig config) {
        requiredSessionAttribute = config.getInitParameter(REQUIRED_SESSION_ATTRIBUTE_PARAM);
        areaName = config.getInitParameter(AREA_NAME_PARAM);

        if (requiredSessionAttribute == null || requiredSessionAttribute.isEmpty()) {
            throw new IllegalStateException(
                    "RoleFilter requires the '" + REQUIRED_SESSION_ATTRIBUTE_PARAM + "' init-param");
        }

        if (areaName == null || areaName.isEmpty()) {
            throw new IllegalStateException(
                    "RoleFilter requires the '" + AREA_NAME_PARAM + "' init-param");
        }
    }

    /**
     * Allow the request through only if the session carries the required
     * role flag; otherwise respond 403 and log the attempt.
     *
     * @see javax.servlet.Filter#doFilter(javax.servlet.ServletRequest,
     *      javax.servlet.ServletResponse, javax.servlet.FilterChain)
     */
    @Override
    public void doFilter(ServletRequest request, ServletResponse response,
            FilterChain next) throws IOException, ServletException {
        HttpServletRequest req = (HttpServletRequest) request;
        HttpServletResponse res = (HttpServletResponse) response;

        HttpSession session = req.getSession();
        boolean hasRequiredRole = (session.getAttribute(requiredSessionAttribute) != null);
        if (!hasRequiredRole) {
            Logger.getAnonymousLogger().warning(
                    "Denied attempt to access " + areaName + " area " + req.getRequestURL());
            res.sendError(HttpServletResponse.SC_FORBIDDEN);
            return;
        }

        next.doFilter(request, response);
    }

    /**
     * @see javax.servlet.Filter#destroy()
     */
    @Override
    public void destroy() {
        // No long-lasting resources.
    }
}