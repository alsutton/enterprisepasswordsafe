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

import java.io.IOException;

import javax.servlet.ServletException;
import javax.servlet.ServletConfig;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * Servlet to forward every request to the JSP page named by the {@code jsp}
 * init-param.
 *
 * <p>
 * This replaces the cluster of single-purpose stub servlets whose entire job
 * was to forward to one JSP page. Each former stub is declared in
 * {@code web.xml} as a separate mapping of this class, with its target page
 * supplied as an init-param; the servlet names and URL patterns are unchanged,
 * so no links need updating.
 * </p>
 */
public final class ForwardToPageServlet extends BaseServlet {

    private static final long serialVersionUID = 6152874093318265471L;

    /**
     * The name of the init-param holding the webapp-relative path of the JSP
     * page to forward to.
     */
    public static final String JSP_PATH_PARAMETER = "jsp";

    /**
     * The JSP page to forward to, as supplied by the init-param.
     */
    private String jspPath;

    /**
     * Validates that the target page has been configured, so that a
     * misconfigured mapping fails at deployment time rather than on the first
     * request.
     *
     * @see javax.servlet.GenericServlet#init(javax.servlet.ServletConfig)
     */
    @Override
    public void init(final ServletConfig config) throws ServletException {
        super.init(config);

        jspPath = config.getInitParameter(JSP_PATH_PARAMETER);
        if (jspPath == null || jspPath.isBlank()) {
            throw new ServletException("The '" + JSP_PATH_PARAMETER
                    + "' init-param naming the JSP page to forward to is required.");
        }
    }

    /**
     * @see javax.servlet.http.HttpServlet#doGet(javax.servlet.http.HttpServletRequest,
     *      javax.servlet.http.HttpServletResponse)
     */
    @Override
    protected void doGet(final HttpServletRequest request,
            final HttpServletResponse response) throws ServletException,
            IOException {
        request.getRequestDispatcher(jspPath).forward(request, response);
    }

    /**
     * @see javax.servlet.http.HttpServlet#doPost(javax.servlet.http.HttpServletRequest,
     *      javax.servlet.http.HttpServletResponse)
     */
    @Override
    protected void doPost(final HttpServletRequest request,
            final HttpServletResponse response) throws ServletException,
            IOException {
        doGet(request, response);
    }

    /**
     * @see javax.servlet.Servlet#getServletInfo()
     */
    @Override
    public String getServletInfo() {
        return jspPath == null ? "Forwards requests to the JSP page named by the '"
                + JSP_PATH_PARAMETER + "' init-param."
                : "Forwards requests to " + jspPath + ".";
    }
}