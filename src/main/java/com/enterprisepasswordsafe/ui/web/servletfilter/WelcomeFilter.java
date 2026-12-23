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

import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;

/**
 * Servlet used to redirect requests for page bases
 */

public final class WelcomeFilter implements Filter {
	/**
	 * The page for the welcome
	 */

	private static final String WELCOME_PAGE = "index.jsp";

	/**
	 * Initialise the filter by extracting the servlet context and storing it
	 * for later use.
	 *
	 * @param config The configuration of the filter.
	 */

	@Override
	public void init(FilterConfig config) {
		// Do nothing
	}

	/**
	 * Filter to check if the user needs to be bounced to a welcome page.
	 *
	 * @see javax.servlet.Filter#doFilter(javax.servlet.ServletRequest,
	 *      javax.servlet.ServletResponse, javax.servlet.FilterChain)
	 */

	@Override
	public void doFilter(ServletRequest request, ServletResponse response,
			FilterChain chain) throws IOException, ServletException {
		String path = ((HttpServletRequest) request).getServletPath();
		if (path.endsWith("/")) {
			// The destination is local to this request: a filter is a
			// singleton, so caching the first trailing-slash path would
			// send every later trailing-slash request — from any area —
			// to that same stale page.
			request.getRequestDispatcher(path + WELCOME_PAGE).forward(request, response);
		} else {
			chain.doFilter(request, response);
		}
	}

	/**
	 * @see javax.servlet.Filter#destroy()
	 */

	@Override
	public void destroy() {

	}
}
