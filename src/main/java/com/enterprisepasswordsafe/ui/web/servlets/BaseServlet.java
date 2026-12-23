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

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

import com.enterprisepasswordsafe.ui.web.utils.ServletPaths;
import com.enterprisepasswordsafe.ui.web.utils.ServletUtils;


/**
 * Base Servlet providing methods used by multiple servlets.
 *
 * <p>Subclasses get three things for free:</p>
 *
 * <ul>
 * <li>{@link #forwardTo} and {@link #redirectTo} for navigation, so call
 * sites don't hand-roll {@code getRequestDispatcher(...).forward(...)} or
 * remember to prefix redirects with the context path;</li>
 * <li>a {@link #getErrorPage} hook replacing the hand-written
 * {@code request.setAttribute("error_page", ...)} ritual — the attribute is
 * set automatically before {@code doGet}/{@code doPost} run, and read by
 * {@code ErrorCatcherFilter} (and by the catch-all in {@link
 * #service}) to decide where to land the user when something goes
 * wrong;</li>
 * <li>a catch-all in {@link #service}: any exception escaping
 * {@code doGet}/{@code doPost} is logged once, translated into an error
 * message via {@code ServletUtils.generateErrorMessage}, and the user is
 * redirected to the error page (or {@link #DEFAULT_URL}) instead of seeing
 * a container error page.</li>
 * </ul>
 *
 * @author Al Sutton
 */

public abstract class BaseServlet extends HttpServlet {

    /**
	 *
	 */
	private static final long serialVersionUID = -8090411218896250706L;

	/**
     * The default URL to send people to.
     */

    public static final String DEFAULT_URL = ServletPaths.getExplorerPath();

    /**
     * The attribute for the page title.
     */

    public static final String PAGE_TITLE_ATTRIBUTE = "page.title";

    /**
     * The attribute name for messages indicating success.
     */

    public static final String MESSAGE_ATTRIBUTE = "message";

    /**
     * The attribute name for messages indicating success.
     */

    public static final String ERROR_ATTRIBUTE = "error";

    /**
     * The attribute used to store the authentication sources list.
     */

    public static final String AUTH_SOURCE_LIST_ATTRIBUTE = "auth_list";

    /**
     * The attribute used to store the authentication source.
     */

    public static final String AUTH_SOURCE_ATTRIBUTE = "auth_source";

    /**
     * The parameter name used to pass information about the next page to visit.
     */

    public static final String NEXT_PAGE_PARAMETER = "next_page";

    /**
     * The attribute used to store a list of nodes.
     */

    public static final String NODE_LIST_PARAMETER = "node_list";

    /**
     * The attribute used to store the parents of a particular node.
     */
    public static final String NODE_PARENTAGE = "node_parents";

    /**
     * The parameter name used to hold dates and times.
     */

    public static final String DATE_TIME_PARAMETER = "dt";

    /**
     * The attribute used to store the children of a particular node.
     */
    public static final String NODE_CHILDREN = "node_children";

    /**
     * Parameter for holding start dates.
     */

    public static final String START_DATE_PARAMETER = "start_date";

    /**
     * Parameter for holding end dates.
     */

    public static final String END_DATE_PARAMETER = "end_date";

    /**
     * Attribute used to store a list of error messages.
     */

    public static final String ERROR_TEXT_LIST = "error_list";

    /**
     * The parameter used to store sort order information.
     */

    public static final String SORT_PARAMETER = "sortby";

    /**
     * The attribute name used to store a user.
     */

    public static final String USER_ATTRIBUTE = "user";

    /**
     * The parameter name used to store a username.
     */

    public static final String USERNAME_PARAMETER = "username";

    /**
     * The attribute name used to store a user.
     */

    public static final String NODE = "node";

    /**
     * The attribute name used to store a list of users.
     */

    public static final String USER_LIST = "users";

    /**
     * The attribute name to store the list of groups a user belongs to.
     */

    public static final String USERS_GROUP_LIST = "user.groups";

    /**
     * The attribute name to store a group ID.
     */

    public static final String GROUP = "group";

    /**
     * The attribute name to store a list of groups.
     */

    public static final String GROUPS_ATTRIBUTE = "groups";

    /**
     * Attribut name used to store a list of group members.
     */

    public static final String GROUP_MEMBERS = "group.members";

    /**
     * Attribute name used to store a list of users not part of a group.
     */

    public static final String GROUP_NON_MEMBERS = "group.non-members";

    /**
     * Attribute name used to store a list of group access controls.
     */
    public static final String GACS_ATTRIBUTE = "gacs";

    /**
     * Atrribute name used to store a list of user access controls.
     */
    public static final String UACS_ATTRIBUTE = "uacs";

    /**
     * Attribute name used to store a list of locations.
     */
    public static final String LOCATIONS = "locations";

    /**
     * Attribute name to store a count.
     */

    public static final String COUNT = "count";

    /**
     * The parameter name used to hold a date (format will always be yyyyMMdd).
     */

    public static final String DATE_PARAMETER = "date";

    /**
     * The parameter name used to hold a list of events.
     */

    public static final String EVENTS_PARAMETER = "events";

    /**
     * The parameter for any form of action.
     */

    public static final String ACTION_PARAMETER = "action";

    /**
     * The parameter for the full name of a user.
     */

    public static final String FULL_NAME_PARAMETER = "fn";

    /**
     * The parameter for an email address.
     */

    public static final String EMAIL_PARAMETER = "em";

    /**
     * The parameter used to hold the originally requested URI if the user is redirected
     * to the login screen by the authentication filter.
     */

	public static final String ORIGINAL_URI = "URI";

    /**
     * The parameter used to hold the originally request parameters if the user is redirected
     * to the login screen by the authentication filter.
     */

	public static final String ORIGINAL_PARAMETERS = "URI_PARAMS";

    /**
     * Forwards the request to an internal path, e.g. a JSP or another
     * servlet. Use this instead of hand-rolling
     * {@code request.getRequestDispatcher(path).forward(request, response)}.
     *
     * @param request The current request.
     * @param response The current response.
     * @param path The internal path to forward to (context relative, e.g.
     * {@code /admin/authsources.jsp}).
     */
    protected final void forwardTo(final HttpServletRequest request,
            final HttpServletResponse response, final String path)
            throws IOException, ServletException {
        request.getRequestDispatcher(path).forward(request, response);
    }

    /**
     * Redirects the browser to an application-relative path. The context
     * path is prefixed automatically, so call sites never have to remember
     * it (and neither does the {@code error_page} contract require URL
     * rewriting).
     *
     * @param request The current request.
     * @param response The current response.
     * @param path The application-relative path to redirect to (e.g.
     * {@code /admin/ViewGroups}, optionally with a query string).
     */
    protected final void redirectTo(final HttpServletRequest request,
            final HttpServletResponse response, final String path)
            throws IOException {
        response.sendRedirect(request.getContextPath() + path);
    }

    /**
     * The page the user should be landed on if this servlet fails: it is
     * published as the {@code error_page} request attribute before
     * {@code doGet}/{@code doPost} run, where both
     * {@code ErrorCatcherFilter} and the catch-all in {@link #service} use
     * it to decide where to send the user after generating an error
     * message.
     *
     * <p>Returning {@code null} (the default) leaves the attribute unset,
     * which preserves the historical behaviour of landing on
     * {@link #DEFAULT_URL}.</p>
     *
     * @param request The current request.
     * @return The internal path to land on after an error, or
     * {@code null} for the default.
     */
    protected String getErrorPage(final HttpServletRequest request) {
        return null;
    }

    /**
     * Publishes the {@link #getErrorPage} hook as the {@code error_page}
     * request attribute, then services the request — catching anything that
     * escapes {@code doGet}/{@code doPost} once, logging it, turning it
     * into an error message, and redirecting the user to the error page
     * (or {@link #DEFAULT_URL}) rather than letting the container render a
     * bare error page.
     *
     * <p>This mirrors what {@code ErrorCatcherFilter} does for servlets
     * that don't extend {@code BaseServlet}, with two improvements: it
     * also catches unchecked exceptions (the filter only catches
     * {@code ServletException}), and it never needs the servlet author to
     * remember the {@code error_page} ritual. If the response has already
     * been committed there is nothing sensible left to do, so the
     * exception is rethrown.</p>
     */
    @Override
    protected void service(final HttpServletRequest request, final HttpServletResponse response)
            throws IOException, ServletException {
        String errorPage = null;
        try {
            errorPage = getErrorPage(request);
            if (errorPage != null) {
                request.setAttribute("error_page", errorPage);
            }

            super.service(request, response);
        } catch (Exception ex) {
            if (response.isCommitted()) {
                throw ex;
            }

            log("An error occurred while servicing " + request.getRequestURI(), ex);
            ServletUtils.getInstance().generateErrorMessage(request, ex.getMessage());

            final String destination = errorPage != null ? errorPage : DEFAULT_URL;
            response.sendRedirect(request.getContextPath() + destination);
        }
    }
}
