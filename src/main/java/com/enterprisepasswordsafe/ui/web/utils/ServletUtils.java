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

import com.enterprisepasswordsafe.ui.web.servlets.BaseServlet;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.IOException;

public final class ServletUtils {

	/**
     * The parameter used to pass group IDs.
     */

    public static final String GROUP_ID_PARAMETER = "group_id";

    /**
     * Parameter/Attribute name used to store a node ID. ServletUtils is
     * the single owner of this attribute: use {@link #getNodeId} and
     * {@link #setCurrentNodeId} rather than reading or writing the session
     * attribute directly.
     */

    public static final String NODE_ID_PARAMETER = "nodeId";

    /**
     * Retrieves a value by checking, in order: the request attribute, then
     * the request parameter, then the session attribute (an existing one;
     * no session is created for this lookup). An explicit attribute or
     * parameter therefore takes precedence over the session value.
     *
     * @param request
     *            The HttpServletRequest object to check.
     * @param parameterName
     *            The parameter name to check for.
     * @return The value found, or null if none of the three sources
     *             supplied one.
     */

    public String getParameterValue(final HttpServletRequest request, final String parameterName) {
        String value = (String) request.getAttribute(parameterName);
        if (value == null || value.length() == 0)
            value = request.getParameter(parameterName);
        if (value == null || value.length() == 0) {
            HttpSession session = request.getSession(false);
            if (session != null) {
                value = (String) session.getAttribute(parameterName);
            }
        }

        return value;
    }

    /**
     * Gets the Group ID related to a request
     *
     * @param request The servlet request.
     * @return The group ID from the request, or null if one was supplied.
     */

    public String getGroupId(final HttpServletRequest request) {
        return getParameterValue(request, GROUP_ID_PARAMETER);
    }

    /**
     * Gets the node ID related to a request.
     *
     * <p>
     * The value is taken from the request attribute, then the request
     * parameter, then the session attribute, in that order — so an explicit
     * parameter or attribute overrides the session value. No session is
     * created if the request does not already have one.
     * </p>
     *
     * @param request The servlet request.
     * @return The node ID, or null if none of the three sources supplied
     *         one.
     */

    public String getNodeId(final HttpServletRequest request) {
        return getParameterValue(request, NODE_ID_PARAMETER);
    }

    /**
     * Sets the current node ID, storing it in the session (creating the
     * session if necessary) so that later requests without an explicit
     * parameter or attribute fall back to it.
     */

    public void setCurrentNodeId(final HttpServletRequest request, final String nodeId) {
    	request.getSession().setAttribute(NODE_ID_PARAMETER, nodeId);
    }

    /**
     * Sets a request attribute to a value. Before the value is set the
     * method checks the requests parameters to see if there is a value
     * set for a parameter with the same name, if there is it will
     * use the parameter value instead of the specified value.
     *
     * @param request
     * 				The request being serviced.
     * @param paramName
     * 				The name of the parameter to set.
     * @param defaultValue
     * 				The value to set if no value is found in the request parameters.
     */

    public void setAttributeAllowingOverride( final HttpServletRequest request,
    		final String paramName, final String defaultValue ) {
    	String value = request.getParameter(paramName);
    	if( value == null || value.length() == 0 ) {
    		value = defaultValue;
    	}

    	request.setAttribute(paramName, value);
    }

    /**
     * Copies a parameter from the incoming request parameters to the
     * request attributes for use by struts bean:write.
     */

    public void copyParameterToAttribute(final HttpServletRequest request,
    		final String parameter) {
    	String defaultValue = (String) request.getAttribute(parameter);
    	if(defaultValue == null) {
    		defaultValue="";
    	}
    	copyParameterToAttribute(request, parameter, defaultValue);
    }

    /**
     * Copies a parameter from the incoming request parameters to the
     * request attributes for use by struts bean:write.
     */

    public void copyParameterToAttribute(final HttpServletRequest request,
    		final String parameter, final String defaultValue) {
    	String value = request.getParameter(parameter);
    	if( value == null ) {
    		value = defaultValue;
    	}
    	request.setAttribute(parameter, value);
    }

    /**
     * Copies a parameter from the incoming request parameters to the
     * request attributes for use by struts bean:write.
     */

    public void copyParameterToAttributeIfNotEmpty(final HttpServletRequest request, final String parameter) {
    	String value = request.getParameter(parameter);
    	if( value.isEmpty() ) {
    		return;
    	}
    	request.setAttribute(parameter, value);
    }

    /**
     * Constructs an error message and stores it in the request.
     *
     * @param request
     *            The request being serviced.
     * @param message
     *            The message summarising the problem.
     */

    public void generateMessage(final HttpServletRequest request, final String message) {
        request.getSession(true).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, message);
    }

    /**
     * Constructs an error message and stores it in the request.
     *
     * @param request
     *            The request being serviced.
     * @param message
     *            The message summarising the problem.
     */

    public void generateErrorMessage(final HttpServletRequest request, final String message) {
    	request.getSession(true).setAttribute(BaseServlet.ERROR_ATTRIBUTE, message);
    }

    /**
     * Constructs an error message and stores it in the request.
     *
     * @param request
     *            The request being serviced.
     * @param message
     *            The message summarising the problem.
     * @param excpt
     *            The exception holding the message.
     */

    public void generateErrorMessage(final HttpServletRequest request,
    		final String message, final Exception excpt) {
        StringBuilder messageBuffer = new StringBuilder(80);
        messageBuffer.append(message);
        messageBuffer.append("\n(");
        messageBuffer.append(excpt.getMessage());
        messageBuffer.append(").");
        generateErrorMessage(request, messageBuffer.toString());
    }

    /**
     * Performs the navigation described by a NavigationException: an
     * HTTP redirect to the destination (prefixed with the request's
     * context path), or a server-side forward to it. This is the single
     * handler shared by every servlet that raises NavigationException,
     * so redirect vs forward is decided by the thrower's declared
     * action, not by whichever catch block happens to service the
     * request.
     *
     * @param request The request being serviced.
     * @param response The response being written.
     * @param navigation The NavigationException describing where to go
     * and how.
     * @throws IOException If sending the redirect or writing the
     * forwarded response fails.
     * @throws ServletException If the forward fails.
     */

    public void handleNavigation(final HttpServletRequest request, final HttpServletResponse response,
            final NavigationException navigation) throws IOException, ServletException {
        if (navigation.getAction() == NavigationException.Action.REDIRECT) {
            response.sendRedirect(request.getContextPath() + navigation.getDestination());
        } else {
            request.getRequestDispatcher(navigation.getDestination()).forward(request, response);
        }
    }

    //---------------------

    private static final class SingletonHolder {
    	private static final ServletUtils INSTANCE = new ServletUtils();
    }

    public static ServletUtils getInstance() {
    	return SingletonHolder.INSTANCE;
    }

}
