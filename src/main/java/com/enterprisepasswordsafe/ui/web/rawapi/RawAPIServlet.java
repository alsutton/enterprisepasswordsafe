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

package com.enterprisepasswordsafe.ui.web.rawapi;

import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.users.LoginRestrictions;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.logging.Level;
import java.util.logging.Logger;


public abstract class RawAPIServlet extends HttpServlet {

	/**
	 * Prevent the GET method being used. If a HTTP GET is attempted the
	 * bad request error code is returned.
	 */

	@Override
	public void doGet(HttpServletRequest request, HttpServletResponse response)
		throws IOException {
		response.sendError(HttpServletResponse.SC_BAD_REQUEST);
	}

	/**
	 * The template method shared by every raw API endpoint: authenticate
	 * the caller from the request parameters, set up the plain text
	 * response, then hand the request to {@link #handlePost}. Anything
	 * that goes wrong — unknown user, wrong password, database or crypto
	 * failure — is logged under this endpoint's own class name (the
	 * per-endpoint copies used to misattribute failures to other
	 * endpoints) and answered with a 400.
	 */

	@Override
	protected final void doPost(final HttpServletRequest request, HttpServletResponse response)
		throws IOException {
		try {
			User user = getAndAuthenticateUser(request);

			response.setContentType("text/plain");
			response.setCharacterEncoding("UTF-8");

			handlePost(request, response, user);
		} catch (AddressRefusedException refused) {
			// The caller is not wrong about their credentials, they are just
			// not somewhere they may use them. Refused with its own status so
			// a client can tell the two apart, and not logged as an error
			// because it is a policy decision, not a fault; the audit entry is
			// written by the rule itself.
			response.sendError(HttpServletResponse.SC_FORBIDDEN);
		} catch (Exception ex) {
			Logger.getLogger(getClass().getName()).log(Level.WARNING,
					"Error during " + getClass().getSimpleName(), ex);
			response.sendError(HttpServletResponse.SC_BAD_REQUEST);
		}
	}

	/**
	 * Raised when the address the request arrived from may not log in as the
	 * requested user.
	 */

	public static class AddressRefusedException extends IOException {
		private static final long serialVersionUID = 1L;

		public AddressRefusedException(final String message) {
			super(message);
		}
	}

	/**
	 * Do the endpoint's actual work, for an already authenticated user.
	 * The response has already been set up for plain text output; write
	 * the body through {@code response.getWriter()}.
	 *
	 * @param request The servlet request being serviced.
	 * @param response The servlet response being written.
	 * @param user The authenticated user making the request.
	 * @throws IOException If reading the request or writing the response fails.
	 * @throws SQLException If the database operation fails.
	 * @throws GeneralSecurityException If authentication, encryption or decryption fails.
	 */

	protected abstract void handlePost(
			final HttpServletRequest request,
			final HttpServletResponse response,
			final User user)
			throws IOException, SQLException, GeneralSecurityException;

	/**
	 * Get the username of the user attempting to use the service.
	 *
	 * @param request The servlet request being serviced.
	 * @return The username of the user attempting to use the server.
	 */

	protected String getUsername(HttpServletRequest request) {
		return request.getParameter("username");
	}

	/**
	 * Get the password of the user attempting to use the service.
	 *
	 * @param request The servlet request being serviced.
	 * @return The password of the user attempting to use the server.
	 */

	protected String getPassword(HttpServletRequest request) {
		return request.getParameter("password");
	}

	/**
	 * Get and authenticate the user who is trying to use the system.
	 *
	 * <p>This endpoint group authenticates callers itself — it sits outside the
	 * session filters which guard the UI — so it also has to apply the access
	 * rules the UI applies. The IP-zone login rule is checked here, before the
	 * password is tried: the address a request arrives from is a property of
	 * the request, not of the credentials, and refusing before authentication
	 * also means this method's distinct failure cannot be used to tell a
	 * correct password from a wrong one.</p>
	 *
	 * @param request The request being serviced.
	 * @return The User attempting to use the service.
	 * @throws AddressRefusedException if the user may not log in from the
	 *             address the request arrived from.
	 */
	protected User getAndAuthenticateUser(HttpServletRequest request)
		throws IOException, SQLException, GeneralSecurityException {
		String username = getUsername(request);
        String password = getPassword(request);

        UserDAO uDAO = UserDAO.getInstance();
        User theUser = uDAO.getByName(username);
        if (!LoginRestrictions.isAllowed(theUser, request.getRemoteAddr())) {
            throw new AddressRefusedException(
                    "Logging in as " + username + " is not permitted from " + request.getRemoteAddr());
        }
        uDAO.authenticateUser(theUser, password);
        theUser.decryptAccessKey(password);

        return theUser;
	}
}
