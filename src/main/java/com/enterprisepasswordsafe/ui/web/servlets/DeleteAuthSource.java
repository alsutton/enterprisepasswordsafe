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

import com.enterprisepasswordsafe.database.AuthenticationSource;
import com.enterprisepasswordsafe.database.AuthenticationSourceDAO;
import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.ConfigurationOption;
import com.enterprisepasswordsafe.ui.web.utils.ServletUtils;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.sql.SQLException;
import java.util.List;

public final class DeleteAuthSource extends BaseServlet {

    private static final String NEXT_PAGE = "/admin/AuthSources";

    @Override
    protected String getErrorPage(final HttpServletRequest request) {
        return NEXT_PAGE;
    }

    @Override
    protected void doGet(final HttpServletRequest request, final HttpServletResponse response)
            throws IOException, ServletException {

        String id = request.getParameter("id");
        // getById(null) deliberately returns the synthetic default source.
        // Reject missing and blank IDs here so they cannot become a delete request.
        if (id == null || id.isBlank()) {
            throw new ServletException("The specified authentication source was not found.");
        }

        try {
	        AuthenticationSource source = AuthenticationSourceDAO.getInstance().getById(id);
	        if( source == null ) {
	        	throw new ServletException("The specified authentication source was not found.");
	        }

	        String defaultSource = ConfigurationDAO.getValue(ConfigurationOption.DEFAULT_AUTHENTICATION_SOURCE_ID);
            // The synthetic default has no database rows to delete, regardless
            // of which source is currently configured as the default.
	        if( AuthenticationSource.DEFAULT_SOURCE_ID.equals(source.getSourceId())
                    || (defaultSource != null && defaultSource.equals(source.getSourceId()))) {
	        	throw new ServletException("The source can not be deleted because it is currently the default source.");
	        }

	        deleteIfUnused(request, source);
        } catch( SQLException e ) {
        	throw new ServletException("There was a problem deleting the authentication source.", e);
        }
        redirectTo(request, response, NEXT_PAGE);
    }

	private void deleteIfUnused(HttpServletRequest request,  AuthenticationSource source)
		throws SQLException {
		AuthenticationSourceDAO asDAO = AuthenticationSourceDAO.getInstance();
		List<String> users = asDAO.getUsernames(source);
		if( users == null || users.isEmpty() ) {
			delete(request, asDAO, source);
		} else {
			generateErrorForSourceInUse(request, users);
		}
	}

	private void delete(final HttpServletRequest request, final AuthenticationSourceDAO authenticationSourceDAO,
						final AuthenticationSource source)
		throws SQLException {
		authenticationSourceDAO.delete(source);
		ServletUtils.getInstance().generateMessage(request, "The authentication source has been deleted");
	}

	private void generateErrorForSourceInUse(final HttpServletRequest request, final List<String> users) {
		StringBuilder message =
				new StringBuilder("The source could not be deleted because it is still in use by the following users ;");
		for(String thisUser : users) {
			message.append(' ');
			message.append(thisUser);
			message.append(',');
		}
		message.deleteCharAt(message.length()-1);
		ServletUtils.getInstance().generateErrorMessage(request, message.toString());
	}
}
