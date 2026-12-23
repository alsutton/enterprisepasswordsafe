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

import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.sql.SQLException;

/**
 * Servlet to send the user to the correct authentication source editing page.
 */

public final class EditAuthSource extends BaseServlet {

    @Override
    protected String getErrorPage(final HttpServletRequest request) {
        return "/admin/AuthSources";
    }

    @Override
    protected void doGet(final HttpServletRequest request, final HttpServletResponse response)
    		throws ServletException, IOException {
        String id = request.getParameter("id");

        try {
	        AuthenticationSource source = AuthenticationSourceDAO.getInstance().getById(id);
            AuthSourceFormSupport.setConfigurationFormAttributes(request,
                    source.getJaasType(), source.getName(), source.getSourceId(),
                    source.getSourceOptions(), source.getSourceNotes());
        } catch(SQLException sqle) {
    		request.setAttribute("error_page", AuthSourceFormSupport.AUTH_SOURCES_PAGE);
        	throw new ServletException("There was a problem obtaining the authentication source information.", sqle);
        }
        forwardTo(request, response, "/admin/edit_authsource_configure.jsp");
    }

    @Override
	public String getServletInfo() {
        return "Directs the user to the correct authentication source editing page.";
    }
}
