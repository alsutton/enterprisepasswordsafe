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

import com.enterprisepasswordsafe.database.*;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.PrintWriter;
import java.security.GeneralSecurityException;
import java.sql.SQLException;

public final class GetPassword extends RawAPIServlet {

    @Override
	protected void handlePost(final HttpServletRequest request,
			HttpServletResponse response, final User user)
    	throws IOException, SQLException, GeneralSecurityException {
    	String passwordId = request.getParameter("id");
    	Password password = PasswordDAO.getInstance().getById(user, passwordId);

    	if( password.getPasswordType() != Password.TYPE_PERSONAL ) {
            TamperproofEventLogDAO.getInstance().create( TamperproofEventLog.LOG_LEVEL_OBJECT_MANIPULATION,
            			user, password, "The password was viewed by the user",
						password.getAuditLevel().shouldTriggerEmail());
        }

        PrintWriter writer = response.getWriter();
        writer.println(password.getPassword());
    }

    @Override
	public String getServletInfo() {
        return "Raw API Servlet to retrieve a password by its id.";
    }
}
