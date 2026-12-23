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

import com.enterprisepasswordsafe.database.Group;
import com.enterprisepasswordsafe.database.GroupDAO;
import com.enterprisepasswordsafe.database.HierarchyNode;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.engine.passwords.PasswordImporter;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;

public final class CreatePassword extends RawAPIServlet {

    @Override
	protected void handlePost(final HttpServletRequest request,
			HttpServletResponse response, final User user)
    	throws IOException, SQLException, GeneralSecurityException {
    	String data = request.getParameter("passwordData");
    	if( data == null ) {
    		throw new RuntimeException("Data not specified");
    	}

    	final Group adminGroup = GroupDAO.getInstance().getAdminGroup(user);

		CSVParser parser = CSVParser.parse(data, CSVFormat.RFC4180);
		for(CSVRecord record : parser) {
			new PasswordImporter(adminGroup).importPassword(user, HierarchyNode.ROOT_NODE_ID, record);
		}
    }

    @Override
	public String getServletInfo() {
        return "Raw API Servlet to create a password.";
    }
}
