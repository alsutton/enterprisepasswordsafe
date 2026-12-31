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

import com.enterprisepasswordsafe.database.*;
import com.enterprisepasswordsafe.engine.accesscontrol.AccessControl;
import com.enterprisepasswordsafe.engine.users.UserClassifier;
import com.enterprisepasswordsafe.ui.web.utils.SecurityUtils;
import com.enterprisepasswordsafe.ui.web.utils.ServletUtils;

import javax.imageio.ImageIO;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.awt.*;
import java.awt.font.FontRenderContext;
import java.awt.geom.Rectangle2D;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.io.OutputStream;


/**
 * Obtains the requested password information and sends the user to the ViewPassword page.
 */

public final class ViewPasswordImage extends HttpServlet {

    private final UserClassifier userClassifier = new UserClassifier();

    @Override
	protected void doGet(final HttpServletRequest request, final HttpServletResponse response)
            throws IOException {
        String id = ServletUtils.getInstance().getParameterValue(request, SharedParameterNames.PASSWORD_ID_PARAMETER);
        String dt = request.getParameter(BaseServlet.DATE_TIME_PARAMETER);

        String passwordText;

        try {
	        User user = SecurityUtils.getRemoteUser(request);

	        AccessControlDAO accessControlDAO = AccessControlDAO.getInstance();
	        AccessControl ac = userClassifier.isPriviledgedUser(user) ?
	            accessControlDAO.getAccessControlEvenIfDisabled(user, id) :
	            accessControlDAO.getAccessControl(user, id);

	        // Check access before loading or decrypting anything: a user
	        // with no access control must get the intended 403 rather than
	        // an exception from decrypting with a null access control.
	        if (ac == null) {
	        	response.sendError(HttpServletResponse.SC_FORBIDDEN);
	            return;
	        }

	        PasswordBase password;
	        if (dt == null || dt.length() == 0) {
	            password = UnfilteredPasswordDAO.getInstance().getById(id, ac);
	        } else {
	        	long timestamp;
	        	try {
	        		timestamp = Long.parseLong(dt);
	        	} catch(NumberFormatException nfe) {
	        		response.sendError(HttpServletResponse.SC_BAD_REQUEST,
	        				"The date/time parameter must be a number.");
	        		return;
	        	}
	            password = HistoricalPasswordDAO.getInstance().getByIdForTime(ac, id, timestamp);
	            request.setAttribute(BaseServlet.DATE_TIME_PARAMETER, dt);
	        }

	        if (password == null) {
	        	response.sendError(HttpServletResponse.SC_NOT_FOUND);
	            return;
	        }

	        passwordText = password.getPassword();
        } catch(ServletException se) {
        	// No logged-in user (or no session): tell the client instead
        	// of returning a silent empty 200.
        	log("Error creating password image", se);
        	response.sendError(HttpServletResponse.SC_FORBIDDEN, se.getMessage());
        	return;
        } catch(Exception ex) {
        	log("Error creating password image", ex);
        	response.sendError(HttpServletResponse.SC_INTERNAL_SERVER_ERROR);
        	return;
        }

        BufferedImage buffer = new BufferedImage(1,1,BufferedImage.TYPE_INT_RGB);
        Graphics2D graphics = buffer.createGraphics();
        Font font = graphics.getFont();
        graphics.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        FontRenderContext fc = graphics.getFontRenderContext();

        if( passwordText == null || passwordText.length() == 0 ) {
        	passwordText = "*** A password has not been set ***";
        }
        Rectangle2D bounds = font.getStringBounds(passwordText,fc);

        int width = (int) bounds.getWidth();
        int height = (int) bounds.getHeight();
        buffer = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        graphics = buffer.createGraphics();
        graphics.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
       	graphics.setColor(Color.WHITE);
        graphics.fillRect(0,0,width,height);
       	graphics.setColor(Color.BLACK);
        graphics.drawString(passwordText,0,(int)-bounds.getY());

        response.setContentType("image/jpeg");
        OutputStream os = response.getOutputStream();
        ImageIO.write(buffer, "jpeg", os);
        os.close();

        // Backpush the current otid as the nextotid to
        // avoid problems with ViewPassword
        HttpSession session = request.getSession();
        request.setAttribute("nextOtid", session.getAttribute("otid"));
    }

    @Override
	public String getServletInfo() {
        return "Gets a graphical representation of a password.";
    }
}
