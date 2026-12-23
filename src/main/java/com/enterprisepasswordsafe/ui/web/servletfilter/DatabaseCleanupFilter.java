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

/*
 * Filter.java
 *
 * Created on 22 July 2003, 12:09
 */

package com.enterprisepasswordsafe.ui.web.servletfilter;

import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.engine.Repositories;

import javax.servlet.*;
import java.io.IOException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Filter to clean up any database connections.
 */

public final class DatabaseCleanupFilter implements Filter {
    @Override
	public void init(final FilterConfig config) {
        // Do nothing
    }

    @Override
    public void destroy() {
        // Do nothing
    }

    @Override
	public void doFilter(ServletRequest request, ServletResponse response,
            FilterChain next) throws ServletException, IOException {
    	// Tracks whether the filtered chain completed normally. If it
    	// threw, any open transaction holds partial work that must not
    	// be committed by the cleanup path.
    	boolean chainCompleted = false;
    	try {
    		next.doFilter(request, response);
    		chainCompleted = true;
    	} finally {
            if(isPoolInitialised()) {
                try {
                    Connection currentConnection = BOMFactory.getCurrentConntection();
                    if (currentConnection != null && !currentConnection.isClosed()) {
                        if(chainCompleted) {
                            Logger.getGlobal().log(Level.WARNING, "Reached cleanup filter with open connection.");
                            BOMFactory.closeCurrent();
                        } else {
                            // The request failed part-way through, so the
                            // open transaction holds partial work: roll it
                            // back rather than committing it. The failure
                            // itself keeps propagating to the rest of the
                            // filter chain (e.g. ErrorCatcherFilter).
                            Logger.getGlobal().log(Level.WARNING, "Reached cleanup filter with open connection after a failed request; rolling back uncommitted work.");
                            BOMFactory.rollbackAndCloseCurrent();
                        }
                    }
                } catch (SQLException e) {
                    Logger.getGlobal().log(Level.SEVERE, "Problem attempting to check connection", e);
                }
            }
    	}
    }

    private boolean isPoolInitialised() {
        return Repositories.databasePoolFactory.isConfigured();
    }

}
