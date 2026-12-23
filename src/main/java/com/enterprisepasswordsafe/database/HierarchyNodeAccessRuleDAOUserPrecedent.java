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

package com.enterprisepasswordsafe.database;

import java.security.GeneralSecurityException;
import java.sql.SQLException;

public class HierarchyNodeAccessRuleDAOUserPrecedent
	extends HierarchyNodeAccessRuleDAO {

    @Override
	public byte getAccessibilityForUser( final String nodeId, final User user, boolean recurse)
        throws SQLException, GeneralSecurityException {
    	if(nodeId == null || nodeId.equals(HierarchyNode.ROOT_NODE_ID)) {
    		return ACCESIBILITY_ALLOWED;
    	}

    	Byte userRule = getUserRule(user, nodeId);
    	if( userRule != null ) {
    		return userRule;
		}

	    // A null result means the user's groups have no rule for this node;
	    // that must fall through to the configured default rather than
	    // being treated as a deny (or throwing an NPE).
	    Boolean allowedViaGroup = isAllowedViaGroup(user, nodeId);
    	if (Boolean.FALSE.equals(allowedViaGroup)) {
			return ACCESIBILITY_DENIED;
    	}

		if( Boolean.TRUE.equals(allowedViaGroup) ) {
	    	if( recurse ) {
	    		return getAccessibilityForUser(HierarchyNodeDAO.getInstance().getParentIdById(nodeId), user);
	    	}
	    	return ACCESIBILITY_ALLOWED;
		}

        String defaultRule = ConfigurationDAO.getValue(ConfigurationOption.DEFAULT_HIERARCHY_ACCESS_RULE);
	    if( defaultRule != null && defaultRule.equals("D") ) {
	        return ACCESIBILITY_DENIED;
	    }

    	return ACCESIBILITY_ALLOWED;
    }
}