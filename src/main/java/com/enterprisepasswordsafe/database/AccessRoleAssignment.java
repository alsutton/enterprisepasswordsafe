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

import java.sql.ResultSet;
import java.sql.SQLException;

/**
 * An access role assignment: an actor holds a role on an item. This
 * replaces the former {@code GroupAccessRole} and {@code UserAccessRole}
 * classes, which were pure-rename copies of each other; the user/group
 * distinction is carried by the table the row lives in
 * ({@code user_access_roles} / {@code group_access_roles}), not by the
 * entity type.
 */
public final class AccessRoleAssignment extends AccessRole {

	/**
	 * Pass through storage constructor.
	 *
	 * @param theItemId The ID of the item involved.
	 * @param theActorId The ID of the actor (user or group) involved.
	 * @param theRole The role.
	 */
	public AccessRoleAssignment(String theItemId, String theActorId,
			String theRole) {
		super(theItemId, theActorId, theRole);
	}

	/**
	 * Pass through constructor.
	 *
	 * @param rs The ResultSet to extract the data from.
	 * @param startIdx The start index of the role details.
	 *
	 * @throws SQLException The exception thrown if there is a problem accessing the database.
	 */
	public AccessRoleAssignment(ResultSet rs, int startIdx) throws SQLException {
		super(rs, startIdx);
	}

}