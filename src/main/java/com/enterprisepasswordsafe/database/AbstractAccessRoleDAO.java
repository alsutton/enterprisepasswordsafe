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

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.HashMap;
import java.util.Map;

/**
 * Base class for the access-role DAOs. The user and group role tables
 * ({@code user_access_roles} / {@code group_access_roles}) have identical
 * shapes, so all of the SQL is derived here from the table name given to
 * the constructor; the concrete DAOs only select their table. The table
 * name is a compile-time constant from the subclass, never user input.
 *
 * <p>Note that the UPDATE statement keys on both {@code item_id} and
 * {@code actor_id} and only sets the role: an update must never rewrite
 * the actor of, or touch, any other row for the same item.</p>
 */
public abstract class AbstractAccessRoleDAO {

    private final String getAllSql;
    private final String getIndividualSql;
    private final String insertSql;
    private final String updateSql;
    private final String deleteSql;

    AbstractAccessRoleDAO(final String tableName) {
        getAllSql =
                "SELECT actor_id, role FROM " + tableName + " WHERE item_id = ?";
        getIndividualSql =
                "SELECT role FROM " + tableName + " WHERE item_id = ? AND actor_id = ?";
        insertSql =
                "INSERT INTO " + tableName + "(item_id, actor_id, role) VALUES (?, ?, ?)";
        updateSql =
                "UPDATE " + tableName + " SET role = ? WHERE item_id = ? AND actor_id = ?";
        deleteSql =
                "DELETE FROM " + tableName + " WHERE item_id = ? AND actor_id = ? AND role = ?";
    }

    public AccessRoleAssignment getByIds(final String itemId, final String actorId)
            throws SQLException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(getIndividualSql)) {
            ps.setString(1, itemId);
            ps.setString(2, actorId);
            ps.setMaxRows(1);
            try(ResultSet rs = ps.executeQuery()) {
                return rs.next() ? new AccessRoleAssignment(itemId, actorId, rs.getString(1)) : null;
            }
        }
    }

    public Map<String,String> getAllForItem(final String id)
            throws SQLException {
        Map<String,String> results = new HashMap<>();
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(getAllSql)) {
            ps.setString(1, id);
            try(ResultSet rs = ps.executeQuery()) {
                while( rs.next() ) {
                    String actorId = rs.getString(1);
                    String role = rs.getString(2).intern();
                    results.put(actorId, role);
                }

                return results;
            }
        }
    }

    public void create(final String itemId, final String actorId, final String role)
            throws SQLException {
        store(new AccessRoleAssignment(itemId, actorId, role));
    }

    public void store(final AccessRoleAssignment role)
            throws SQLException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(insertSql)) {
            ps.setString(1, role.getItemId());
            ps.setString(2, role.getActorId());
            ps.setString(3, role.getRole());
            ps.executeUpdate();
        }
    }

    public void update(final AccessRoleAssignment role)
            throws SQLException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(updateSql)) {
            ps.setString(1, role.getRole());
            ps.setString(2, role.getItemId());
            ps.setString(3, role.getActorId());
            ps.executeUpdate();
        }
    }

    public void delete(final String itemId, final String actorId, final String role)
            throws SQLException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(deleteSql)) {
            ps.setString(1, itemId);
            ps.setString(2, actorId);
            ps.setString(3, role);
            ps.executeUpdate();
        }
    }

}