package com.enterprisepasswordsafe.database;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

public class AbstractAccessControlDAO {

    public static final int ACCESS_CONTROL_FIELD_COUNT = 4;

    /**
     * The maximum number of item IDs to bind in a single IN clause. Keeps
     * the statement portable: Oracle, for one, rejects IN lists with more
     * than 1000 elements.
     */

    static final int IN_CLAUSE_CHUNK_SIZE = 1000;

    /**
     * Split a collection of item IDs into chunks small enough to be bound
     * in a single IN clause.
     *
     * @param itemIds The item IDs to chunk.
     *
     * @return The chunks, in the original order. Empty if there are no IDs.
     */

    static List<List<String>> chunkItemIds(final Collection<String> itemIds) {
        List<List<String>> chunks = new ArrayList<>();
        if (itemIds == null) {
            return chunks;
        }

        List<String> ids = new ArrayList<>(itemIds);
        for (int start = 0; start < ids.size(); start += IN_CLAUSE_CHUNK_SIZE) {
            chunks.add(ids.subList(start, Math.min(start + IN_CLAUSE_CHUNK_SIZE, ids.size())));
        }
        return chunks;
    }

    /**
     * Build an IN clause of the given number of JDBC placeholders, e.g.
     * "(?, ?, ?)" for three.
     *
     * @param count The number of placeholders.
     *
     * @return The IN clause, without surrounding whitespace.
     */

    static String inClausePlaceholders(final int count) {
        StringBuilder clause = new StringBuilder(count * 2 + 2);
        clause.append('(');
        for (int i = 0; i < count; i++) {
            if (i > 0) {
                clause.append(", ");
            }
            clause.append('?');
        }
        return clause.append(')').toString();
    }

    /**
     * Build the access summaries for an item across a set of actors, using
     * one statement per table instead of two statements per actor.
     *
     * <p>This is the batched equivalent of a loop over the actors that runs
     * the access-control and access-roles queries per actor: every actor
     * with a read access control for the item is fetched in one pass, as is
     * every actor's roles, and the per-actor results (can read, can modify,
     * permissions) are mapped back onto the actors here. Actors with no
     * access control row for the item are reported as neither readable nor
     * modifiable, exactly as the per-actor queries would.
     *
     * @param item The item to get the access summaries for.
     * @param actors The actors to build summaries for.
     * @param accessControlTable The access-control table to read from, e.g.
     *  "user_access_control". A compile-time constant supplied by the
     *  calling DAO, never user input.
     * @param accessControlActorColumn The column of the access-control
     *  table holding the actor id, e.g. "user_id". A compile-time constant
     *  supplied by the calling DAO, never user input.
     * @param accessRolesTable The access-roles table to read from, e.g.
     *  "user_access_roles". A compile-time constant supplied by the calling
     *  DAO, never user input.
     *
     * @return A set of access summaries, one per actor.
     */

    Set<AccessSummary> getSummaries(final AccessControledObject item,
            final List<SummaryActor> actors,
            final String accessControlTable,
            final String accessControlActorColumn,
            final String accessRolesTable)
            throws SQLException {
        Map<String, Boolean> canModifyByActor =
                getCanModifyByActor(item.getId(), accessControlTable, accessControlActorColumn);
        Map<String, Permissions> permissionsByActor =
                getPermissionsByActor(item.getId(), accessRolesTable);

        Set<AccessSummary> summaries = new TreeSet<>();
        for (SummaryActor actor : actors) {
            boolean canRead = canModifyByActor.containsKey(actor.id);
            boolean canModify = canRead && Boolean.TRUE.equals(canModifyByActor.get(actor.id));
            Permissions permissions = permissionsByActor.get(actor.id);

            summaries.add(new AccessSummary(actor.id, actor.name,
                    canRead, canModify,
                    permissions != null && permissions.canApproveRARequest,
                    permissions != null && permissions.canViewHistory));
        }

        return summaries;
    }

    /**
     * One statement for the whole access-control table: every actor holding
     * a read access control for the item, mapped to whether they also hold
     * a modify key. The rkey-not-null filter matches the per-actor queries
     * this replaces, so an actor absent from the map has no read access (and
     * no modify access, however its mkey happens to be set).
     */

    private Map<String, Boolean> getCanModifyByActor(final String itemId,
            final String accessControlTable, final String accessControlActorColumn)
            throws SQLException {
        Map<String, Boolean> canModifyByActor = new HashMap<>();

        String sql = "SELECT " + accessControlActorColumn + ", rkey, mkey FROM "
                + accessControlTable + " WHERE item_id = ? AND rkey IS NOT NULL";
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(sql)) {
            ps.setString(1, itemId);
            try(ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    byte[] modifyKey = rs.getBytes(3);
                    canModifyByActor.put(rs.getString(1), modifyKey != null);
                }
            }
        }

        return canModifyByActor;
    }

    /**
     * One statement for the whole access-roles table: every actor's roles
     * for the item, accumulated into permissions. Actors with no role rows
     * are absent from the map (i.e. hold no special permissions).
     */

    private Map<String, Permissions> getPermissionsByActor(final String itemId,
            final String accessRolesTable)
            throws SQLException {
        Map<String, Permissions> permissionsByActor = new HashMap<>();

        String sql = "SELECT actor_id, role FROM " + accessRolesTable + " WHERE item_id = ?";
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(sql)) {
            ps.setString(1, itemId);
            try(ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    String role = rs.getString(2);
                    if (rs.wasNull()) {
                        continue;
                    }

                    Permissions permissions = permissionsByActor.computeIfAbsent(
                            rs.getString(1), key -> new Permissions());
                    if (role.equals(AccessRole.APPROVER_ROLE)) {
                        permissions.canApproveRARequest = true;
                    } else if (role.equals(AccessRole.HISTORYVIEWER_ROLE)) {
                        permissions.canViewHistory = true;
                    }
                }
            }
        }

        return permissionsByActor;
    }

    /**
     * An actor (a user or a group) to build an access summary for.
     */

    static final class SummaryActor {
        final String id;
        final String name;

        SummaryActor(final String id, final String name) {
            this.id = id;
            this.name = name;
        }
    }

    static class Permissions {
        boolean canApproveRARequest;
        boolean canViewHistory;

        Permissions() {
            canApproveRARequest = false;
            canViewHistory = false;
        }
    }
}
