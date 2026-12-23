package com.enterprisepasswordsafe.database;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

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

    Permissions getPermissions(PreparedStatement preparedStatement)
            throws SQLException {
        Permissions permissions = new Permissions();
        try(ResultSet rs = preparedStatement.executeQuery()) {
            while( rs.next() ) {
                String role = rs.getString(1);
                if( rs.wasNull() ) {
                    continue;
                }

                if( role.equals(AccessRole.APPROVER_ROLE) ) {
                    permissions.canApproveRARequest = true;
                } else if (role.equals(AccessRole.HISTORYVIEWER_ROLE)) {
                    permissions.canViewHistory = true;
                }
            }
        }
        return permissions;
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
