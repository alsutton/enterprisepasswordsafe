package com.enterprisepasswordsafe.engine.logging;

import com.enterprisepasswordsafe.database.*;
import com.enterprisepasswordsafe.database.derived.AbstractUserSummary;

import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Map;

public class LogEventParser {
    private static final String DATE_FORMAT = "dd MMM yyyy '-' HH:mm:ss";

    /**
     * Immutable, hoisted date formatter replacing the per-call
     * Calendar/SimpleDateFormat pair. DateTimeFormatter is thread-safe,
     * unlike SimpleDateFormat, and formats instants identically.
     */
    private static final DateTimeFormatter DATE_FORMATTER = DateTimeFormatter.ofPattern(DATE_FORMAT);

    /**
     * How many token resolutions are remembered before the
     * least-recently-used entry is evicted.
     */
    private static final int TOKEN_CACHE_SIZE = 128;

    /**
     * Memoises token contents (e.g. {@code "user:123"}) to the name they
     * resolve to, so a batch of events referring to the same user, group
     * or node only hits the DAO once per parser instance. Bounded LRU.
     * Not thread-safe; matches the parser's single-threaded usage (one
     * instance per mail cycle or event log retrieval).
     */
    private final Map<String, String> tokenCache = new LinkedHashMap<>(16, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(final Map.Entry<String, String> eldest) {
            return size() > TOKEN_CACHE_SIZE;
        }
    };

    private String resolveToken(final String token)
            throws SQLException {
        String resolved = tokenCache.get(token);
        if (resolved != null) {
            return resolved;
        }

        resolved = loadToken(token);
        tokenCache.put(token, resolved);
        return resolved;
    }

    private String loadToken(final String token)
            throws SQLException {
        int colonIdx = token.indexOf(':');
        if (colonIdx == -1) {
            return token;
        }

        String variableType = token.substring(0, colonIdx);
        String variableId = token.substring(colonIdx + 1);

        if (variableType.equals("user")) {
            AbstractUserSummary theUser = UserSummaryDAO.getInstance().getById(variableId);
            if (theUser != null) {
                return theUser.getName();
            }

            return "user with the id " + variableId;
        }

        if (variableType.equals("group")) {
            Group theGroup = GroupDAO.getInstance().getById(variableId);
            if( theGroup != null ) {
                return theGroup.getGroupName();
            }

            return "group with the id " + variableId;
        }

        if (variableType.equals("node")) {
            HierarchyNode theNode = HierarchyNodeDAO.getInstance().getById(variableId);
            if (theNode != null) {
                return theNode.getName();
            }

            return "node with the id " + variableId;
        }

        return "<< UNKNOWN >>";
    }

    public String getParsedMessage(final String event)
            throws SQLException {
        if (event == null) {
            return null;
        }

        // Single-pass scan for {token} pairs. Text outside a closed
        // token — including an unterminated '{' — is copied verbatim.
        StringBuilder parsedValue = new StringBuilder(event.length() + 16);
        int idx = 0;
        int eventLength = event.length();
        while (idx < eventLength) {
            int openBracketIdx = event.indexOf('{', idx);
            if (openBracketIdx == -1) {
                parsedValue.append(event, idx, eventLength);
                break;
            }

            parsedValue.append(event, idx, openBracketIdx);

            int closeBracketIdx = event.indexOf('}', openBracketIdx + 1);
            if (closeBracketIdx == -1) {
                parsedValue.append(event, openBracketIdx, eventLength);
                break;
            }

            parsedValue.append(resolveToken(event.substring(openBracketIdx + 1, closeBracketIdx)));
            idx = closeBracketIdx + 1;
        }

        return parsedValue.toString();
    }


    /**
     * Returns a textual discription of this event
     *
     * @param eventLogEntry The event log entry to be expanded.
     * @param item The item the entry refers to.
     *
     * @return A textual description of the event.
     *
     * @throws SQLException Thrown if there is a storing retrieving the information.
     */

    public String getFullMessage(TamperproofEventLog eventLogEntry, final AccessControledObject item)
            throws SQLException {
        return getFullMessage(eventLogEntry, item, getParsedMessage(eventLogEntry.getEvent()));
    }

    /**
     * Returns a textual discription of this event, using an event
     * message that has already been parsed. Callers that need both the
     * parsed message and the full message (e.g. the event mailer, which
     * uses the parsed message as the subject) should parse the event
     * once and pass the result here, rather than parsing twice.
     *
     * @param eventLogEntry The event log entry to be expanded.
     * @param item The item the entry refers to.
     * @param parsedMessage The event message, already expanded via
     * {@link #getParsedMessage(String)}.
     *
     * @return A textual description of the event.
     *
     * @throws SQLException Thrown if there is a storing retrieving the information.
     */

    public String getFullMessage(TamperproofEventLog eventLogEntry, final AccessControledObject item,
                                 final String parsedMessage)
            throws SQLException {
        StringBuilder details = new StringBuilder(1024);

        // Format the date
        details.append("Date : ");
        long datetime = eventLogEntry.getDateTime();
        details.append(DATE_FORMATTER.format(
                Instant.ofEpochMilli(datetime).atZone(ZoneId.systemDefault())));
        details.append("\n");

        // Add the user informtion
        String userId = eventLogEntry.getUserId();
        User theUser = UserDAO.getInstance().getById(userId);
        details.append("User : ");
        if (theUser != null) {
            details.append(theUser.getUserName());
        } else {
            details.append("with the ID ");
            details.append(userId);
        }

        if( item != null ) {
            details.append("\n");
            details.append("Object involved: ");
            details.append(item.toString());
        }

        details.append("\n\n");

        // Add the event
        details.append(parsedMessage);

        return details.toString();
    }
}