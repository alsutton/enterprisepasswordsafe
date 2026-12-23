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

import org.junit.jupiter.api.Test;

import java.sql.PreparedStatement;
import java.sql.Types;
import java.util.Calendar;
import java.util.List;
import java.util.TimeZone;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Test cases for {@link TamperproofEventLogDAO#getEventsForDateRange(long, long, String, String, User, boolean, boolean)}.
 *
 * <p>The date-range query used to exist as four hand-copied SQL constants
 * and two of them ordered by a column that does not exist
 * ({@code evl.datetime} instead of {@code evl.dt_l}), so any query with an
 * item filter failed with a SQLException. The queries are now built from a
 * single base statement with optional filters appended; this test exercises
 * every filter combination against an embedded database.
 */
public class TamperproofEventLogDAOTests extends EmbeddedDatabaseTestBase {

    private static final String INSERT_SQL =
            "INSERT INTO event_log(dt_l, item_id, event, user_id, stamp_b) VALUES (?, ?, ?, ?, ?)";

    private static final String FIRST_ITEM_ID = "FIRST_ITEM_ID";
    private static final String SECOND_ITEM_ID = "SECOND_ITEM_ID";
    private static final String OTHER_USER_ID = "OTHER_USER_ID";

    @Test
    public void testDateRangeQueryAppliesOptionalFilters()
            throws Exception {
        User admin = getAdminUser();

        long dayOneMorning = utcTimestamp(2026, 1, 1, 10, 0);
        long dayOneLateMorning = utcTimestamp(2026, 1, 1, 11, 0);
        long dayTwoMorning = utcTimestamp(2026, 1, 2, 9, 0);

        insertEvent(dayOneMorning, admin.getId(), FIRST_ITEM_ID, "Admin event on first item");
        insertEvent(dayOneLateMorning, OTHER_USER_ID, FIRST_ITEM_ID, "Other user event on first item");
        insertEvent(dayTwoMorning, admin.getId(), SECOND_ITEM_ID, "Admin event on second item");

        long rangeStart = utcTimestamp(2026, 1, 1, 0, 0);
        long rangeEnd = utcTimestamp(2026, 1, 2, 23, 59);

        TamperproofEventLogDAO dao = TamperproofEventLogDAO.getInstance();

        // No limits: all three events across two days, earliest first.
        List<TamperproofEventLogDAO.EventsForDay> allEvents =
                dao.getEventsForDateRange(rangeStart, rangeEnd, null, null, admin, true, false);
        assertEquals(2, allEvents.size());
        assertEquals(2, allEvents.get(0).getEvents().size());
        assertEquals(dayOneMorning, allEvents.get(0).getEvents().get(0).getDateTime());
        assertEquals(dayOneLateMorning, allEvents.get(0).getEvents().get(1).getDateTime());
        assertEquals(1, allEvents.get(1).getEvents().size());
        assertEquals(dayTwoMorning, allEvents.get(1).getEvents().get(0).getDateTime());

        // User limit: only the admin's two events, on two different days.
        List<TamperproofEventLogDAO.EventsForDay> adminEvents =
                dao.getEventsForDateRange(rangeStart, rangeEnd, admin.getId(), null, admin, true, false);
        assertEquals(2, adminEvents.size());
        assertEquals(1, adminEvents.get(0).getEvents().size());
        assertEquals(dayOneMorning, adminEvents.get(0).getEvents().get(0).getDateTime());
        assertEquals(1, adminEvents.get(1).getEvents().size());
        assertEquals(dayTwoMorning, adminEvents.get(1).getEvents().get(0).getDateTime());

        // Item limit: regression - this used to throw a SQLException because
        // the query ordered by a non-existent column.
        List<TamperproofEventLogDAO.EventsForDay> firstItemEvents =
                dao.getEventsForDateRange(rangeStart, rangeEnd, null, FIRST_ITEM_ID, admin, true, false);
        assertEquals(1, firstItemEvents.size());
        assertEquals(2, firstItemEvents.get(0).getEvents().size());
        assertEquals(dayOneMorning, firstItemEvents.get(0).getEvents().get(0).getDateTime());
        assertEquals(dayOneLateMorning, firstItemEvents.get(0).getEvents().get(1).getDateTime());

        // Both limits: only the admin's event on the first item. This
        // combination used to throw a SQLException too.
        List<TamperproofEventLogDAO.EventsForDay> filteredEvents =
                dao.getEventsForDateRange(rangeStart, rangeEnd, admin.getId(), FIRST_ITEM_ID, admin, true, false);
        assertEquals(1, filteredEvents.size());
        assertEquals(1, filteredEvents.get(0).getEvents().size());
        assertEquals(dayOneMorning, filteredEvents.get(0).getEvents().get(0).getDateTime());
    }

    private void insertEvent(final long dateTime, final String userId, final String itemId, final String event)
            throws Exception {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(INSERT_SQL)) {
            ps.setLong(1, dateTime);
            ps.setString(2, itemId);
            ps.setString(3, event);
            ps.setString(4, userId);
            ps.setNull(5, Types.BLOB);
            ps.executeUpdate();
        }
    }

    private static long utcTimestamp(final int year, final int month, final int day, final int hour, final int minute) {
        Calendar calendar = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
        calendar.clear();
        calendar.set(year, month - 1, day, hour, minute, 0);
        return calendar.getTimeInMillis();
    }
}