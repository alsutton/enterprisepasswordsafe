/*
 * Copyright (c) 2017 Carbon Security Ltd. <opensource@carbonsecurity.co.uk>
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

package com.enterprisepasswordsafe.engine.utils;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.util.Calendar;
import java.util.Date;

/**
 * Tests for the date handling utilities.
 */
public class DateFormatterTests {

    private static final long MILLIS_IN_A_DAY = 24 * 60 * 60 * 1000;

    @Test
    public void testConvertToDateParsesYyyymmdd() throws ParseException {
        Date date = DateFormatter.convertToDate("20230115");

        Assertions.assertEquals("20230115", new SimpleDateFormat("yyyyMMdd").format(date));
    }

    @Test
    public void testConvertToDateRejectsGarbage() {
        Assertions.assertThrows(ParseException.class,
                () -> DateFormatter.convertToDate("not-a-date"));
    }

    @Test
    public void testConvertToStringOfMaximumValueIsEmpty() {
        Assertions.assertEquals("", DateFormatter.convertToString(Long.MAX_VALUE));
        Assertions.assertEquals("", DateFormatter.convertToString(Long.MIN_VALUE));
    }

    @Test
    public void testConvertTimeFromDateTimeToStringOfMaximumValueIsEmpty() {
        Assertions.assertEquals("", DateFormatter.convertTimeFromDateTimeToString(Long.MAX_VALUE));
        Assertions.assertEquals("", DateFormatter.convertTimeFromDateTimeToString(Long.MIN_VALUE));
    }

    @Test
    public void testConvertToDateTimeStringContainsTimeAndDate() {
        // Build a known date: 15 January 2023, 13:14:07 local time.
        Calendar calendar = Calendar.getInstance();
        calendar.clear();
        calendar.set(2023, Calendar.JANUARY, 15, 13, 14, 7);
        long datetime = calendar.getTimeInMillis();

        String converted = DateFormatter.convertToDateTimeString(datetime);
        Assertions.assertEquals(new SimpleDateFormat("HH:mm:ss").format(calendar.getTime())
                + " on "
                + new SimpleDateFormat("dd-MMM-yyyy").format(calendar.getTime()), converted);
    }

    @Test
    public void testGetDateInFutureIsWholeDaysApartFromMidnightToday() {
        Assertions.assertEquals(MILLIS_IN_A_DAY,
                DateFormatter.getDateInFuture(1) - DateFormatter.getToday());
        Assertions.assertEquals(10 * MILLIS_IN_A_DAY,
                DateFormatter.getDateInFuture(10) - DateFormatter.getToday());
    }

    @Test
    public void testGetDateInPastMirrorsGetDateInFuture() {
        Assertions.assertEquals(DateFormatter.getDateInFuture(-3), DateFormatter.getDateInPast(3));
    }

    @Test
    public void testTodayIsAtMidnight() {
        long today = DateFormatter.getToday();
        Calendar calendar = Calendar.getInstance();
        calendar.setTimeInMillis(today);

        Assertions.assertEquals(0, calendar.get(Calendar.HOUR_OF_DAY));
        Assertions.assertEquals(0, calendar.get(Calendar.MINUTE));
        Assertions.assertEquals(0, calendar.get(Calendar.SECOND));
        Assertions.assertEquals(0, calendar.get(Calendar.MILLISECOND));
    }

    @Test
    public void testStripTimeRoundsDownToDayBoundary() {
        long someTime = 1234567890123L;
        long stripped = DateFormatter.stripTime(someTime);

        Assertions.assertEquals((someTime / MILLIS_IN_A_DAY) * MILLIS_IN_A_DAY, stripped);
        Assertions.assertEquals(0, stripped % MILLIS_IN_A_DAY);
    }

    @Test
    public void testDaysInPastCountsBackwards() {
        Assertions.assertEquals(-10, DateFormatter.daysInPast(DateFormatter.getDateInPast(10)));
    }

    @Test
    public void testCombineDateReturnsMinimumValueOnMissingComponents() {
        Assertions.assertEquals(Long.MIN_VALUE, DateFormatter.combineDate("", "01", "2023"));
        Assertions.assertEquals(Long.MIN_VALUE, DateFormatter.combineDate("01", "", "2023"));
        Assertions.assertEquals(Long.MIN_VALUE, DateFormatter.combineDate("01", "01", ""));
    }

    @Test
    public void testCombineDateSetsRequestedFields() {
        Calendar calendar = Calendar.getInstance();
        calendar.clear();
        calendar.set(2023, Calendar.MARCH, 11);
        long expected = calendar.getTimeInMillis();

        Assertions.assertEquals(expected, DateFormatter.combineDate("11", "2", "2023"));
    }
}
