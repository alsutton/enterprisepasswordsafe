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

package com.enterprisepasswordsafe.engine.utils;

import java.text.ParseException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.Month;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.TextStyle;
import java.util.Date;
import java.util.Locale;

/**
 * Date and time utilities for the epoch-millisecond values used
 * throughout EPS, implemented on java.time. "Day" values are floored to
 * midnight in the system's default time zone, matching the convention
 * used by {@link #getToday()}.
 */
public final class DateFormatter {

    /**
     * The value returned when a null date is passed.
     */
    private static final String EMPTY_STRING = "";

    /**
     * The number of milliseconds in a day.
     */
    private static final long MILLIS_IN_A_DAY = 24 * 60 * 60 * 1000;

    /**
     * The yyyymmdd format handled by {@link #convertToDate(String)}.
     */
    private static final DateTimeFormatter COMPACT_DATE_FORMAT = DateTimeFormatter.BASIC_ISO_DATE;

    /**
     * The user-readable date format, e.g. "15-Jan-2023".
     */
    private static final DateTimeFormatter READABLE_DATE_FORMAT = DateTimeFormatter.ofPattern("dd-MMM-yyyy");

    /**
     * The user-readable time format, e.g. "13:14:07".
     */
    private static final DateTimeFormatter READABLE_TIME_FORMAT = DateTimeFormatter.ofPattern("HH:mm:ss");

    /**
     * The number of milliseconds in a minute.
     */
    public static final int MILLIS_IN_MINUTE = 60000;

    /**
     * The number of seconds in a minute.
     */
    public static final int SECONDS_IN_MINUTE = 60;

    /**
     * Private constructor to prevent instantiation by other objects.
     */
    private DateFormatter() {
    }

    /**
     * Get the date string representation of today, at midnight in the
     * system's default time zone.
     *
     * @return The date string representation of today.
     */
    public static long getToday() {
        return midnightOf(LocalDate.now());
    }

    /**
     * Get the date for a specific number of days in the future.
     *
     * @param daysToAdd The number of days in the future to get the date for.
     *
     * @return The date representation of that day, at midnight.
     */
    public static long getDateInFuture(final int daysToAdd) {
        return midnightOf(LocalDate.now().plusDays(daysToAdd));
    }

    /**
     * Get the date for a specific number of days in the past.
     *
     * @param daysToSubtract The number of days in the past to get the date for.
     *
     * @return The date representation of that day, at midnight.
     */
    public static long getDateInPast(final int daysToSubtract) {
        return getDateInFuture(0 - daysToSubtract);
    }

    /**
     * Get the time and date string representation of now.
     *
     * @return The time and date representation of now, in epoch milliseconds.
     */
    public static long getNow() {
        return System.currentTimeMillis();
    }

    /**
     * Convert a yyyymmdd string to a date.
     *
     * @param date The String date to convert.
     *
     * @return The Date representation, at midnight in the system's default
     * time zone.
     *
     * @throws ParseException Thrown if the string is not a valid yyyymmdd date.
     */
    public static Date convertToDate(final String date) throws ParseException {
        try {
            return Date.from(LocalDate.parse(date, COMPACT_DATE_FORMAT)
                    .atStartOfDay(ZoneId.systemDefault())
                    .toInstant());
        } catch (DateTimeParseException e) {
            throw new ParseException(e.getMessage(), e.getErrorIndex());
        }
    }

    /**
     * Get a specified number of seconds ago.
     *
     * @param secondsToSubtract The number of seconds in the past to get the time for.
     *
     * @return The time representation of that moment, in epoch milliseconds.
     */
    public static long getTimeInPast(final int secondsToSubtract) {
        return System.currentTimeMillis() - secondsToSubtract * 1000L;
    }

    /**
     * Gets the text for a specific date, e.g. "15-Jan-2023".
     *
     * @param date The date (epoch milliseconds) to return the text for.
     *
     * @return The text for the specified date, or an empty string for the
     * sentinel values {@link Long#MAX_VALUE} and {@link Long#MIN_VALUE}.
     */
    public static String convertToString(final long date) {
        if (date == Long.MAX_VALUE || date == Long.MIN_VALUE) {
            return EMPTY_STRING;
        }

        return LocalDate.ofInstant(Instant.ofEpochMilli(date), ZoneId.systemDefault())
                .format(READABLE_DATE_FORMAT);
    }

    /**
     * Extracts the time from a datetime value and converts it to human
     * readable form, e.g. "13:14:07".
     *
     * @param datetime The datetime (epoch milliseconds) to extract the time from.
     *
     * @return The text for the time, or an empty string for the sentinel
     * values {@link Long#MAX_VALUE} and {@link Long#MIN_VALUE}.
     */
    public static String convertTimeFromDateTimeToString(final long datetime) {
        if (datetime == Long.MAX_VALUE || datetime == Long.MIN_VALUE) {
            return EMPTY_STRING;
        }

        return LocalDateTime.ofInstant(Instant.ofEpochMilli(datetime), ZoneId.systemDefault())
                .format(READABLE_TIME_FORMAT);
    }

    /**
     * Get the text for a specified date and time, e.g.
     * "13:14:07 on 15-Jan-2023".
     *
     * @param datetime The datetime (epoch milliseconds) to convert.
     *
     * @return A user readable text equivalent.
     */
    public static String convertToDateTimeString(final long datetime) {
        return convertTimeFromDateTimeToString(datetime) + " on " + convertToString(datetime);
    }

    /**
     * Combines a day, month and year into a midnight epoch-millisecond
     * value. The month is zero-based (0 = January), matching
     * {@link java.util.Calendar#MONTH}.
     *
     * @param day The day of the month for the combined value.
     * @param month The zero-based month for the combined value.
     * @param year The year for the combined value.
     *
     * @return The combined value at midnight, or {@link Long#MIN_VALUE} if
     * any component is empty.
     *
     * @throws NumberFormatException if a component is not a number.
     * @throws java.time.DateTimeException if the components are not a valid
     * date.
     */
    public static long combineDate(final String day, final String month, final String year) {
        if (StringUtils.isAnyEmpty(day, month, year)) {
            return Long.MIN_VALUE;
        }

        return midnightOf(LocalDate.of(
                Integer.parseInt(year),
                Integer.parseInt(month) + 1,
                Integer.parseInt(day)));
    }

    /**
     * Strips out the time from any long representation of a date, flooring
     * it to midnight in the system's default time zone — the same
     * convention as {@link #getToday()}.
     *
     * @param datetime The datetime (epoch milliseconds) to strip.
     *
     * @return Midnight on the same local day as the input.
     */
    public static long stripTime(final long datetime) {
        return midnightOf(LocalDate.ofInstant(Instant.ofEpochMilli(datetime), ZoneId.systemDefault()));
    }

    /**
     * Return the number of days in the past a specific time is.
     *
     * @param date The time to get the value for.
     *
     * @return The number of days in the past the time is.
     */
    public static long daysInPast(long date) {
        return (date - getNow()) / MILLIS_IN_A_DAY;
    }

    /**
     * Gets the short English name of a month, e.g. "Jan" for January.
     *
     * @param oneBasedMonth The month, 1 (January) to 12 (December).
     *
     * @return The three-letter name of the month.
     *
     * @throws java.time.DateTimeException if the month is out of range.
     */
    public static String getMonthName(final int oneBasedMonth) {
        return Month.of(oneBasedMonth).getDisplayName(TextStyle.SHORT, Locale.ENGLISH);
    }

    /**
     * The epoch milliseconds of midnight on the given local day, in the
     * system's default time zone.
     */
    private static long midnightOf(final LocalDate date) {
        return date.atStartOfDay(ZoneId.systemDefault()).toInstant().toEpochMilli();
    }
}