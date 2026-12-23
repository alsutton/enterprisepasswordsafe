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

/**
 * String Utilities
 */
public final class StringUtils {

    /**
     * Private constructor to avoid instantiation.
     */

    private StringUtils() {
        super();
    }

    public static String removeLeadingAndTailingWhitespace(final String string) {
        if (string == null) {
            return null;
        }
        
        return string.trim();
    }

    public static boolean isEmpty(final String string) {
        return string == null || string.isEmpty();
    }

    public static boolean isAnyEmpty(final String... strings) {
        for (String string : strings) {
            if (isEmpty(string)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Tests whether the string consists solely of decimal digits.
     *
     * <p>Note: the empty string contains no non-digit characters and so
     * is reported as numeric (legacy behaviour, retained when this method
     * was consolidated here from the web-layer copy).
     *
     * @param value The string to test.
     *
     * @return true if the value is non-null and contains only digits.
     */

    public static boolean isNumber(final String value) {
        if(value == null) {
            return false;
        }

        for(char c : value.toCharArray()) {
            if(!Character.isDigit(c)) {
                return false;
            }
        }

        return true;
    }

}