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

package com.enterprisepasswordsafe.ui.web.servlets;

import javax.servlet.ServletException;

/**
 * Shared parsing and validation for the password-restriction add and edit
 * forms. The database schema intentionally imposes no additional bounds;
 * these checks keep invalid form values out of the persistence layer.
 */
final class PasswordRestrictionFormSupport {

    private PasswordRestrictionFormSupport() {
    }

    /**
     * Parses a form integer, retaining the servlet's field-specific error
     * convention for missing and non-numeric values.
     */
    static int parseInteger(final String value, final String errorMessage)
            throws ServletException {
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException ex) {
            throw new ServletException(errorMessage);
        }
    }

    /**
     * Validates values before either handler calls the DAO. Zero is valid for
     * every numeric field: in particular, a zero lifetime means non-expiring.
     */
    static void validate(final String name, final int specialCount,
            final int numericCount, final int upperCount, final int lowerCount,
            final int minLength, final int maxLength, final int lifespan)
            throws ServletException {
        if (name == null || name.isBlank()) {
            throw new ServletException("The name must not be blank.");
        }
        requireNonNegative(specialCount,
                "The minimum number of special characters must not be negative.");
        requireNonNegative(numericCount,
                "The minimum number of numeric characters must not be negative.");
        requireNonNegative(upperCount,
                "The minimum number of upper case characters must not be negative.");
        requireNonNegative(lowerCount,
                "The minimum number of lower case characters must not be negative.");
        requireNonNegative(minLength, "The minimum length must not be negative.");
        requireNonNegative(maxLength, "The maximum length must not be negative.");
        requireNonNegative(lifespan, "The default validity must not be negative.");
        if (minLength > maxLength) {
            throw new ServletException(
                    "The minimum length must not be greater than the maximum length.");
        }
    }

    private static void requireNonNegative(final int value, final String errorMessage)
            throws ServletException {
        if (value < 0) {
            throw new ServletException(errorMessage);
        }
    }
}
