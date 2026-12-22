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

package com.enterprisepasswordsafe.ui.web.utils;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import com.enterprisepasswordsafe.database.PasswordRestriction;

import java.lang.reflect.Field;
import java.security.SecureRandom;

/**
 * Tests for the password generation logic.
 */
public class PasswordGeneratorTests {

    private static final String UPPER_AND_LOWER_AND_NUMERIC =
            PasswordRestriction.UPPER_PASSWORD_CHARS
                    + PasswordRestriction.LOWER_PASSWORD_CHARS
                    + PasswordRestriction.NUMERIC_PASSWORD_CHARS;

    private final PasswordGenerator generator = PasswordGenerator.getInstance();

    private static int countMatching(final String password, final String allowedChars) {
        int count = 0;
        for (int i = 0; i < password.length(); i++) {
            if (allowedChars.indexOf(password.charAt(i)) != -1) {
                count++;
            }
        }
        return count;
    }

    private static void assertContainsAtLeast(final String password, final String allowedChars,
                                              final int minimum) {
        Assertions.assertTrue(countMatching(password, allowedChars) >= minimum,
                "Expected at least " + minimum + " characters from the allowed set in '"
                        + password + "'");
    }

    @Test
    public void testGenerateHonoursExactLengthWhenMinEqualsMax() {
        String password = generator.generate(1, 1, 1, 0, 8, 8, "", false);

        Assertions.assertEquals(8, password.length());
    }

    @Test
    public void testGenerateRespectsMinimumCountsOfEachClass() {
        for (int iteration = 0; iteration < 25; iteration++) {
            String password = generator.generate(2, 3, 2, 0, 10, 12, "", false);

            assertContainsAtLeast(password, PasswordRestriction.UPPER_PASSWORD_CHARS, 2);
            assertContainsAtLeast(password, PasswordRestriction.LOWER_PASSWORD_CHARS, 3);
            assertContainsAtLeast(password, PasswordRestriction.NUMERIC_PASSWORD_CHARS, 2);
            Assertions.assertTrue(password.length() >= 7, "Password shorter than its requirements");
        }
    }

    @Test
    public void testGeneratedPasswordOnlyUsesAllowedCharacters() {
        String password = generator.generate(1, 1, 1, 0, 8, 12, "", false);

        Assertions.assertEquals(password.length(), countMatching(password, UPPER_AND_LOWER_AND_NUMERIC),
                "Password contains characters outside the allowed set");
    }

    @Test
    public void testStartSpecialForcesInitialSpecialCharacter() {
        for (int iteration = 0; iteration < 25; iteration++) {
            String password = generator.generate(1, 1, 1, 2, 10, 12, "!@#", true);

            Assertions.assertTrue("!@#".indexOf(password.charAt(0)) != -1,
                    "Password does not start with a special character: '" + password + "'");
            assertContainsAtLeast(password, "!@#", 2);
        }
    }

    @Test
    public void testSpecialCharactersUsedWhenRequested() {
        for (int iteration = 0; iteration < 25; iteration++) {
            String password = generator.generate(0, 0, 0, 3, 8, 12, "%&*", false);

            assertContainsAtLeast(password, "%&*", 3);
        }
    }

    @Test
    public void testDefaultGenerateProducesReasonablePassword() {
        String password = generator.generate();

        Assertions.assertTrue(password.length() >= 8, "Password is too short");
        Assertions.assertTrue(password.length() <= 16, "Password is too long");
    }

    @Test
    public void testRandomPasswordIsFixedLengthOfAlphanumericCharacters() {
        String password = generator.getRandomPassword();

        Assertions.assertEquals(8, password.length());
        Assertions.assertEquals(password.length(),
                countMatching(password, UPPER_AND_LOWER_AND_NUMERIC));
    }

    @Test
    public void testRandomNumberGeneratorIsCryptographicallySecure() throws Exception {
        // Regression: password generation used java.util.Random, which is
        // predictable from its state. Generated credentials must come from
        // a cryptographically secure source.
        Field field = PasswordGenerator.class.getDeclaredField("RANDOM_NUMBER_GENERATOR");

        Assertions.assertEquals(SecureRandom.class, field.getType(),
                "Password generation must use a SecureRandom, not a predictable generator");
    }

    @Test
    public void testShufflePreservesExactCharacterCounts() {
        // With min == max and the requested class counts exactly filling the
        // length, every character must survive the shuffle: 2 upper, 3 lower
        // and 2 numeric, in any order.
        for (int iteration = 0; iteration < 25; iteration++) {
            String password = generator.generate(2, 3, 2, 0, 7, 7, "", false);

            Assertions.assertEquals(7, password.length());
            Assertions.assertEquals(2, countMatching(password, PasswordRestriction.UPPER_PASSWORD_CHARS));
            Assertions.assertEquals(3, countMatching(password, PasswordRestriction.LOWER_PASSWORD_CHARS));
            Assertions.assertEquals(2, countMatching(password, PasswordRestriction.NUMERIC_PASSWORD_CHARS));
        }
    }
}
