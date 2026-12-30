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

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

/**
 * Tests for the {@link PasswordRestriction} entity. The policy description
 * generation (getEnabledSettingsStrings()/getCharactersPhrase(), exposed via
 * toString()) and the verify()/isRestrictive() logic are covered here with
 * purely in-memory entities — no database required.
 */
public class PasswordRestrictionTests {

    private static final String NO_LIMITS =
            "There are no restrictions on the contents of the password.";

    private static PasswordRestriction restriction(final int minLower, final int minUpper,
                                                   final int minNumeric, final int minSpecial,
                                                   final int minLength, final int maxLength,
                                                   final String specialCharacters) {
        return new PasswordRestriction("Test restriction", minLower, minUpper, minNumeric,
                minSpecial, minLength, maxLength, specialCharacters, 0);
    }

    @Test
    public void testConstructorStoresAllSettings() {
        PasswordRestriction restriction =
                new PasswordRestriction("My policy", 1, 2, 3, 4, 8, 32, "!@#", 90);

        Assertions.assertEquals("My policy", restriction.getName());
        Assertions.assertEquals(1, restriction.getMinLower());
        Assertions.assertEquals(2, restriction.getMinUpper());
        Assertions.assertEquals(3, restriction.getMinNumeric());
        Assertions.assertEquals(4, restriction.getMinSpecial());
        Assertions.assertEquals(8, restriction.getMinLength());
        Assertions.assertEquals(32, restriction.getMaxLength());
        Assertions.assertEquals("!@#", restriction.getSpecialCharacters());
        Assertions.assertEquals(90, restriction.getLifetime());
        Assertions.assertNotNull(restriction.getId());

        restriction.setId("new-id");
        restriction.setName("Renamed");
        Assertions.assertEquals("new-id", restriction.getId());
        Assertions.assertEquals("Renamed", restriction.getName());
    }

    @Test
    public void testToStringReportsNoRestrictionsWhenNothingIsEnabled() {
        PasswordRestriction restriction = restriction(0, 0, 0, 0, 0, 16, "");
        Assertions.assertEquals(NO_LIMITS, restriction.toString());
    }
    @Test
    public void testToStringOnlyIncludesPositiveSettings() {
        // Only the lower case requirement is enabled.
        PasswordRestriction lowerOnly = restriction(2, 0, 0, 0, 0, 20, "");
        Assertions.assertEquals(
                "The password must have at least 2 lower case characters at most 20 characters in total",
                lowerOnly.toString());

        // Only the upper case requirement is enabled.
        PasswordRestriction upperOnly = restriction(0, 3, 0, 0, 0, 16, "");
        Assertions.assertEquals(
                "The password must have at least 3 upper case characters at most 16 characters in total",
                upperOnly.toString());

        // Only the numeric requirement is enabled.
        PasswordRestriction numericOnly = restriction(0, 0, 1, 0, 0, 16, "");
        Assertions.assertEquals(
                "The password must have at least 1 numeric character at most 16 characters in total",
                numericOnly.toString());

        // Only the special character requirement is enabled: the configured
        // special characters are listed verbatim inside single quotes.
        PasswordRestriction specialOnly = restriction(0, 0, 0, 2, 0, 16, "!@#");
        Assertions.assertEquals(
                "The password must have at least 2 non alpha-numeric characters from the set '!@#' at most 16 characters in total",
                specialOnly.toString());
    }

    @Test
    public void testCharacterPhraseIsSingularWhenCountIsOne() {
        PasswordRestriction lower = restriction(1, 0, 0, 0, 0, 16, "");
        Assertions.assertEquals(
                "The password must have at least 1 lower case character at most 16 characters in total",
                lower.toString());

        PasswordRestriction upper = restriction(0, 1, 0, 0, 0, 16, "");
        Assertions.assertEquals(
                "The password must have at least 1 upper case character at most 16 characters in total",
                upper.toString());

        PasswordRestriction numeric = restriction(0, 0, 1, 0, 0, 16, "");
        Assertions.assertEquals(
                "The password must have at least 1 numeric character at most 16 characters in total",
                numeric.toString());

        PasswordRestriction special = restriction(0, 0, 0, 1, 0, 16, "!@#");
        Assertions.assertEquals(
                "The password must have at least 1 non alpha-numeric character from the set '!@#' at most 16 characters in total",
                special.toString());

        // The total length section uses the singular phrase for one too.
        PasswordRestriction totalOnly = restriction(0, 0, 0, 0, 1, 16, "");
        Assertions.assertEquals(
                "The password must have at least 1 character in total at most 16 characters in total",
                totalOnly.toString());
    }

    @Test
    public void testCharacterPhraseIsPluralWhenCountIsNotOne() {
        PasswordRestriction lower = restriction(2, 0, 0, 0, 0, 16, "");
        Assertions.assertEquals(
                "The password must have at least 2 lower case characters at most 16 characters in total",
                lower.toString());

        PasswordRestriction upper = restriction(0, 5, 0, 0, 0, 16, "");
        Assertions.assertEquals(
                "The password must have at least 5 upper case characters at most 16 characters in total",
                upper.toString());

        PasswordRestriction numeric = restriction(0, 0, 3, 0, 0, 16, "");
        Assertions.assertEquals(
                "The password must have at least 3 numeric characters at most 16 characters in total",
                numeric.toString());

        PasswordRestriction special = restriction(0, 0, 0, 4, 0, 16, "%^&");
        Assertions.assertEquals(
                "The password must have at least 4 non alpha-numeric characters from the set '%^&' at most 16 characters in total",
                special.toString());

        // The total length section uses the plural phrase for other counts.
        PasswordRestriction totalOnly = restriction(0, 0, 0, 0, 10, 16, "");
        Assertions.assertEquals(
                "The password must have at least 10 characters in total at most 16 characters in total",
                totalOnly.toString());
    }

    @Test
    public void testTotalLengthSectionOmittedWhenMinLengthDoesNotExceedOtherMinimums() {
        // minLength equal to the sum of the character minimums: no total
        // length section.
        PasswordRestriction equal = restriction(2, 2, 2, 2, 8, 32, "!@#");
        String equalText = equal.toString();
        Assertions.assertEquals(
                "The password must have at least 2 non alpha-numeric characters from the set '!@#', "
                        + "2 numeric characters, 2 lower case characters, and 2 upper case characters, "
                        + "and at most 32 characters in total",
                equalText);
        Assertions.assertFalse(equalText.contains("8 characters in total"));

        // minLength less than the sum of the character minimums: no total
        // length section either.
        PasswordRestriction less = restriction(3, 3, 3, 3, 4, 32, "!@#");
        String lessText = less.toString();
        Assertions.assertEquals(
                "The password must have at least 3 non alpha-numeric characters from the set '!@#', "
                        + "3 numeric characters, 3 lower case characters, and 3 upper case characters, "
                        + "and at most 32 characters in total",
                lessText);
        Assertions.assertFalse(lessText.contains("4 characters in total"));
    }

    @Test
    public void testTotalLengthSectionIncludedWhenMinLengthExceedsOtherMinimums() {
        // minLength one greater than the sum of the character minimums: the
        // total length section is appended after the character sections.
        PasswordRestriction restriction = restriction(2, 2, 2, 2, 9, 32, "!@#");
        Assertions.assertEquals(
                "The password must have at least 2 non alpha-numeric characters from the set '!@#', "
                        + "2 numeric characters, 2 lower case characters, 2 upper case characters, "
                        + "and 9 characters in total, and at most 32 characters in total",
                restriction.toString());
    }

    @Test
    public void testSectionsAreOrderedSpecialNumericLowerUpperThenTotal() {
        PasswordRestriction restriction = restriction(1, 1, 2, 3, 0, 32, "!@#");
        String text = restriction.toString();

        // Exact ordering: special, numeric, lower case, upper case, then the
        // conditional total length section.
        Assertions.assertEquals(
                "The password must have at least 3 non alpha-numeric characters from the set '!@#', "
                        + "2 numeric characters, 1 lower case character, and 1 upper case character, "
                        + "and at most 32 characters in total",
                text);

        // The special character section quotes the configured special
        // characters and comes first.
        int specialIndex = text.indexOf("non alpha-numeric");
        // " numeric " (spaced) does not occur inside "alpha-numeric".
        int numericIndex = text.indexOf(" numeric ");
        int lowerIndex = text.indexOf(" lower case ");
        int upperIndex = text.indexOf(" upper case ");
        Assertions.assertTrue(specialIndex >= 0);
        Assertions.assertTrue(numericIndex > specialIndex);
        Assertions.assertTrue(lowerIndex > numericIndex);
        Assertions.assertTrue(upperIndex > lowerIndex);

        // When enabled, the total length section comes last — after the upper
        // case section and before the trailing maximum length text.
        PasswordRestriction withTotal = restriction(1, 1, 2, 3, 8, 32, "!@#");
        String withTotalText = withTotal.toString();
        Assertions.assertEquals(
                "The password must have at least 3 non alpha-numeric characters from the set '!@#', "
                        + "2 numeric characters, 1 lower case character, 1 upper case character, "
                        + "and 8 characters in total, and at most 32 characters in total",
                withTotalText);
        int upperIndex2 = withTotalText.indexOf(" upper case ");
        int totalIndex = withTotalText.indexOf("8 characters in total");
        int atMostIndex = withTotalText.indexOf(" at most ");
        Assertions.assertTrue(upperIndex2 >= 0);
        Assertions.assertTrue(totalIndex > upperIndex2);
        Assertions.assertTrue(totalIndex < atMostIndex);
    }

    @Test
    public void testVerifyAcceptsPasswordsMeetingAllRequirements() {
        PasswordRestriction restriction = restriction(1, 1, 1, 1, 8, 16, "!@#");

        // Exactly the minimum length.
        Assertions.assertTrue(restriction.verify("Abcdef1!"));
        // Longer, but within the maximum length.
        Assertions.assertTrue(restriction.verify("QwertyUi1!"));
        // Exactly the maximum length.
        Assertions.assertTrue(restriction.verify("Aabcdefg12345!@#"));
    }

    @Test
    public void testVerifyRejectsPasswordsFailingTheRequirements() {
        PasswordRestriction restriction = restriction(1, 1, 1, 1, 8, 16, "!@#");

        // Too short.
        Assertions.assertFalse(restriction.verify("Ab1!"));
        // Too long.
        Assertions.assertFalse(restriction.verify("Abcdefghij12345!@#"));
        // No upper case character.
        Assertions.assertFalse(restriction.verify("abcdefg1!"));
        // No lower case character.
        Assertions.assertFalse(restriction.verify("ABCDEFG1!"));
        // No numeric character.
        Assertions.assertFalse(restriction.verify("Abcdefg!"));
        // No special character.
        Assertions.assertFalse(restriction.verify("Abcdefg1"));
    }

    @Test
    public void testIsRestrictiveReflectsWhetherAnyRequirementIsSet() {
        // Nothing enabled: not restrictive.
        Assertions.assertFalse(restriction(0, 0, 0, 0, 0, 16, "").isRestrictive());

        // Any positive character class minimum makes the policy restrictive.
        Assertions.assertTrue(restriction(1, 0, 0, 0, 0, 16, "").isRestrictive());
        Assertions.assertTrue(restriction(0, 1, 0, 0, 0, 16, "").isRestrictive());
        Assertions.assertTrue(restriction(0, 0, 1, 0, 0, 16, "").isRestrictive());
        Assertions.assertTrue(restriction(0, 0, 0, 1, 0, 16, "!@#").isRestrictive());

        // A minLength greater than the sum of the character minimums counts as
        // restrictive even when no character class is required.
        Assertions.assertTrue(restriction(0, 0, 0, 0, 8, 16, "").isRestrictive());
        // minLength at or below the sum of the (zero) character minimums does
        // not.
        Assertions.assertFalse(restriction(0, 0, 0, 0, 0, 16, "").isRestrictive());
    }
}
