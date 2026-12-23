package com.enterprisepasswordsafe.engine.utils;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class StringUtilsTests {

    @Test
    public void testLeadingWhitespaceRemoval() {
        Assertions.assertEquals("1", StringUtils.removeLeadingAndTailingWhitespace(" 1"));
    }

    @Test
    public void testTrailingWhitespaceRemoval() {
        Assertions.assertEquals("1", StringUtils.removeLeadingAndTailingWhitespace("1 "));
    }

    @Test
    public void testWhitespaceRemovalBothEnds() {
        Assertions.assertEquals("1", StringUtils.removeLeadingAndTailingWhitespace(" 1 "));
    }

    @Test
    public void testWhitespaceRemovalEmptiesString() {
        Assertions.assertEquals("", StringUtils.removeLeadingAndTailingWhitespace("  "));
    }

    @Test
    public void testWhitespaceRemovalNullHandling() {
        Assertions.assertEquals(null, StringUtils.removeLeadingAndTailingWhitespace(null));
    }

    @Test
    public void testIsEmptyIdentifiesEmptyStrings() {
        Assertions.assertTrue(StringUtils.isEmpty(""));
    }

    @Test
    public void testIsEmptyIdentifiesNulls() {
        Assertions.assertTrue(StringUtils.isEmpty(null));
    }

    @Test
    public void testIsEmptyIdentifiesNonEmptyStrings() {
        Assertions.assertFalse(StringUtils.isEmpty("1"));
    }

    @Test
    public void testIsAnyEmptySpotsAnEmpty() {
        Assertions.assertTrue(StringUtils.isAnyEmpty("1", "", "2"));
    }

    @Test
    public void testIsAnyEmptyIdentifiesNoneCorrectly() {
        Assertions.assertFalse(StringUtils.isAnyEmpty("1", "2", "3"));
    }

    @Test
    public void testIsNumberIdentifiesDigits() {
        Assertions.assertTrue(StringUtils.isNumber("0"));
        Assertions.assertTrue(StringUtils.isNumber("12345"));
    }

    @Test
    public void testIsNumberRejectsNonDigits() {
        Assertions.assertFalse(StringUtils.isNumber("12a"));
        Assertions.assertFalse(StringUtils.isNumber("a12"));
        Assertions.assertFalse(StringUtils.isNumber("-1"));
        Assertions.assertFalse(StringUtils.isNumber("1.5"));
        Assertions.assertFalse(StringUtils.isNumber(" 1"));
        Assertions.assertFalse(StringUtils.isNumber("1 "));
    }

    @Test
    public void testIsNumberRejectsNull() {
        Assertions.assertFalse(StringUtils.isNumber(null));
    }

    @Test
    public void testIsNumberTreatsEmptyStringAsNumeric() {
        // Legacy behaviour: the empty string contains no non-digit
        // characters, so it is reported as numeric. Pinned so the
        // consolidation from the web-layer copy is provably behaviour-
        // preserving.
        Assertions.assertTrue(StringUtils.isNumber(""));
    }}
