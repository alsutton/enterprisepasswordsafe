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

import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.testing.CountedDatabaseCalls;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.sql.SQLException;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for {@link ConfigurationDAO} — what a configured value reads as, and how
 * often the database is asked.
 *
 * <p>The number of reads matters as much as the values here: an option nobody
 * has set is read on almost every request (the login asks for its access
 * default, every failed login asks for the attempt limit), so a name with no row
 * has to stop being a question after the first time, for exactly as long as a
 * name with a row already does.</p>
 *
 * <p>Each test uses its own property name, because the cache is one per JVM and
 * shared by everything running in the same test.</p>
 */
public class ConfigurationDAOTests {

    private static final AtomicLong NAME_SUFFIX = new AtomicLong();

    @BeforeAll
    public static void initialiseDatabase()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    //------------------------
    // A name with no row.
    //------------------------

    @Test
    public void aNameWithNoRowIsAnsweredByTheCallersDefault()
            throws Exception {
        String name = uniqueName();

        String value = ConfigurationDAO.getInstance().get(name, "the-default");

        assertEquals("the-default", value);
    }

    /**
     * Remembering that a name has no row must not remember the default along
     * with it: two callers asking about the same unset option can ask with
     * different defaults, and each gets the one it asked with.
     */
    @Test
    public void eachCallerAskingAboutAnUnsetNameGetsItsOwnDefault()
            throws Exception {
        String name = uniqueName();

        assertEquals("first", ConfigurationDAO.getInstance().get(name, "first"));
        assertEquals("second", ConfigurationDAO.getInstance().get(name, "second"));
    }

    /**
     * The behaviour the whole cache exists for: the second read of a name the
     * database has no answer for does not ask the database again. Before the
     * absence of a row was remembered, only a row that existed was cached, so an
     * installation running on defaults paid a round trip per read of them.
     */
    @Test
    public void aNameWithNoRowIsReadFromTheDatabaseOnce()
            throws Exception {
        String name = uniqueName();

        int firstRead = CountedDatabaseCalls.statementsPreparedDuring(
                () -> ConfigurationDAO.getInstance().get(name, "the-default"));
        int secondRead = CountedDatabaseCalls.statementsPreparedDuring(
                () -> ConfigurationDAO.getInstance().get(name, "the-default"));

        assertEquals(1, firstRead, "An unread name is one query");
        assertEquals(0, secondRead,
                "A name known not to be in the database is not asked for again until the answer expires");
    }

    //------------------------
    // Values, and what makes a cached answer stop being one.
    //------------------------

    @Test
    public void aStoredValueIsReadOnceAndAnsweredFromTheCacheAfterwards()
            throws Exception {
        String name = uniqueName();
        ConfigurationDAO.getInstance().set(name, "a-value");

        assertEquals("a-value", ConfigurationDAO.getInstance().get(name, "the-default"));

        int reads = CountedDatabaseCalls.statementsPreparedDuring(
                () -> ConfigurationDAO.getInstance().get(name, "the-default"));
        assertEquals(0, reads, "A value already read is not read again");
    }

    /**
     * A value written after the name was found to be missing is visible to the
     * read straight after it: remembering an absence must not delay the arrival
     * of the thing that replaces it.
     */
    @Test
    public void aValueWrittenAfterAnAbsentReadIsSeenByTheNextRead()
            throws Exception {
        String name = uniqueName();
        assertEquals("the-default", ConfigurationDAO.getInstance().get(name, "the-default"));

        ConfigurationDAO.getInstance().set(name, "now-set");

        assertEquals("now-set", ConfigurationDAO.getInstance().get(name, "the-default"));
    }

    /**
     * Deleting is what an administrator does to a value they have just set, so
     * it has to end the cached answer immediately — the same rule a set follows,
     * in the other direction.
     */
    @Test
    public void aDeletedValueIsAnsweredWithTheDefaultAgain()
            throws Exception {
        String name = uniqueName();
        ConfigurationDAO.getInstance().set(name, "temporary");
        assertEquals("temporary", ConfigurationDAO.getInstance().get(name, "the-default"));

        ConfigurationDAO.getInstance().delete(name);

        assertEquals("the-default", ConfigurationDAO.getInstance().get(name, "the-default"));
    }

    /**
     * A value cleared to nothing reads as the default rather than as nothing,
     * whether or not it had been read before being cleared.
     */
    @Test
    public void aClearedValueIsAnsweredWithTheDefault()
            throws Exception {
        String name = uniqueName();
        ConfigurationDAO.getInstance().set(name, "temporary");
        assertEquals("temporary", ConfigurationDAO.getInstance().get(name, "the-default"));

        ConfigurationDAO.getInstance().set(name, null);

        assertNull(ConfigurationDAO.getInstance().get(name, null),
                "A cleared value with no default to fall back on is no value at all");
        assertEquals("the-default", ConfigurationDAO.getInstance().get(name, "the-default"));
    }

    //------------------------
    // Options, which carry their own default.
    //------------------------

    /**
     * {@link ConfigurationOption#getDefaultValue()} is what answers for an
     * option the installation has never set, and such an option is the common
     * case rather than the exception.
     */
    @Test
    public void anOptionNobodyHasSetIsAnsweredWithItsOwnDefault()
            throws Exception {
        ConfigurationOption option = ConfigurationOption.LOGIN_ATTEMPTS;
        ConfigurationDAO.getInstance().delete(option);

        String value = ConfigurationDAO.getValue(option);

        assertEquals(option.getDefaultValue(), value);
        assertTrue(Integer.parseInt(value) > 0,
                "The default attempt count should be a usable number, was " + value);
    }

    @Test
    public void anUnsetOptionIsReadFromTheDatabaseOnce()
            throws Exception {
        ConfigurationOption option = ConfigurationOption.DEFAULT_LOGIN_ACCESS;
        ConfigurationDAO.getInstance().delete(option);

        int firstRead = CountedDatabaseCalls.statementsPreparedDuring(
                () -> ConfigurationDAO.getValue(option));
        int secondRead = CountedDatabaseCalls.statementsPreparedDuring(
                () -> ConfigurationDAO.getValue(option));

        assertEquals(1, firstRead, "The first read of an option is one query");
        assertEquals(0, secondRead, "A login should not pay for the installation default every time");
    }

    //------------------------
    // Fixtures and helpers.
    //------------------------

    /**
     * A property name no other test in this JVM will have read, so that the
     * shared cache cannot answer for it.
     */
    private static String uniqueName()
            throws SQLException {
        String name = "test.property." + NAME_SUFFIX.incrementAndGet();
        ConfigurationDAO.getInstance().delete(name);
        return name;
    }
}
