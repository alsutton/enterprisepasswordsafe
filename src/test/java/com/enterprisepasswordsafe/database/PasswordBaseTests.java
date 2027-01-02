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

import com.enterprisepasswordsafe.engine.accesscontrol.AccessControl;
import com.enterprisepasswordsafe.engine.utils.DateFormatter;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for {@link PasswordBase}.
 *
 * <p>These are pure in-memory unit tests: no database is booted. The expiry
 * related tests pin the boundary branches of
 * {@link PasswordBase#getTimeToExpire()},
 * {@link PasswordBase#isExpired()} and {@link PasswordBase#expires()} against
 * values derived from {@link DateFormatter} and the current time in the same
 * way the production code does, so the assertions hold whatever day the test
 * suite runs on.</p>
 */
public class PasswordBaseTests {

    /**
     * Must match the production constant in {@link PasswordBase}.
     */
    private static final long MILLIS_IN_A_DAY = 24 * 60 * 60 * 1000;

    /**
     * A margin used when anchoring expiries to "now". Production measures the
     * distance to expiry in whole days from the current instant, so an expiry
     * a little over a whole number of days away always truncates to that whole
     * number before the production "+1" adjustment. The one hour margin is far
     * larger than any delay between computing the expected value and calling
     * the method under test, which keeps the assertions stable across midnight
     * boundaries.
     */
    private static final long ONE_HOUR_IN_MILLIS = 60 * 60 * 1000;

    // ------------------------------------------------------------------
    // getTimeToExpire()
    // ------------------------------------------------------------------

    @Test
    public void testGetTimeToExpireReturnsNeverExpiresForMaxValueExpiry() {
        TestPassword password = new TestPassword("never-expires");
        password.setExpiry(Long.MAX_VALUE);

        assertEquals("Never Expires", password.getTimeToExpire());
    }

    @Test
    public void testGetTimeToExpireReturnsExpiringTodayWhenExpiryIsToday() {
        TestPassword password = new TestPassword("expiring-today");
        // The production code compares against midnight of the current day.
        password.setExpiry(DateFormatter.getToday());

        assertEquals("Expiring Today", password.getTimeToExpire());
    }

    @Test
    public void testGetTimeToExpireReturnsExpiredWhenExpiryInPast() {
        TestPassword password = new TestPassword("expired");
        password.setExpiry(DateFormatter.getDateInPast(1));

        assertEquals("Expired", password.getTimeToExpire());

        // Well in the past as well.
        password.setExpiry(DateFormatter.getDateInPast(365));
        assertEquals("Expired", password.getTimeToExpire());
    }

    @Test
    public void testGetTimeToExpireReturnsExpiresTomorrowForNearFutureExpiry() {
        TestPassword password = new TestPassword("expires-tomorrow");
        // Any expiry less than a day away from "now" lands on the tomorrow
        // branch: the whole-day distance truncates to 0 days before the
        // production "+1" adjustment makes it 1. Anchoring to "now" rather
        // than to tomorrow's midnight keeps this assertion stable even if
        // the test runs exactly at midnight.
        password.setExpiry(System.currentTimeMillis() + ONE_HOUR_IN_MILLIS);

        assertEquals("Expires Tomorrow", password.getTimeToExpire());
    }

    @Test
    public void testGetTimeToExpireReturnsDaysUntilExpiry() {
        long now = System.currentTimeMillis();

        for (int days = 2; days <= 10; days++) {
            TestPassword password = new TestPassword("n-days");
            // (days - 1) whole days plus a one hour margin away from "now":
            // the whole-day distance truncates to (days - 1), and the
            // production "+1" adjustment reports "days".
            password.setExpiry(now + ((days - 1) * MILLIS_IN_A_DAY)
                    + ONE_HOUR_IN_MILLIS);

            assertEquals("Expires in " + days + " days",
                    password.getTimeToExpire());
        }
    }

    // ------------------------------------------------------------------
    // isExpired() / expires()
    // ------------------------------------------------------------------

    @Test
    public void testIsExpiredComparesAgainstMidnightToday() {
        TestPassword password = new TestPassword("is-expired");

        password.setExpiry(Long.MAX_VALUE);
        assertFalse(password.isExpired());

        // Strictly before today: expired.
        password.setExpiry(DateFormatter.getDateInPast(1));
        assertTrue(password.isExpired());

        // Exactly at today's midnight: not (yet) expired.
        password.setExpiry(DateFormatter.getToday());
        assertFalse(password.isExpired());

        // In the future: not expired.
        password.setExpiry(DateFormatter.getDateInFuture(1));
        assertFalse(password.isExpired());
    }

    @Test
    public void testExpiresDistinguishesFiniteExpiryFromMaxValue() {
        TestPassword password = new TestPassword("expires");

        // The default expiry is Long.MAX_VALUE, i.e. the password never
        // expires.
        assertEquals(Long.MAX_VALUE, password.getExpiry());
        assertFalse(password.expires());

        // Any finite expiry date, even one in the past, counts as "expires".
        password.setExpiry(DateFormatter.getDateInPast(1));
        assertTrue(password.expires());

        password.setExpiry(DateFormatter.getDateInFuture(1));
        assertTrue(password.expires());

        // Going back to the sentinel value reverts to "never expires".
        password.setExpiry(Long.MAX_VALUE);
        assertFalse(password.expires());
    }

    // ------------------------------------------------------------------
    // Custom fields
    // ------------------------------------------------------------------

    @Test
    public void testCustomFieldOperationsAreNullSafeBeforeAnyFieldIsSet() {
        TestPassword password = new TestPassword("no-fields");

        assertNull(password.getCustomField("missing"));
        assertNull(password.getAllCustomFields());

        // Deleting from an instance that has never had a custom field set
        // must not throw (the backing map is null until the first set).
        password.deleteCustomField("missing");

        // Adding an empty set of fields must not create the map either.
        password.addAllCustomFields(new HashMap<>());
        assertNull(password.getAllCustomFields());
        assertNull(password.getCustomField("missing"));
    }

    @Test
    public void testDeleteCustomFieldRemovesOnlyTheNamedField() {
        TestPassword password = new TestPassword("delete-field");
        password.setCustomField("one", "1");
        password.setCustomField("two", "2");

        password.deleteCustomField("one");

        assertNull(password.getCustomField("one"));
        assertEquals("2", password.getCustomField("two"));
        assertEquals(Map.of("two", "2"), password.getAllCustomFields());

        // Deleting a field that isn't present is a no-op.
        password.deleteCustomField("missing");
        assertEquals(Map.of("two", "2"), password.getAllCustomFields());
    }

    @Test
    public void testSetCustomFieldOverwritesExistingValue() {
        TestPassword password = new TestPassword("set-field");

        password.setCustomField("key", "first");
        assertEquals("first", password.getCustomField("key"));

        // Setting the same name again replaces the value rather than
        // adding a duplicate.
        password.setCustomField("key", "second");
        assertEquals("second", password.getCustomField("key"));
        assertEquals(1, password.getAllCustomFields().size());
    }

    @Test
    public void testAddAllCustomFieldsCopiesAndOverwritesEntries() {
        TestPassword password = new TestPassword("add-all");

        // Copies all entries into an instance with no custom fields yet
        // (the backing map is created lazily by setCustomField).
        Map<String, String> initial = new HashMap<>();
        initial.put("a", "1");
        initial.put("b", "2");
        password.addAllCustomFields(initial);

        assertEquals("1", password.getCustomField("a"));
        assertEquals("2", password.getCustomField("b"));
        assertEquals(initial, password.getAllCustomFields());

        // Existing entries are overwritten, new entries are added and
        // unrelated fields are left untouched.
        password.setCustomField("keep", "unchanged");
        Map<String, String> updates = new HashMap<>();
        updates.put("a", "updated");
        updates.put("c", "3");
        password.addAllCustomFields(updates);

        assertEquals("updated", password.getCustomField("a"));
        assertEquals("3", password.getCustomField("c"));
        assertEquals("unchanged", password.getCustomField("keep"));
        assertEquals("2", password.getCustomField("b"));
        assertEquals(4, password.getAllCustomFields().size());
    }

    // ------------------------------------------------------------------
    // Construction, identity and basic accessors
    // ------------------------------------------------------------------

    @Test
    public void testConstructorWithExplicitIdPopulatesFieldsWithoutGeneratingKeys()
            throws NoSuchAlgorithmException {
        TestPassword password = new TestPassword(
                "pw-1", "user", "secret", "host", "notes", 12345L);

        assertEquals("pw-1", password.getId());
        assertEquals("user", password.getUsername());
        assertEquals("secret", password.getPassword());
        assertEquals("host", password.getLocation());
        assertEquals("notes", password.getNotes());
        assertEquals(12345L, password.getExpiry());

        // Keys are only generated when the ID is generated, i.e. when no
        // explicit ID is supplied.
        assertNull(password.getReadKey());
        assertNull(password.getModifyKey());
        assertFalse(password.isModifiable());
    }

    @Test
    public void testConstructorWithoutIdGeneratesIdAndKeys()
            throws NoSuchAlgorithmException {
        TestPassword password = new TestPassword(
                null, "user", "secret", "host", "notes", Long.MAX_VALUE);

        assertNotNull(password.getId());
        assertNotNull(password.getReadKey());
        assertNotNull(password.getModifyKey());
        assertFalse(password.isModifiable());
        assertFalse(password.expires());
    }

    @Test
    public void testSetIdUpdatesId() {
        TestPassword password = new TestPassword("old-id");
        assertEquals("old-id", password.getId());

        password.setId("new-id");
        assertEquals("new-id", password.getId());
    }

    @Test
    public void testSetLocationCoercesNullToEmptyString() {
        TestPassword password = new TestPassword("location");

        password.setLocation("host");
        assertEquals("host", password.getLocation());

        // A null location is coerced to the empty string, never stored as
        // null (compareTo() would otherwise throw).
        password.setLocation(null);
        assertEquals("", password.getLocation());
    }

    @Test
    public void testToStringRendersUsernameAtLocation() {
        TestPassword password = new TestPassword("stringify");
        password.setUsername("user");
        password.setLocation("host");

        assertEquals("user@host", password.toString());
    }

    @Test
    public void testCompareToOrdersByUsernameThenLocationThenId() {
        // Username is compared first.
        assertTrue(testPassword("id-1", "aaa", "zzz")
                .compareTo(testPassword("id-2", "bbb", "aaa")) < 0);
        assertTrue(testPassword("id-1", "bbb", "aaa")
                .compareTo(testPassword("id-2", "aaa", "zzz")) > 0);

        // Location breaks username ties.
        assertTrue(testPassword("id-1", "user", "aaa")
                .compareTo(testPassword("id-2", "user", "bbb")) < 0);

        // ID breaks location ties.
        assertTrue(testPassword("id-1", "user", "loc")
                .compareTo(testPassword("id-2", "user", "loc")) < 0);
        assertTrue(testPassword("id-2", "user", "loc")
                .compareTo(testPassword("id-1", "user", "loc")) > 0);

        // Identical fields compare equal.
        assertEquals(0, testPassword("id-1", "user", "loc")
                .compareTo(testPassword("id-1", "user", "loc")));
    }

    @Test
    public void testEqualsAndHashCodeAreBasedOnId() {
        TestPassword password = new TestPassword("same-id");
        TestPassword sameId = new TestPassword("same-id");
        TestPassword differentId = new TestPassword("other-id");

        assertEquals(password, sameId);
        assertEquals(password.hashCode(), sameId.hashCode());

        assertNotEquals(password, differentId);
        assertNotEquals(password, null);
        assertNotEquals(password, "same-id");
    }

    // ------------------------------------------------------------------
    // decrypt() / modifiable flag
    // ------------------------------------------------------------------

    @Test
    public void testDecryptAppliesKeysAndModifiableFlag() throws Exception {
        TestPassword password = new TestPassword("decrypt-me");

        PrivateKey modifyKey = Mockito.mock(PrivateKey.class);
        PublicKey readKey = Mockito.mock(PublicKey.class);

        AccessControl withModifyKey = Mockito.mock(AccessControl.class);
        Mockito.when(withModifyKey.getModifyKey()).thenReturn(modifyKey);
        Mockito.when(withModifyKey.getReadKey()).thenReturn(readKey);

        password.decrypt(withModifyKey);

        assertSame(modifyKey, password.getModifyKey());
        assertSame(readKey, password.getReadKey());
        assertTrue(password.isModifiable());

        // An access control with no modify key leaves the password
        // read-only.
        TestPassword readOnly = new TestPassword("read-only");
        AccessControl readOnlyAccessControl = Mockito.mock(AccessControl.class);
        Mockito.when(readOnlyAccessControl.getReadKey()).thenReturn(readKey);

        readOnly.decrypt(readOnlyAccessControl);

        assertSame(readKey, readOnly.getReadKey());
        assertNull(readOnly.getModifyKey());
        assertFalse(readOnly.isModifiable());
    }

    // ------------------------------------------------------------------
    // generateKeys()
    // ------------------------------------------------------------------

    /**
     * A password's key pair is what stands between a copy of the database and
     * the password record inside it, and 1024 bit RSA has been below the line
     * since it was withdrawn from recommendation. The generated key is measured
     * rather than the constant asserted, so what ships is what is checked.
     */
    @Test
    public void testGeneratedKeyPairIsAtLeast2048Bits()
            throws NoSuchAlgorithmException {
        TestPassword password = new TestPassword("generated-keys");
        password.generateKeys();

        PublicKey readKey = password.getReadKey();
        assertTrue(readKey instanceof RSAPublicKey,
                "A password's read key should be an RSA public key");

        int keySizeInBits = ((RSAPublicKey) readKey).getModulus().bitLength();
        assertTrue(keySizeInBits >= 2048,
                "A generated key pair of " + keySizeInBits + " bits is small enough to factor");
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static TestPassword testPassword(final String id,
            final String username, final String location) {
        TestPassword password = new TestPassword(id);
        password.setUsername(username);
        password.setLocation(location);
        return password;
    }

    /**
     * Minimal concrete subclass of the abstract {@link PasswordBase}. The
     * ID-only constructor is used so that tests stay fast: no RSA key pair
     * generation and no database access.
     */
    private static final class TestPassword extends PasswordBase {

        private TestPassword(final String id) {
            super(id);
        }

        private TestPassword(final String newPasswordId,
                final String newUsername, final String newPassword,
                final String newLocation, final String newNotes,
                final long newExpiry) throws NoSuchAlgorithmException {
            super(newPasswordId, newUsername, newPassword, newLocation,
                    newNotes, newExpiry);
        }

        @Override
        public boolean isLoggable() {
            return true;
        }
    }
}