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

package com.enterprisepasswordsafe.engine.accesscontrol;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.io.UnsupportedEncodingException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;

public class AccessControlTests {

    private final String TEST_DATA = getClass().getName();

    @Test
    public void testNullDataDoesntCauseEncryptToCrash()
            throws GeneralSecurityException, UnsupportedEncodingException {
        KeyPair testKeys = generateTestKeys();
        AccessControl accessControl = new AccessControl(null, null,
                testKeys.getPrivate(), testKeys.getPublic());
        Assertions.assertNull(accessControl.encrypt(null));
    }

    @Test
    public void testNullDataDoesntCauseDecryptToCrash()
            throws GeneralSecurityException, UnsupportedEncodingException {
        KeyPair testKeys = generateTestKeys();
        AccessControl accessControl = new AccessControl(null, null,
                testKeys.getPrivate(), testKeys.getPublic());
        Assertions.assertNull(accessControl.decrypt(null));
    }

    @Test
    public void testEncryptionRoundTrip()
            throws GeneralSecurityException, UnsupportedEncodingException {
        KeyPair testKeys = generateTestKeys();
        AccessControl accessControl = new AccessControl(null, null,
                testKeys.getPrivate(), testKeys.getPublic());
        String roundTrip = accessControl.decrypt(accessControl.encrypt(TEST_DATA));
        Assertions.assertEquals(TEST_DATA, roundTrip);
    }

    @Test
    public void testComparisonMatchesItemIdAndNoKeys() {
        AccessControl accessControl1 = new AccessControl("1", null, null, null);
        AccessControl accessControl2 = new AccessControl("1", null, null, null);
        Assertions.assertTrue(accessControl1.compareTo(accessControl2) == 0);
    }

    @Test
    public void testComparisonFailsMatchWithDifferentItemId() {
        AccessControl accessControl1 = new AccessControl("1", null, null, null);
        AccessControl accessControl2 = new AccessControl("2", null, null, null);
        Assertions.assertTrue(accessControl1.compareTo(accessControl2) != 0);
    }

    @Test
    public void testComparisonFailsMatchWithRHSNoModifyKey()
            throws GeneralSecurityException {
        KeyPair testKeys = generateTestKeys();
        AccessControl accessControl1 = new AccessControl("1", null,
                testKeys.getPrivate(), testKeys.getPublic());
        AccessControl accessControl2 = new AccessControl("1", null,
                null, testKeys.getPublic());
        Assertions.assertTrue(accessControl1.compareTo(accessControl2) != 0);
    }

    @Test
    public void testComparisonFailsMatchWithLHSNoModifyKey()
            throws GeneralSecurityException {
        KeyPair testKeys = generateTestKeys();
        AccessControl accessControl1 = new AccessControl("1", null,
                testKeys.getPrivate(), testKeys.getPublic());
        AccessControl accessControl2 = new AccessControl("1", null,
                null, testKeys.getPublic());
        Assertions.assertTrue(accessControl2.compareTo(accessControl1) != 0);
    }

    @Test
    public void testComparisonMatchesWithDifferentKeys()
            throws GeneralSecurityException {
        KeyPair testKeys1 = generateTestKeys();
        AccessControl accessControl1 = new AccessControl("1", null,
                testKeys1.getPrivate(), testKeys1.getPublic());
        KeyPair testKeys2 = generateTestKeys();
        AccessControl accessControl2 = new AccessControl("1", null,
                testKeys2.getPrivate(), testKeys2.getPublic());
        Assertions.assertTrue(accessControl1.compareTo(accessControl2) == 0);
    }

    /**
     * Where the wrapped second level key ends and the data begins is decided by
     * the RSA key, so a record has to round trip for any RSA key size and not
     * only for the one whose block length happens to equal the AES key length.
     */
    @Test
    public void testEncryptionRoundTripForOtherRsaKeySizes()
            throws GeneralSecurityException, UnsupportedEncodingException {
        for (int keySizeInBits : new int[]{ 1024, 2048, 3072 }) {
            KeyPair keys = generateTestKeys(keySizeInBits);
            AccessControl accessControl = new AccessControl(null, null,
                    keys.getPrivate(), keys.getPublic());

            Assertions.assertEquals(TEST_DATA, accessControl.decrypt(accessControl.encrypt(TEST_DATA)),
                    "A record written with an " + keySizeInBits + " bit key should read back");
        }
    }

    /**
     * A record carries no header, so the reader has to be told the key size by
     * the key it is given. Until records describe themselves (#436) a store
     * holding more than one RSA key size cannot tell its records apart, which
     * is why raising the key size has to come with re-encryption rather than a
     * switch of constant.
     */
    @Test
    public void testARecordWrittenWithALargerKeyIsNotReadWithASmallerOne()
            throws GeneralSecurityException, UnsupportedEncodingException {
        KeyPair larger = generateTestKeys(2048);
        byte[] record = new AccessControl(null, null, larger.getPrivate(), larger.getPublic())
                .encrypt(TEST_DATA);

        KeyPair smaller = generateTestKeys(1024);
        AccessControl reader = new AccessControl(null, null, smaller.getPrivate(), smaller.getPublic());

        Assertions.assertThrows(GeneralSecurityException.class, () -> reader.decrypt(record));
    }

    /**
     * A record with no data in it is not something a cipher can be pointed at:
     * the arithmetic on the block length would otherwise run past the array.
     */
    @Test
    public void testATruncatedRecordIsRefused()
            throws GeneralSecurityException, UnsupportedEncodingException {
        KeyPair keys = generateTestKeys(1024);
        AccessControl accessControl = new AccessControl(null, null,
                keys.getPrivate(), keys.getPublic());
        byte[] record = accessControl.encrypt(TEST_DATA);

        byte[] truncated = new byte[64];
        System.arraycopy(record, 0, truncated, 0, truncated.length);

        Assertions.assertThrows(GeneralSecurityException.class, () -> accessControl.decrypt(truncated));
    }

    private KeyPair generateTestKeys()
            throws NoSuchAlgorithmException {
        return generateTestKeys(1024);
    }

    private KeyPair generateTestKeys(final int keySizeInBits)
            throws NoSuchAlgorithmException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(keySizeInBits);
        return kpg.generateKeyPair();
    }
}
