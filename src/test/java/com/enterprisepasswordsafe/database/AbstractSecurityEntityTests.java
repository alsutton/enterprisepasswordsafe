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

import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the shared security-entity contract ({@link
 * AbstractSecurityEntity}) and for the access-key encryption path shared
 * by {@link User} and {@link Group} ({@link AccessKeyEncryptionHandler}).
 *
 * <p>The encryption tests pin the historical on-disk wire format rather
 * than the implementation: the expected bytes are computed with a raw
 * {@code Cipher.getInstance("AES")} (AES/ECB/PKCS5Padding with the
 * standard JCE provider), which is what both entities used before the
 * cipher paths were unified. Any change to the transformation or padding
 * — including a well-intentioned "modernisation" — breaks these tests,
 * which is the point: stored access-key blobs must stay decryptable.</p>
 */
public class AbstractSecurityEntityTests {

    /**
     * A fixed 128-bit AES key, so the expected ciphertext is deterministic.
     */

    private static final byte[] ACCESS_KEY_BYTES = {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    };

    private static final byte[] DATA =
            "The quick brown fox jumps over the lazy dog".getBytes(StandardCharsets.UTF_8);

    private static SecretKey accessKey() {
        return new SecretKeySpec(ACCESS_KEY_BYTES, "AES");
    }

    /**
     * The historical wire format, computed independently of the production
     * classes: Cipher.getInstance("AES") is AES/ECB/PKCS5Padding with the
     * standard JCE provider.
     */

    private static byte[] rawCipher(final int mode, final byte[] data)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(mode, accessKey());
        return cipher.doFinal(data);
    }

    //------------------------
    // Encryption path: both entities must produce the historical bytes.
    //------------------------

    @Test
    public void testGroupEncryptMatchesTheHistoricalWireFormat()
            throws GeneralSecurityException {
        Group group = new Group("group-1", "Group One");
        group.setAccessKey(accessKey());

        assertArrayEquals(rawCipher(Cipher.ENCRYPT_MODE, DATA), group.encrypt(DATA));
        assertArrayEquals(DATA, group.decrypt(group.encrypt(DATA)));
        assertNull(group.encrypt(null));
        assertNull(group.decrypt(null));
    }

    @Test
    public void testGroupKeyEncrypterAndDecrypterMatchTheHistoricalWireFormat()
            throws GeneralSecurityException {
        Group group = new Group("group-1", "Group One");
        group.setAccessKey(accessKey());

        assertArrayEquals(rawCipher(Cipher.ENCRYPT_MODE, DATA),
                group.getKeyEncrypter().encrypt(DATA));
        assertArrayEquals(DATA,
                group.getKeyDecrypter().decrypt(rawCipher(Cipher.ENCRYPT_MODE, DATA)));
    }

    @Test
    public void testUserAccessKeyEncrypterMatchesTheHistoricalWireFormat()
            throws GeneralSecurityException, NoSuchAlgorithmException {
        User user = new User("user-1", "password123", "User One", "user-1@example.com");
        user.setAccessKey(accessKey());

        assertArrayEquals(rawCipher(Cipher.ENCRYPT_MODE, DATA),
                user.getKeyEncrypter().encrypt(DATA));
        assertArrayEquals(DATA,
                user.getKeyDecrypter().decrypt(rawCipher(Cipher.ENCRYPT_MODE, DATA)));
    }

    @Test
    public void testNullDataIsToleratedByBothEntities()
            throws GeneralSecurityException, NoSuchAlgorithmException {
        // The Group path has always returned null for null input; after the
        // cipher paths were unified the user path does too (it previously
        // threw a NullPointerException from Cipher.doFinal).
        Group group = new Group("group-1", "Group One");
        group.setAccessKey(accessKey());
        assertNull(group.encrypt(null));
        assertNull(group.getKeyEncrypter().encrypt(null));

        User user = new User("user-1", "password123", "User One", "user-1@example.com");
        user.setAccessKey(accessKey());
        assertNull(user.getKeyEncrypter().encrypt(null));
        assertNull(user.getKeyDecrypter().decrypt(null));
    }

    //------------------------
    // Shared identity contract.
    //------------------------

    @Test
    public void testEqualsAndHashCodeKeyedOnId() {
        Group sameIdOne = new Group("shared-id", "One");
        Group sameIdTwo = new Group("shared-id", "Two");
        Group differentId = new Group("other-id", "One");

        assertEquals(sameIdOne, sameIdTwo);
        assertEquals(sameIdOne.hashCode(), sameIdTwo.hashCode());
        assertNotEquals(sameIdOne, differentId);

        // Identity remains typed: only same-class objects with the same id
        // are equal (the original instanceof-based behaviour).
        assertFalse(sameIdOne.equals(null));
        assertFalse(sameIdOne.equals("shared-id"));
        assertFalse(sameIdOne.equals(new Object()));
    }

    @Test
    public void testGroupCompareToShortCircuitsOnIdThenComparesNamesIgnoringCase() {
        Group alpha = new Group("1", "alpha");
        Group alphaDifferentName = new Group("1", "zzz");
        Group upperAlpha = new Group("2", "Alpha");
        Group beta = new Group("3", "beta");

        // Same id wins regardless of the name.
        assertEquals(0, alpha.compareTo(alphaDifferentName));
        // Names compare ignoring case.
        assertEquals(0, alpha.compareTo(upperAlpha));
        assertTrue(alpha.compareTo(beta) < 0);
        assertTrue(beta.compareTo(alpha) > 0);
    }

    @Test
    public void testUserCompareToComparesNamesIgnoringCase()
            throws NoSuchAlgorithmException {
        User alice = new User("Alice", "password123", "A", "a@example.com");
        User lowercaseAlice = new User("alice", "password123", "A", "a@example.com");
        User bob = new User("Bob", "password123", "B", "b@example.com");

        assertEquals(0, alice.compareTo(lowercaseAlice));
        assertTrue(alice.compareTo(bob) < 0);
        assertTrue(bob.compareTo(alice) > 0);
    }

    @Test
    public void testIsEnabledReflectsStatusAndDisabledFlag() throws NoSuchAlgorithmException {
        Group group = new Group("group-1", "Group One");
        assertTrue(group.isEnabled()); // status defaults to STATUS_ENABLED
        group.setStatus(Group.STATUS_DISABLED);
        assertFalse(group.isEnabled());
        group.setStatus(Group.STATUS_DELETED);
        assertFalse(group.isEnabled());
        group.setStatus(Group.STATUS_ENABLED);
        assertTrue(group.isEnabled());

        User user = new User("user-1", "password123", "User One", "user-1@example.com");
        assertTrue(user.isEnabled());
        user.setEnabled(false);
        assertFalse(user.isEnabled());
        user.setEnabled(true);
        assertTrue(user.isEnabled());
    }

    @Test
    public void testGeneratedAccessKeysAre128BitAes() throws NoSuchAlgorithmException {
        Group group = new Group("group-1", "Group One", true);
        SecretKey groupKey = group.getAccessKey();
        assertEquals("AES", groupKey.getAlgorithm());
        assertEquals(16, groupKey.getEncoded().length);

        User user = new User("user-1", "password123", "User One", "user-1@example.com");
        SecretKey userKey = user.getAccessKey();
        assertEquals("AES", userKey.getAlgorithm());
        assertEquals(16, userKey.getEncoded().length);
    }
}