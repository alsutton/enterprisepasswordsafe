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

package com.enterprisepasswordsafe.engine.users;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Tests for the password-based encryption used to protect the access keys.
 */
public class UserPasswordEncryptionHandlerTests {

    /** The version byte a wrapped key written by the current release begins with. */
    private static final byte CURRENT_VERSION = 4;

    /** The wrapping used before the current format, kept readable by the handler. */
    private static final String LEGACY_ALGORITHM = "PBEWithMD5AndDES";

    private static final byte[] LEGACY_SALT = {(byte) 0xc7, (byte) 0x73,
            (byte) 0x21, (byte) 0x8c, (byte) 0x7e, (byte) 0xc8, (byte) 0xee,
            (byte) 0x99 };

    private static final int LEGACY_ITERATIONS = 3;

    private static final int SALT_LENGTH_BYTES = 16;

    private static final int IV_LENGTH_BYTES = 12;

    private static final int TAG_LENGTH_BYTES = 16;

    /** An access key is 128 bits of AES. */
    private static final byte[] ACCESS_KEY = {
            (byte) 0x0b, (byte) 0x1e, (byte) 0x2d, (byte) 0x3c, (byte) 0x4b, (byte) 0x5a, (byte) 0x69, (byte) 0x78,
            (byte) 0x87, (byte) 0x96, (byte) 0xa5, (byte) 0xb4, (byte) 0xc3, (byte) 0xd2, (byte) 0xe1, (byte) 0xf0 };

    @Test
    public void testEncryptDecryptRoundTrip() throws GeneralSecurityException {
        byte[] plaintext = "the access key bytes".getBytes();

        UserPasswordEncryptionHandler encryptor =
                new UserPasswordEncryptionHandler("a password");
        byte[] encrypted = encryptor.encrypt(plaintext);

        UserPasswordEncryptionHandler decryptor =
                new UserPasswordEncryptionHandler("a password");

        Assertions.assertArrayEquals(plaintext, decryptor.decrypt(encrypted));
    }

    @Test
    public void testEncryptedDataDiffersFromPlaintext() throws GeneralSecurityException {
        UserPasswordEncryptionHandler handler =
                new UserPasswordEncryptionHandler("a password");

        Assertions.assertFalse(Arrays.equals(ACCESS_KEY, handler.encrypt(ACCESS_KEY)));
    }

    @Test
    public void testWrongPasswordDoesNotRoundTrip() {
        try {
            UserPasswordEncryptionHandler encryptor =
                    new UserPasswordEncryptionHandler("correct password");
            byte[] encrypted = encryptor.encrypt(ACCESS_KEY);

            UserPasswordEncryptionHandler decryptor =
                    new UserPasswordEncryptionHandler("wrong password");
            byte[] decrypted = decryptor.decrypt(encrypted);

            Assertions.assertFalse(Arrays.equals(ACCESS_KEY, decrypted),
                    "Decrypting with the wrong password must not return the plaintext");
        } catch (GeneralSecurityException expected) {
            // An authenticated cipher reports this, which is the better answer.
        }
    }

    @Test
    public void testWrappedKeyDescribesItself() throws GeneralSecurityException {
        byte[] wrapped = new UserPasswordEncryptionHandler("a password").encrypt(ACCESS_KEY);

        Assertions.assertEquals(CURRENT_VERSION, wrapped[0], "A wrapped key begins with its version");
        Assertions.assertEquals(SALT_LENGTH_BYTES, wrapped[1], "Then comes the length of its salt");
        Assertions.assertEquals(2 + SALT_LENGTH_BYTES + Integer.BYTES + IV_LENGTH_BYTES
                        + TAG_LENGTH_BYTES + ACCESS_KEY.length, wrapped.length,
                "Then the iteration count, IV, ciphertext and authentication tag");
    }

    /**
     * The salt has to do two jobs at once: keep a dictionary off the wrapped
     * key, and stop an observer seeing which users share a password. Neither
     * works if it is chosen once for the installation.
     */
    @Test
    public void testWrappingTheSameKeyTwiceGivesDifferentBlobs()
            throws GeneralSecurityException {
        byte[] first = new UserPasswordEncryptionHandler("a password").encrypt(ACCESS_KEY);
        byte[] second = new UserPasswordEncryptionHandler("a password").encrypt(ACCESS_KEY);

        Assertions.assertFalse(Arrays.equals(first, second),
                "Wrapping a key twice with the same password must not be recognisable");
    }

    /**
     * A wrapped key that has been altered must be rejected rather than
     * producing a key nobody can use — and, more importantly, one that
     * unlocks something other than what it sealed.
     */
    @Test
    public void testAlteringAWrappedKeyIsDetected()
            throws GeneralSecurityException {
        byte[] wrapped = new UserPasswordEncryptionHandler("a password").encrypt(ACCESS_KEY);
        wrapped[wrapped.length - 1] ^= 0x01;

        Assertions.assertThrows(GeneralSecurityException.class,
                () -> new UserPasswordEncryptionHandler("a password").decrypt(wrapped));
    }

    @Test
    public void testAKeyWrappedInTheSupersededFormatStillUnwraps()
            throws GeneralSecurityException {
        byte[] legacy = legacyWrap("a password", ACCESS_KEY);

        Assertions.assertArrayEquals(ACCESS_KEY,
                new UserPasswordEncryptionHandler("a password").decrypt(legacy));
    }

    /**
     * The whole reason the superseded wrapping has to go: it was a function of
     * the password alone, so it let the database show which users shared a
     * password.
     */
    @Test
    public void testTheSupersededFormatRevealsSharedPasswords()
            throws GeneralSecurityException {
        byte[] first = legacyWrap("a password", ACCESS_KEY);
        byte[] second = legacyWrap("a password", ACCESS_KEY);

        Assertions.assertArrayEquals(first, second,
                "The superseded format is deterministic, which is why it is superseded");
        Assertions.assertEquals(24, first.length,
                "A 16 byte key under the superseded format is 24 bytes");
    }

    /**
     * A legacy blob has no header at all, so it has to be recognised by not
     * fitting the current format. That has to hold even for a legacy blob that
     * happens to begin with the current version byte — about one in two
     * hundred and fifty six does — which is why the length of the envelope is
     * what tells the two formats apart.
     */
    @Test
    public void testALegacyBlobIsStillLegacyWhenItStartsWithTheVersionByte()
            throws GeneralSecurityException {
        byte[] payload = Arrays.copyOf(ACCESS_KEY, ACCESS_KEY.length);
        byte[] legacy = null;
        for (long candidate = 0; candidate < 100000 && legacy == null; candidate++) {
            ByteBuffer.wrap(payload).putLong(0, candidate);
            byte[] wrapped = legacyWrap("a password", payload);
            if (wrapped[0] == CURRENT_VERSION) {
                legacy = wrapped;
            }
        }

        Assertions.assertNotNull(legacy,
                "No legacy blob beginning with the version byte was found to test with");

        byte[] toRead = legacy;
        Assertions.assertTrue(UserPasswordEncryptionHandler.isUpgradeRequired(toRead),
                "A superseded blob is recognised as superseded however it begins");
        Assertions.assertArrayEquals(payload,
                new UserPasswordEncryptionHandler("a password").decrypt(toRead));
    }

    @Test
    public void testOnlyASupersededWrappedKeyNeedsRewriting()
            throws GeneralSecurityException {
        byte[] current = new UserPasswordEncryptionHandler("a password").encrypt(ACCESS_KEY);

        Assertions.assertFalse(UserPasswordEncryptionHandler.isUpgradeRequired(current));
        Assertions.assertFalse(UserPasswordEncryptionHandler.isUpgradeRequired(null),
                "A user with no access key has nothing to rewrite");
        Assertions.assertTrue(UserPasswordEncryptionHandler.isUpgradeRequired(legacyWrap("a password", ACCESS_KEY)));
        Assertions.assertTrue(UserPasswordEncryptionHandler.isUpgradeRequired(new byte[0]));
    }

    @Test
    public void testNothingToUnwrapIsAnErrorNotAnEmptyKey() {
        UserPasswordEncryptionHandler handler = new UserPasswordEncryptionHandler("a password");

        Assertions.assertThrows(GeneralSecurityException.class, () -> handler.decrypt(new byte[0]));
        Assertions.assertThrows(GeneralSecurityException.class, () -> handler.decrypt(null));
    }

    /**
     * A wrapped key in the format written before the wrapping was salted per
     * user: no version, no salt and no iteration count of its own, and a
     * ciphertext that is a function of the password alone.
     */
    private static byte[] legacyWrap(final String password, final byte[] data)
            throws GeneralSecurityException {
        SecretKey key = SecretKeyFactory.getInstance(LEGACY_ALGORITHM)
                .generateSecret(new PBEKeySpec(password.toCharArray()));

        Cipher cipher = Cipher.getInstance(LEGACY_ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, key, new PBEParameterSpec(LEGACY_SALT, LEGACY_ITERATIONS));
        return cipher.doFinal(data);
    }
}
