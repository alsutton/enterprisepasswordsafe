/*
 * Copyright (c) 2017 Carbon Security Ltd. <opensource@carbonsecurity.co.uk>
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

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.nio.charset.StandardCharsets;

/**
 * Tests for the password hashing logic used to check passwords.
 */
public class PasswordHasherTests {

    private final PasswordHasher hasher = new PasswordHasher();

    @Test
    public void testCreatedHashHasExpectedLayout() throws NoSuchAlgorithmException {
        byte[] hash = hasher.createHashWithRandomSalt("test");

        Assertions.assertEquals(2 + 4 + 16, hash.length,
                "Version byte, salt length byte, 4 byte salt and 16 byte MD5 digest");
        Assertions.assertEquals(2, hash[0], "Version byte");
        Assertions.assertEquals(4, hash[1], "Salt length byte");
    }

    @Test
    public void testSaltIsRandom() throws NoSuchAlgorithmException {
        byte[] first = hasher.createHashWithRandomSalt("same-password");
        byte[] second = hasher.createHashWithRandomSalt("same-password");

        boolean identical = true;
        for (int i = 0; i < first.length; i++) {
            if (first[i] != second[i]) {
                identical = false;
                break;
            }
        }

        Assertions.assertFalse(identical, "Salts must differ between calls");
    }

    @Test
    public void testCorrectPasswordVerifiesAgainstVersion2Hash() throws NoSuchAlgorithmException {
        byte[] hash = hasher.createHashWithRandomSalt("correct horse battery staple");

        Assertions.assertTrue(hasher.equalsSaltedHash("correct horse battery staple", hash));
    }

    @Test
    public void testWrongPasswordFailsVerification() throws NoSuchAlgorithmException {
        byte[] hash = hasher.createHashWithRandomSalt("correct horse battery staple");

        Assertions.assertFalse(hasher.equalsSaltedHash("Tr0ub4dor&3", hash));
    }

    @Test
    public void testVersion1HashWithoutSaltVerifies() throws Exception {
        byte[] passwordBytes = "legacy-password".getBytes(StandardCharsets.UTF_8);
        byte[] digest = MessageDigest.getInstance("MD5").digest(passwordBytes);

        byte[] saltedHash = new byte[1 + digest.length];
        saltedHash[0] = 1;
        System.arraycopy(digest, 0, saltedHash, 1, digest.length);

        Assertions.assertTrue(hasher.equalsSaltedHash("legacy-password", saltedHash));
        Assertions.assertFalse(hasher.equalsSaltedHash("other-password", saltedHash));
    }

    @Test
    public void testUnknownEncodingByteThrows() {
        byte[] bogusHash = new byte[] { 3, 1, 2, 3, 4 };

        Assertions.assertThrows(RuntimeException.class,
                () -> hasher.equalsSaltedHash("password", bogusHash));
    }
}
