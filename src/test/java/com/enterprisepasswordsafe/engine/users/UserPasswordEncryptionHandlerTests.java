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

import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Tests for the password-based encryption used to protect the access keys.
 */
public class UserPasswordEncryptionHandlerTests {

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
        byte[] plaintext = "the access key bytes".getBytes();

        UserPasswordEncryptionHandler handler =
                new UserPasswordEncryptionHandler("a password");

        Assertions.assertFalse(Arrays.equals(plaintext, handler.encrypt(plaintext)));
    }

    @Test
    public void testWrongPasswordDoesNotRoundTrip() {
        byte[] plaintext = "the access key bytes".getBytes();

        try {
            UserPasswordEncryptionHandler encryptor =
                    new UserPasswordEncryptionHandler("correct password");
            byte[] encrypted = encryptor.encrypt(plaintext);

            UserPasswordEncryptionHandler decryptor =
                    new UserPasswordEncryptionHandler("wrong password");
            byte[] decrypted = decryptor.decrypt(encrypted);

            Assertions.assertFalse(Arrays.equals(plaintext, decrypted),
                    "Decrypting with the wrong password must not return the plaintext");
        } catch (GeneralSecurityException expected) {
            // A bad decrypt may also surface as a padding exception, which is fine.
        }
    }
}
