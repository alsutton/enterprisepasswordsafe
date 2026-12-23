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

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;

/**
 * The single access-key encryption path for the security entities: the
 * {@link User} and {@link Group} access keys (and the key blobs derived
 * from them) are encrypted and decrypted with the entity's AES access key
 * through this handler. Previously User delegated to this algorithm (as
 * UserAccessKeyEncryptionHandler) while Group hand-rolled the same
 * transformation inline with a cached Cipher; both now share this one
 * implementation so the two cannot diverge.
 *
 * <p><strong>Note for the crypto-modernisation effort:</strong>
 * {@code Cipher.getInstance("AES")} selects the provider's default
 * transformation, which with the standard JCE provider is
 * <em>AES/ECB/PKCS5Padding</em> — deterministic and unauthenticated. This
 * is the historical wire format for the access-key blobs held in the
 * database, so it is preserved here byte-for-byte: changing the
 * transformation would make existing stored keys undecryptable without a
 * data migration. The mode/padding choice is deliberately <em>not</em>
 * changed as part of unifying Group's cipher path with this handler; it is
 * flagged for a dedicated, migration-aware security change.</p>
 */
public class AccessKeyEncryptionHandler
        implements Encrypter, Decrypter {

    private static final String ACCESS_KEY_ENCRYPTION_ALGORITHM = "AES";

    /**
     * The access key to encrypt and decrypt with.
     */

    private final SecretKey key;

    /**
     * Constructor. Stores the key.
     *
     * @param newKey The access key to use.
     */

    public AccessKeyEncryptionHandler(final SecretKey newKey) {
        key = newKey;
    }

    /**
     * Encrypts some data using the access key.
     *
     * @param data The data to encrypt.
     *
     * @return The encrypted data, or null if the data was null.
     *
     * @throws GeneralSecurityException Thrown if there is a problem during encryption.
     */

    @Override
    public byte[] encrypt(final byte[] data)
            throws GeneralSecurityException {
        if (data == null) {
            return null;
        }

        Cipher cipher = Cipher.getInstance(ACCESS_KEY_ENCRYPTION_ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, key);

        return cipher.doFinal(data);
    }

    /**
     * Decrypts some data using the access key.
     *
     * @param data The data to decrypt.
     *
     * @return The decrypted data, or null if the data was null.
     *
     * @throws GeneralSecurityException Thrown if there is a problem decrypting the data.
     */

    @Override
    public byte[] decrypt(final byte[] data)
            throws GeneralSecurityException {
        if (data == null) {
            return null;
        }

        Cipher cipher = Cipher.getInstance(ACCESS_KEY_ENCRYPTION_ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, key);

        return cipher.doFinal(data);
    }
}