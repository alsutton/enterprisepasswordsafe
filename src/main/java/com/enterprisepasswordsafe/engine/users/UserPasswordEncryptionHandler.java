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

import com.enterprisepasswordsafe.database.Decrypter;
import com.enterprisepasswordsafe.database.Encrypter;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;

/**
 * Wraps a user's access key with a key derived from their login password.
 *
 * <p>This is the one point at which a login password becomes a key encryption
 * key, so the wrapping is deliberately the strongest thing in the product:
 * the derived key is used only for this, and everything else is unwrapped
 * through it.</p>
 *
 * <h2>Stored format</h2>
 *
 * <p>The written blob is self describing, following the precedent set by
 * {@link PasswordHasher}, so that the KDF can be changed again without
 * stranding anybody's access key:</p>
 *
 * <pre>
 *   version (1) | salt length (1) | salt (16) | iterations (4) | IV (12) | ciphertext + tag
 * </pre>
 *
 * <p>The key is PBKDF2-HMAC-SHA256 over the password and a fresh random salt,
 * which makes each user's key cost the full PBKDF2 to test and stops two users
 * sharing a password from producing matching rows. The cipher is
 * AES/GCM/NoPadding, so a tampered {@code access_key} is detected rather than
 * turning into a garbage key. The salt and the iteration count travel with the
 * blob, so raising the cost later needs no migration.</p>
 *
 * <h2>Reading older rows</h2>
 *
 * <p>Rows written before this format wrapped the key with
 * {@code PBEWithMD5AndDES}, three iterations and a salt that was a constant of
 * this class — the same for every user of every installation, which made the
 * wrapping a matter of a few microseconds per guess and let an attacker see
 * which users shared a password. Such rows are still readable, and are
 * rewritten by {@code UserDAO} the next time the user authenticates with the
 * password that opens them.</p>
 */
public class UserPasswordEncryptionHandler
implements Encrypter, Decrypter {

    /**
     * The version byte of the envelope written by this release.
     *
     * <p>Deliberately outside the range used by {@link PasswordHasher}, whose
     * values 1 and 2 name the two superseded MD5 credential formats.</p>
     */
    private static final byte CURRENT_VERSION = 4;

    /** The key derivation function used for the current format. */
    private static final String PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256";

    /** The authenticated cipher the wrapped key is sealed with. */
    private static final String CIPHER_TRANSFORMATION = "AES/GCM/NoPadding";

    /** Bytes of random salt stored with each wrapped key. */
    private static final int SALT_LENGTH_BYTES = 16;

    /** Bits of key encryption key derived from the password. */
    private static final int KEK_LENGTH_BITS = 256;

    /**
     * PBKDF2 iterations for a newly written blob. The count actually used is
     * the one stored with each blob, so this can be raised in place.
     */
    private static final int ITERATIONS = 600000;

    private static final int IV_LENGTH_BYTES = 12;

    private static final int TAG_LENGTH_BITS = 128;

    private static final int TAG_LENGTH_BYTES = TAG_LENGTH_BITS / 8;

    /**
     * The smallest blob that could hold a version 4 envelope: everything
     * before the ciphertext plus an authentication tag. A legacy blob holds a
     * 16 byte access key under DES, which is 24 bytes, so no legacy value can
     * be mistaken for the current format.
     */
    private static final int MINIMUM_CURRENT_BLOB_LENGTH_BYTES =
            2 + SALT_LENGTH_BYTES + Integer.BYTES + IV_LENGTH_BYTES + TAG_LENGTH_BYTES;

    /** The superseded algorithm, kept so that existing rows can still be read. */
    private static final String LEGACY_ALGORITHM = "PBEWithMD5AndDES";

    /** The salt the superseded format shared between every user of every installation. */
    private static final byte[] LEGACY_SALT = {(byte) 0xc7, (byte) 0x73,
            (byte) 0x21, (byte) 0x8c, (byte) 0x7e, (byte) 0xc8, (byte) 0xee,
            (byte) 0x99 };

    private static final int LEGACY_ITERATIONS = 3;

    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * The password the wrapping key is derived from. A key is derived per
     * operation, from the salt that is stored with the blob it is needed for,
     * so the specification handed to the derivation function can be cleared as
     * soon as that operation is over.
     */
    private final char[] password;

    public UserPasswordEncryptionHandler(final String password) {
        this.password = password == null ? new char[0] : password.toCharArray();
    }

    /**
     * Whether the given wrapped key was written in something other than the
     * format this release writes, and should be rewritten the next time the
     * password that opens it is available.
     *
     * @param wrappedKey The wrapped access key to test. May be null.
     *
     * @return true if the key needs re-wrapping.
     */
    public static boolean isUpgradeRequired(final byte[] wrappedKey) {
        return wrappedKey != null && ! isCurrentFormat(wrappedKey);
    }

    /**
     * Wraps the given data, using a fresh salt and a fresh IV.
     *
     * @param data The data to wrap, usually the encoded access key.
     *
     * @return The self describing wrapped key.
     */
    @Override
    public byte[] encrypt(final byte[] data)
            throws GeneralSecurityException {
        byte[] salt = new byte[SALT_LENGTH_BYTES];
        RANDOM.nextBytes(salt);

        byte[] iv = new byte[IV_LENGTH_BYTES];
        RANDOM.nextBytes(iv);

        Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, deriveKey(salt, ITERATIONS),
                new GCMParameterSpec(TAG_LENGTH_BITS, iv));
        byte[] cipherText = cipher.doFinal(data);

        return ByteBuffer
                .allocate(2 + SALT_LENGTH_BYTES + Integer.BYTES + IV_LENGTH_BYTES + cipherText.length)
                .put(CURRENT_VERSION)
                .put((byte) SALT_LENGTH_BYTES)
                .put(salt)
                .putInt(ITERATIONS)
                .put(iv)
                .put(cipherText)
                .array();
    }

    /**
     * Unwraps a key, in either the current or the superseded format.
     *
     * @param encryptedData The wrapped access key.
     *
     * @return The unwrapped key.
     *
     * @throws GeneralSecurityException If the data is not a wrapped key, or the
     *             password does not open it.
     */
    @Override
    public byte[] decrypt(final byte[] encryptedData)
            throws GeneralSecurityException {
        if (encryptedData == null || encryptedData.length == 0) {
            throw new GeneralSecurityException("There is no wrapped access key to decrypt");
        }

        if (isCurrentFormat(encryptedData)) {
            return decryptCurrentFormat(encryptedData);
        }

        return decryptLegacyFormat(encryptedData);
    }

    /**
     * A blob is in the current format if it carries the current version byte
     * and is long enough to hold the rest of the envelope.
     */
    private static boolean isCurrentFormat(final byte[] blob) {
        if (blob.length < MINIMUM_CURRENT_BLOB_LENGTH_BYTES || blob[0] != CURRENT_VERSION) {
            return false;
        }

        int saltLength = blob[1] & 0xFF;
        return saltLength == SALT_LENGTH_BYTES
                && blob.length >= 2 + saltLength + Integer.BYTES + IV_LENGTH_BYTES + TAG_LENGTH_BYTES;
    }

    private byte[] decryptCurrentFormat(final byte[] encryptedData)
            throws GeneralSecurityException {
        ByteBuffer wrapped = ByteBuffer.wrap(encryptedData);
        wrapped.get();                                    // version
        byte[] salt = new byte[wrapped.get() & 0xFF];
        wrapped.get(salt);
        int iterations = wrapped.getInt();
        byte[] iv = new byte[IV_LENGTH_BYTES];
        wrapped.get(iv);
        byte[] cipherText = new byte[wrapped.remaining()];
        wrapped.get(cipherText);

        Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, deriveKey(salt, iterations),
                new GCMParameterSpec(TAG_LENGTH_BITS, iv));
        return cipher.doFinal(cipherText);
    }

    /**
     * Reads the format written before the wrapping was salted per user. The
     * constant salt means the key is a function of the password alone, so this
     * is kept strictly as a reader.
     */
    private byte[] decryptLegacyFormat(final byte[] encryptedData)
            throws GeneralSecurityException {
        SecretKeyFactory keyFactory = SecretKeyFactory.getInstance(LEGACY_ALGORITHM);
        PBEKeySpec keySpec = new PBEKeySpec(password);
        SecretKey key;
        try {
            key = keyFactory.generateSecret(keySpec);
        } finally {
            keySpec.clearPassword();
        }

        Cipher cipher = Cipher.getInstance(LEGACY_ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, key,
                new PBEParameterSpec(LEGACY_SALT, LEGACY_ITERATIONS));
        return cipher.doFinal(encryptedData);
    }

    /**
     * Derives the key encryption key for a blob from its own salt and
     * iteration count.
     */
    private SecretKey deriveKey(final byte[] salt, final int iterations)
            throws GeneralSecurityException {
        PBEKeySpec keySpec = new PBEKeySpec(password, salt, iterations, KEK_LENGTH_BITS);
        try {
            SecretKeyFactory keyFactory = SecretKeyFactory.getInstance(PBKDF2_ALGORITHM);
            return new SecretKeySpec(keyFactory.generateSecret(keySpec).getEncoded(), "AES");
        } finally {
            keySpec.clearPassword();
        }
    }
}
