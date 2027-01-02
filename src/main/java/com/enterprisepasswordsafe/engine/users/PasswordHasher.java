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

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.logging.Logger;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Creates and verifies the hash stored as a user's login credential.
 *
 * <p>The stored blob starts with a version byte, so a format can be introduced
 * without retiring the one before it:</p>
 *
 * <table border="1">
 *   <caption>Credential blob formats</caption>
 *   <tr><th>Version</th><th>Layout</th><th>Status</th></tr>
 *   <tr><td>1</td><td>{@code 01 | md5(password)}</td>
 *       <td>Read only. Unsalted: one table works against every installation
 *       that still has such a row.</td></tr>
 *   <tr><td>2</td><td>{@code 02 | salt length | salt | md5(password + salt)}</td>
 *       <td>Read only. A single round of MD5 is brute-forced at GPU speed.</td></tr>
 *   <tr><td>3</td><td>{@code 03 | salt length | salt | iterations | hash}</td>
 *       <td>Current. PBKDF2-HMAC-SHA256 with a random salt; the iteration
 *       count travels with the blob so it can be raised without retiring the
 *       format.</td></tr>
 * </table>
 *
 * <p>Versions 1 and 2 are verified so that accounts written before PBKDF2
 * existed can still log in, and are rewritten as version 3 by
 * {@code UserDAO.authenticateUser} on the next successful login — see
 * {@link #isUpgradeRequired(byte[])}. A credential of an unknown or malformed
 * version simply does not match: a corrupt row must fail authentication rather
 * than escape the login path as a runtime exception.</p>
 */

public class PasswordHasher {

    /** Unsalted MD5. Verified, never written. */
    private static final byte UNSALTED_MD5_VERSION = 1;

    /** Single-round MD5 over the password and a salt. Verified, never written. */
    private static final byte SALTED_MD5_VERSION = 2;

    /** PBKDF2-HMAC-SHA256. The format written for every new credential. */
    private static final byte PBKDF2_VERSION = 3;

    private static final String MD5_ALGORITHM = "MD5";
    private static final String PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256";

    /**
     * Salt size for {@link #PBKDF2_VERSION}. 16 bytes, rather than the 4 a
     * legacy blob carries, so salts cannot be pre-enumerated.
     */
    private static final int PBKDF2_SALT_LENGTH_BYTES = 16;

    /** Derived key size for {@link #PBKDF2_VERSION}, in bytes. */
    private static final int PBKDF2_HASH_LENGTH_BYTES = 32;

    /**
     * Iterations for a newly created hash — in the region OWASP recommends for
     * PBKDF2-HMAC-SHA256. Raising it needs no format change: the count a blob
     * was written with is stored in it, and {@link #isUpgradeRequired(byte[])}
     * moves existing credentials up on their next successful login.
     */
    private static final int PBKDF2_ITERATIONS = 600000;

    /** Bytes of an iteration count, as stored in a version 3 blob. */
    private static final int ITERATIONS_FIELD_LENGTH_BYTES = Integer.BYTES;

    /**
     * Creates a hash of the supplied password, in the current format, over a
     * fresh random salt.
     *
     * @param password The password to hash.
     * @return The versioned hash blob, ready to store as a credential.
     * @throws NoSuchAlgorithmException If a strong hash cannot be computed.
     *             Authentication fails with an error rather than falling back
     *             to a weaker format.
     */

    public byte[] createHashWithRandomSalt(final String password)
            throws NoSuchAlgorithmException {
        if (password == null) {
            throw new IllegalArgumentException("A null password cannot be hashed");
        }

        // The characters are copied out of the String either way, so copy them
        // here where there is something that can be done with the copy
        // afterwards, and destroy it.
        char[] passwordChars = password.toCharArray();
        try {
            return createHashWithRandomSalt(passwordChars);
        } finally {
            Arrays.fill(passwordChars, '\0');
        }
    }

    /**
     * As {@link #createHashWithRandomSalt(String)}, for a caller holding the
     * password as characters.
     *
     * <p>The array is not modified or cleared: a caller that can destroy its
     * password should decide when, and a caller that cannot should not be made
     * to think it has.</p>
     */
    public byte[] createHashWithRandomSalt(final char[] password)
            throws NoSuchAlgorithmException {
        if (password == null) {
            throw new IllegalArgumentException("A null password cannot be hashed");
        }

        byte[] salt = new byte[PBKDF2_SALT_LENGTH_BYTES];
        new SecureRandom().nextBytes(salt);

        byte[] hash = createPbkdf2Hash(password, salt, PBKDF2_ITERATIONS);

        ByteBuffer blob = ByteBuffer.allocate(
                2 + salt.length + ITERATIONS_FIELD_LENGTH_BYTES + hash.length);
        blob.put(PBKDF2_VERSION);
        blob.put((byte) salt.length);
        blob.put(salt);
        blob.putInt(PBKDF2_ITERATIONS);
        blob.put(hash);

        return blob.array();
    }

    /**
     * Whether the supplied credential should be rewritten, either because it
     * predates the current format or because it was written with fewer
     * iterations than are used now.
     *
     * <p>The credential is still verified as it stands, so this is what tells
     * a caller holding the plaintext that it is worth persisting a new
     * hash.</p>
     *
     * @param storedHash The credential as stored.
     * @return true if the stored hash should be replaced.
     */

    public static boolean isUpgradeRequired(final byte[] storedHash) {
        if (classify(storedHash) != CredentialFormat.PBKDF2) {
            return true;
        }

        return iterationsFor(storedHash) < PBKDF2_ITERATIONS;
    }

    /**
     * The format a stored credential is in, according to the blob itself.
     *
     * <p>Superseded credentials are replaced as they are used, so the accounts
     * that are still waiting are only discoverable by reading what is stored.
     * This is that reading, and it is the same shape test
     * {@link #equalsSaltedHash} applies, so a row cannot be counted as one
     * format and refused as another.</p>
     *
     * @param storedHash The credential as stored.
     * @return The format, or {@link CredentialFormat#UNRECOGNISED} for a
     *         credential that is not one — which is also what authenticates.
     */

    public static CredentialFormat classify(final byte[] storedHash) {
        if (storedHash == null || storedHash.length < 2) {
            return CredentialFormat.UNRECOGNISED;
        }

        switch (storedHash[0]) {
            case UNSALTED_MD5_VERSION:
                return CredentialFormat.UNSALTED_MD5;
            case SALTED_MD5_VERSION:
                return CredentialFormat.SALTED_MD5;
            case PBKDF2_VERSION:
                return isCurrentFormat(storedHash)
                        ? CredentialFormat.PBKDF2
                        : CredentialFormat.UNRECOGNISED;
            default:
                return CredentialFormat.UNRECOGNISED;
        }
    }

    /**
     * Whether the supplied password matches the supplied credential.
     *
     * @param password The password presented.
     * @param saltedHash The credential as stored.
     * @return true if the password matches. A null, unknown or malformed
     *         credential never matches.
     * @throws NoSuchAlgorithmException If the password cannot be verified.
     */

    public boolean equalsSaltedHash(final String password, final byte[] saltedHash)
            throws NoSuchAlgorithmException {
        if (password == null) {
            return false;
        }

        char[] passwordChars = password.toCharArray();
        try {
            return equalsSaltedHash(passwordChars, saltedHash);
        } finally {
            Arrays.fill(passwordChars, '\0');
        }
    }

    /**
     * As {@link #equalsSaltedHash(String, byte[])}, for a caller holding the
     * password as characters.
     *
     * <p>This is the only form that can keep a credential out of the heap
     * permanently: {@code String}s are immutable and their arrays are
     * unreachable, so a password that becomes one stays readable in a heap dump
     * for the life of the process. A caller that received {@code char[]}s — a
     * JAAS {@code PasswordCallback}, for instance — should not turn them into a
     * {@code String} to get here, and should clear them once it has the answer.</p>
     *
     * @param password The password presented. Never written to.
     * @param saltedHash The credential as stored.
     * @return true if the password matches. A null, unknown or malformed
     *         credential never matches.
     * @throws NoSuchAlgorithmException If the password cannot be verified.
     */
    public boolean equalsSaltedHash(final char[] password, final byte[] saltedHash)
            throws NoSuchAlgorithmException {
        if (password == null || saltedHash == null || saltedHash.length == 0) {
            return false;
        }

        switch (saltedHash[0]) {
            case PBKDF2_VERSION:
                return matchesPbkdf2Hash(password, saltedHash);
            case SALTED_MD5_VERSION:
            case UNSALTED_MD5_VERSION:
                return matchesLegacyMd5Hash(password, saltedHash);
            default:
                Logger.getLogger(PasswordHasher.class.getName()).warning(
                        "A stored credential begins with an unknown version byte and cannot be verified");
                return false;
        }
    }

    private boolean matchesPbkdf2Hash(final char[] password, final byte[] saltedHash)
            throws NoSuchAlgorithmException {
        if (!isCurrentFormat(saltedHash)) {
            return malformedCredential(saltedHash, "version 3");
        }

        int saltLength = saltedHash[1] & 0xFF;
        int hashStart = 2 + saltLength + ITERATIONS_FIELD_LENGTH_BYTES;
        byte[] salt = Arrays.copyOfRange(saltedHash, 2, 2 + saltLength);
        byte[] storedHash = Arrays.copyOfRange(saltedHash, hashStart, saltedHash.length);

        byte[] calculatedHash = createPbkdf2Hash(password, salt, iterationsFor(saltedHash));

        return MessageDigest.isEqual(calculatedHash, storedHash);
    }

    /**
     * Whether the blob has the shape a version 3 credential must have: the
     * version byte, a salt of at least the size written now, and a hash of the
     * expected length. Both {@link #equalsSaltedHash} and
     * {@link #isUpgradeRequired} ask, so a credential cannot be treated as
     * current by one and unusable by the other.
     */
    private static boolean isCurrentFormat(final byte[] blob) {
        if (blob == null || blob.length < 2 || blob[0] != PBKDF2_VERSION) {
            return false;
        }

        int saltLength = blob[1] & 0xFF;

        return saltLength >= PBKDF2_SALT_LENGTH_BYTES
                && blob.length == 2 + saltLength + ITERATIONS_FIELD_LENGTH_BYTES + PBKDF2_HASH_LENGTH_BYTES;
    }

    /**
     * Handles both legacy layouts: version 1 carries no salt (so its length
     * byte is the first byte of the digest and is never read), version 2 a
     * salted digest.
     */
    private boolean matchesLegacyMd5Hash(final char[] password, final byte[] saltedHash)
            throws NoSuchAlgorithmException {
        boolean salted = saltedHash[0] == SALTED_MD5_VERSION;
        int saltLength = salted ? saltedHash[1] & 0xFF : 0;
        int hashStart = salted ? 2 + saltLength : 1;
        int digestLength = MessageDigest.getInstance(MD5_ALGORITHM).getDigestLength();
        if (saltedHash.length != hashStart + digestLength) {
            return malformedCredential(saltedHash, "legacy");
        }

        byte[] salt = salted
                ? Arrays.copyOfRange(saltedHash, 2, 2 + saltLength)
                : null;

        return MessageDigest.isEqual(createMd5Hash(salt, password),
                Arrays.copyOfRange(saltedHash, hashStart, saltedHash.length));
    }

    private static int iterationsFor(final byte[] saltedHash) {
        return ByteBuffer.wrap(saltedHash, 2 + (saltedHash[1] & 0xFF), ITERATIONS_FIELD_LENGTH_BYTES)
                .getInt();
    }

    private static boolean malformedCredential(final byte[] saltedHash, final String which) {
        Logger.getLogger(PasswordHasher.class.getName()).warning(
                "A stored " + which + " credential is the wrong length and cannot be verified");
        return false;
    }

    private static byte[] createPbkdf2Hash(final char[] password, final byte[] salt, final int iterations)
            throws NoSuchAlgorithmException {
        // PBEKeySpec copies the characters and clears its own copy on
        // clearPassword, so the caller's array stays the caller's to destroy.
        PBEKeySpec keySpec = new PBEKeySpec(password, salt, iterations, PBKDF2_HASH_LENGTH_BYTES * 8);
        try {
            return SecretKeyFactory.getInstance(PBKDF2_ALGORITHM).generateSecret(keySpec).getEncoded();
        } catch (GeneralSecurityException e) {
            // Same shape as the legacy signature this replaces: a credential
            // is never written or accepted in a weaker format on the theory
            // that the strong one might be unavailable.
            throw new NoSuchAlgorithmException(
                    "Unable to verify a password with " + PBKDF2_ALGORITHM + ": " + e, e);
        } finally {
            keySpec.clearPassword();
        }
    }

    private static byte[] createMd5Hash(final byte[] salt, final char[] userPassword)
            throws NoSuchAlgorithmException {
        MessageDigest digester = MessageDigest.getInstance(MD5_ALGORITHM);

        // Encoded into a buffer and digested from it rather than turned into a
        // password byte array that nothing owns. The bytes fed to the digest are
        // the same as ever: the password, then the salt.
        ByteBuffer passwordBytes = StandardCharsets.UTF_8.encode(CharBuffer.wrap(userPassword));
        try {
            digester.update(passwordBytes);
            if (salt != null) {
                digester.update(salt);
            }

            return digester.digest();
        } finally {
            if (passwordBytes.hasArray()) {
                Arrays.fill(passwordBytes.array(), (byte) 0);
            }
        }
    }
}
