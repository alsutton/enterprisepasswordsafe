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

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.nio.charset.StandardCharsets;

/**
 * Tests for the password hashing logic used to check passwords.
 *
 * <p>Each credential blob begins with a version byte, so the tests cover both
 * the format written now and the legacy formats which are still verified — an
 * installation's existing rows are written in those, and refusing them would
 * lock the accounts out rather than protect them.</p>
 */
public class PasswordHasherTests {

    private static final byte UNHALTED_MD5_VERSION = 1;
    private static final byte SALTED_MD5_VERSION = 2;
    private static final byte PBKDF2_VERSION = 3;

    private final PasswordHasher hasher = new PasswordHasher();

    @Test
    public void testCreatedHashHasExpectedLayout() throws Exception {
        byte[] hash = hasher.createHashWithRandomSalt("test");

        Assertions.assertEquals(PBKDF2_VERSION, hash[0], "Version byte");
        Assertions.assertEquals(16, hash[1], "Salt length byte");
        Assertions.assertEquals(2 + 16 + Integer.BYTES + 32, hash.length,
                "Version, salt length, 16 byte salt, 4 byte iteration count and 256 bit hash");
    }

    @Test
    public void testSaltIsRandom() throws Exception {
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
    public void testCorrectPasswordVerifiesAgainstVersion3Hash() throws Exception {
        byte[] hash = hasher.createHashWithRandomSalt("correct horse battery staple");

        Assertions.assertTrue(hasher.equalsSaltedHash("correct horse battery staple", hash));
    }

    @Test
    public void testWrongPasswordFailsVerification() throws Exception {
        byte[] hash = hasher.createHashWithRandomSalt("correct horse battery staple");

        Assertions.assertFalse(hasher.equalsSaltedHash("Tr0ub4dor&3", hash));
    }

    /**
     * A credential is judged only by the parameters it was written with, so
     * the iteration count can be raised without invalidating stored hashes.
     */
    @Test
    public void testTheIterationCountStoredInTheBlobIsTheOneUsed() throws Exception {
        byte[] salt = salt(16);
        byte[] blob = blobWithIterations("password", salt, 1000);
        int iterationFieldStart = 2 + salt.length;

        Assertions.assertTrue(hasher.equalsSaltedHash("password", blob),
                "A blob written with fewer iterations must still verify");

        // Claim one more iteration over the same stored digest: if the current
        // default were used instead of the stored count, this would verify.
        blob[iterationFieldStart + 3] = (byte) 0xE9;

        Assertions.assertFalse(hasher.equalsSaltedHash("password", blob),
                "The iteration count must come from the blob");
    }

    @Test
    public void testVersion1HashWithoutSaltVerifies() throws Exception {
        byte[] passwordBytes = "legacy-password".getBytes(StandardCharsets.UTF_8);
        byte[] digest = MessageDigest.getInstance("MD5").digest(passwordBytes);

        byte[] saltedHash = new byte[1 + digest.length];
        saltedHash[0] = UNHALTED_MD5_VERSION;
        System.arraycopy(digest, 0, saltedHash, 1, digest.length);

        Assertions.assertTrue(hasher.equalsSaltedHash("legacy-password", saltedHash));
        Assertions.assertFalse(hasher.equalsSaltedHash("other-password", saltedHash));
    }

    @Test
    public void testVersion2SaltedHashVerifies() throws Exception {
        byte[] salt = {0, 1, 2, 3};
        byte[] digest = md5("legacy-password", salt);

        byte[] saltedHash = new byte[2 + salt.length + digest.length];
        saltedHash[0] = SALTED_MD5_VERSION;
        saltedHash[1] = (byte) salt.length;
        System.arraycopy(salt, 0, saltedHash, 2, salt.length);
        System.arraycopy(digest, 0, saltedHash, 2 + salt.length, digest.length);

        Assertions.assertTrue(hasher.equalsSaltedHash("legacy-password", saltedHash));
        Assertions.assertFalse(hasher.equalsSaltedHash("other-password", saltedHash));
    }

    /**
     * A legacy salt length is an unsigned byte: 200 is a legal salt, not the
     * negative array size a signed read produced, which threw
     * NegativeArraySizeException out of the login path.
     */
    @Test
    public void testLegacySaltLongerThan127BytesIsReadAsUnsigned() throws Exception {
        byte[] salt = new byte[200];
        for (int i = 0; i < salt.length; i++) {
            salt[i] = (byte) i;
        }
        byte[] digest = md5("legacy-password", salt);

        byte[] saltedHash = new byte[2 + salt.length + digest.length];
        saltedHash[0] = SALTED_MD5_VERSION;
        saltedHash[1] = (byte) salt.length;
        System.arraycopy(salt, 0, saltedHash, 2, salt.length);
        System.arraycopy(digest, 0, saltedHash, 2 + salt.length, digest.length);

        Assertions.assertTrue(hasher.equalsSaltedHash("legacy-password", saltedHash));
    }

    /**
     * Verification accepts characters as well as a {@code String}, so that a
     * caller holding a JAAS password does not have to turn it into one: a
     * {@code String} cannot be erased and its characters cannot be reached, which
     * leaves a login password readable in the heap for the life of the process.
     * The two forms must decide identically for every stored format — including
     * the legacy ones, where the digest is taken over the password's bytes.
     */
    @Test
    public void testCharactersVerifyExactlyAsAStringDoes() throws Exception {
        String password = "p\u00e4ssw\u00f6rd \uD834\uDD19";
        char[] characters = password.toCharArray();
        byte[] salt = {0, 1, 2, 3, (byte) 200};

        byte[] current = hasher.createHashWithRandomSalt(password);

        Assertions.assertTrue(hasher.equalsSaltedHash(characters, current),
                "PBKDF2 must be given the same characters however they arrive");
        Assertions.assertTrue(hasher.equalsSaltedHash(characters, unsaltedMd5Blob(password)),
                "The unsalted MD5 path must agree with the String path");
        Assertions.assertTrue(hasher.equalsSaltedHash(characters, saltedMd5Blob(password, salt)),
                "The salted MD5 path must agree with the String path");

        Assertions.assertFalse(hasher.equalsSaltedHash("anything-else".toCharArray(), current),
                "A different password must not match");
        Assertions.assertFalse(hasher.equalsSaltedHash((char[]) null, current),
                "A missing password must not match anything");
        Assertions.assertFalse(hasher.equalsSaltedHash(new char[0], current),
                "An empty password must not match a stored one");

        Assertions.assertArrayEquals(password.toCharArray(), characters,
                "Verifying must leave the caller's array alone: clearing it is the caller's decision");
    }

    /**
     * A credential which cannot be the format it claims to be fails
     * authentication. It used to throw — an ArrayIndexOutOfBounds or
     * NegativeArraySize exception, or a bare RuntimeException for an unknown
     * version — which surfaced from the login servlets as a server error
     * instead of a refused login.
     */
    @Test
    public void testMalformedAndUnknownCredentialsFailAuthentication() throws Exception {
        Assertions.assertFalse(hasher.equalsSaltedHash("password", null), "Null credential");
        Assertions.assertFalse(hasher.equalsSaltedHash("password", new byte[0]), "Empty credential");
        Assertions.assertFalse(hasher.equalsSaltedHash((String) null, new byte[]{PBKDF2_VERSION, 16}),
                "Null password must not match anything");
        Assertions.assertFalse(hasher.equalsSaltedHash("password", new byte[]{4, 1, 2, 3, 4}),
                "Unknown version byte");
        Assertions.assertFalse(hasher.equalsSaltedHash("password", new byte[]{PBKDF2_VERSION, 16, 1, 2, 3}),
                "Version 3 blob truncated");
        Assertions.assertFalse(hasher.equalsSaltedHash("password", new byte[]{UNHALTED_MD5_VERSION}),
                "Version 1 blob with no digest");
        Assertions.assertFalse(hasher.equalsSaltedHash("password", new byte[]{SALTED_MD5_VERSION, 50, 1, 2, 3}),
                "Version 2 blob shorter than the salt it claims");
    }

    @Test
    public void testEveryStoredFormatIsFlaggedForUpgradeExceptTheCurrentOne() throws Exception {
        Assertions.assertTrue(PasswordHasher.isUpgradeRequired(null), "No credential at all");
        Assertions.assertTrue(PasswordHasher.isUpgradeRequired(new byte[]{UNHALTED_MD5_VERSION, 1}),
                "Unsalted MD5");
        Assertions.assertTrue(PasswordHasher.isUpgradeRequired(new byte[]{SALTED_MD5_VERSION, 4, 1, 2, 3, 4, 5}),
                "Single-round salted MD5");
        Assertions.assertFalse(PasswordHasher.isUpgradeRequired(hasher.createHashWithRandomSalt("password")),
                "A current hash needs no upgrade");
    }

    /**
     * A credential written with fewer iterations than are used now is worth
     * rewriting, which is what lets the cost be raised over time.
     */
    @Test
    public void testFewerIterationsThanCurrentFlagsAnUpgrade() throws Exception {
        Assertions.assertTrue(PasswordHasher.isUpgradeRequired(blobWithIterations("password", salt(16), 1000)),
                "A credential below the current cost must be scheduled for rewriting");
    }

    /** A version 1 blob: an unsalted MD5 of the password. */
    private static byte[] unsaltedMd5Blob(final String password) throws NoSuchAlgorithmException {
        byte[] digest = MessageDigest.getInstance("MD5").digest(password.getBytes(StandardCharsets.UTF_8));
        byte[] blob = new byte[1 + digest.length];
        blob[0] = UNHALTED_MD5_VERSION;
        System.arraycopy(digest, 0, blob, 1, digest.length);
        return blob;
    }

    /** A version 2 blob: MD5 over the password followed by a salt. */
    private static byte[] saltedMd5Blob(final String password, final byte[] salt) throws NoSuchAlgorithmException {
        byte[] digest = md5(password, salt);
        byte[] blob = new byte[2 + salt.length + digest.length];
        blob[0] = SALTED_MD5_VERSION;
        blob[1] = (byte) salt.length;
        System.arraycopy(salt, 0, blob, 2, salt.length);
        System.arraycopy(digest, 0, blob, 2 + salt.length, digest.length);
        return blob;
    }

    private static byte[] salt(final int length) {
        byte[] salt = new byte[length];
        for (int i = 0; i < length; i++) {
            salt[i] = (byte) (i + 1);
        }
        return salt;
    }

    private static byte[] md5(final String password, final byte[] salt) throws NoSuchAlgorithmException {
        byte[] passwordBytes = password.getBytes(StandardCharsets.UTF_8);
        byte[] saltedBytes = new byte[passwordBytes.length + salt.length];
        System.arraycopy(passwordBytes, 0, saltedBytes, 0, passwordBytes.length);
        System.arraycopy(salt, 0, saltedBytes, passwordBytes.length, salt.length);
        return MessageDigest.getInstance("MD5").digest(saltedBytes);
    }

    /**
     * A version 3 blob for "password" with the given salt and iteration count.
     * Built independently of the hasher, so the layout is pinned as well.
     */
    private static byte[] blobWithIterations(final String password, final byte[] salt, final int iterations)
            throws Exception {
        byte[] hash = pbkdf2(password, salt, iterations);

        ByteBuffer blob = ByteBuffer.allocate(2 + salt.length + Integer.BYTES + hash.length);
        blob.put(PBKDF2_VERSION);
        blob.put((byte) salt.length);
        blob.put(salt);
        blob.putInt(iterations);
        blob.put(hash);

        return blob.array();
    }

    private static byte[] pbkdf2(final String password, final byte[] salt, final int iterations)
            throws Exception {
        javax.crypto.SecretKeyFactory factory =
                javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        javax.crypto.spec.PBEKeySpec spec =
                new javax.crypto.spec.PBEKeySpec(password.toCharArray(), salt, iterations, 32 * 8);
        return factory.generateSecret(spec).getEncoded();
    }
}
