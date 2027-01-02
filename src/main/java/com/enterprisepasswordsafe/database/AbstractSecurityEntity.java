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

import com.enterprisepasswordsafe.engine.AccessControlDecryptor;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * Base class for the security entities that carry an AES access key:
 * {@link User} and {@link Group}. Owns the contract the two share — the
 * unique ID (and the ID-keyed identity semantics that go with it), the
 * enablement flag, the access key (generation, storage and the
 * {@link AccessKeyEncryptionHandler}-based encrypter/decrypter pair) — so
 * the subclasses only carry their deltas.
 *
 * <p>Note that {@code equals} compares the runtime class as well as the
 * ID, which preserves the original {@code instanceof User}/{@code instanceof
 * Group} behaviour of the subclasses (a user is never equal to a group even
 * if their IDs ever collided).</p>
 */
public abstract class AbstractSecurityEntity
        implements EntityWithAccessRights, AccessControlDecryptor {

    /**
     * The algorithm used for the access keys.
     */

    public static final String ACCESS_KEY_ALGORITHM = "AES";

    /**
     * The size of the access keys in bits.
     */

    public static final int ACCESS_KEY_SIZE = 128;

    /**
     * The ID of this entity. Unique among entities of the same kind.
     */

    private final String id;

    /**
     * The access key used to encrypt and decrypt data.
     */

    private SecretKey accessKey;

    /**
     * Constructor.
     *
     * @param id The ID of this entity.
     */

    protected AbstractSecurityEntity(final String id) {
        this.id = id;
    }

    /**
     * Get the ID of this entity.
     *
     * @return The ID of this entity.
     */

    @Override
    public String getId() {
        return id;
    }

    /**
     * The hash code for this entity. This uses the ID because it must be
     * unique to any specific entity.
     *
     * @return The hash code for this object.
     */

    @Override
    public int hashCode() {
        return id.hashCode();
    }

    /**
     * The equality test checks that this entity matches another object of
     * the same kind with the same ID.
     *
     * @param otherObject The other object to test equality with.
     *
     * @return true If the objects are for the same entity, false if not.
     */

    @Override
    public boolean equals(final Object otherObject) {
        if (otherObject == null || getClass() != otherObject.getClass()) {
            return false;
        }

        return id.equals(((AbstractSecurityEntity) otherObject).id);
    }

    /**
     * Returns whether or not this entity is enabled.
     *
     * @return true if the entity is enabled, false if not.
     */

    public abstract boolean isEnabled();

    /**
     * Gets the access key for this entity.
     *
     * @return The access key for this entity.
     */

    public SecretKey getAccessKey() {
        return accessKey;
    }

    /**
     * Sets the access key for this entity.
     *
     * @param newAccessKey The accessKey to set.
     */

    public void setAccessKey(final SecretKey newAccessKey) {
        accessKey = newAccessKey;
    }

    /**
     * Sets this entity's access key from the bytes of a key that has just been
     * unwrapped, and destroys those bytes.
     *
     * <p>Use this whenever the caller is holding a key as a plain array — the
     * result of decrypting a stored key blob. {@code SecretKeySpec} copies the
     * array it is given, which leaves a second copy of the key in memory with
     * nothing owning it; an unwrapped access key unlocks everything the entity
     * can read, so the copy this code makes is destroyed here. The copy inside
     * the {@code SecretKey} cannot be reached through that interface and stays
     * until the key is garbage collected.</p>
     *
     * @param rawAccessKey The unwrapped key. Always overwritten.
     */

    public final void setAccessKeyFrom(final byte[] rawAccessKey) {
        try {
            setAccessKey(new SecretKeySpec(rawAccessKey, ACCESS_KEY_ALGORITHM));
        } finally {
            Arrays.fill(rawAccessKey, (byte) 0);
        }
    }

    /**
     * Discards this entity's access key.
     *
     * <p>An entity's decrypted access key is normally held for as long as the
     * session it was decrypted for; a session that is going away should not take
     * a live key with it, so this drops the reference rather than leaving the key
     * reachable through an entity nobody logged out of properly. A cleared
     * entity cannot decrypt anything and must not be used again.</p>
     */

    public final void clearAccessKey() {
        accessKey = null;
    }

    /**
     * Generates a new random access key for this entity.
     *
     * @throws NoSuchAlgorithmException Thrown if the encryption algorithm is not
     *  supported.
     */

    protected void generateAccessKey()
            throws NoSuchAlgorithmException {
        KeyGenerator keyGenerator = KeyGenerator.getInstance(ACCESS_KEY_ALGORITHM);
        keyGenerator.init(ACCESS_KEY_SIZE); // 192 and 256 bits may not be available
        accessKey = keyGenerator.generateKey();
    }

    /**
     * Gets the encrypter for this entity's access key.
     *
     * @return an Encrypter for use with the key store.
     */

    @Override
    public Encrypter getKeyEncrypter() {
        return new AccessKeyEncryptionHandler(accessKey);
    }

    /**
     * Gets the decrypter for this entity's access key.
     *
     * @return a Decrypter for use with the key store.
     */

    @Override
    public Decrypter getKeyDecrypter() {
        return new AccessKeyEncryptionHandler(accessKey);
    }
}