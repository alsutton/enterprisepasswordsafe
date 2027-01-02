package com.enterprisepasswordsafe.engine.accesscontrol;

import com.enterprisepasswordsafe.engine.utils.Constants;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.UnsupportedEncodingException;
import java.nio.ByteBuffer;
import java.security.*;
import java.security.interfaces.RSAKey;

/**
 * Encrypts and decrypts one object — usually a password record — that the
 * holder may read and, if they hold the modify key, write.
 *
 * <h2>The record</h2>
 *
 * <p>Each object has its own RSA key pair: the public key is given to those
 * allowed to read it and the private key to those allowed to change it. The
 * data itself is sealed with a fresh AES key, which travels in the record
 * wrapped in that key pair. A record written by this release describes
 * itself:</p>
 *
 * <pre>
 *   'EPS' | version | content key length | IV | wrapped content key | payload + tag
 * </pre>
 *
 * <p>The wrapped content key is as long as the RSA modulus, which the reader
 * knows from the key it was handed. Records written before records had a header
 * — the wrapped key, then the payload encrypted with AES in ECB mode and
 * nothing authenticating either part — are read by the older path, which
 * assumes the 128 bit content key those records were written with.</p>
 *
 * <p>The payload uses AES/GCM, so altering a stored record is detected rather
 * than turning into garbled output, and every write uses a fresh IV.</p>
 *
 * <h2>Why the content key is wrapped with PKCS#1 v1.5</h2>
 *
 * <p>OAEP is the padding that should be here, and cannot be: the content key
 * has to be sealed with the <em>private</em> key, so that a reader holding only
 * the public key can open it but nobody without the private key can write a new
 * record. Encrypting with a private key is the operation RSA signatures are
 * built from, and the JCE refuses OAEP for it —</p>
 *
 * <pre>
 *   java.security.InvalidKeyException: OAEP cannot be used to sign or verify signatures
 * </pre>
 *
 * <p>Removing PKCS#1 v1.5 therefore means changing what write capability
 * <em>is</em>, not which padding is named. Note that the oracle history of
 * PKCS#1 v1.5 does not follow it into this direction: the key that decrypts is
 * the public one, so anybody who can put a blob through the decoder already has
 * everything needed to test the padding themselves.</p>
 */
public class AccessControl implements Comparable<AccessControl> {

    /**
     * How the content key is sealed. See the class documentation for why this
     * is not OAEP.
     */
    private static final String KEY_WRAP_TRANSFORMATION = "RSA/ECB/PKCS1Padding";

    /** How the payload of a record written by this release is encrypted. */
    private static final String PAYLOAD_TRANSFORMATION = "AES/GCM/NoPadding";

    /**
     * How the payload of a record written before records described themselves
     * was encrypted. Named in full rather than left to the provider's default
     * for a bare {@code "AES"}; the bytes are unchanged either way.
     */
    private static final String LEGACY_PAYLOAD_TRANSFORMATION = "AES/ECB/PKCS5Padding";

    /** The algorithm name both content key lengths are known to the JCE by. */
    private static final String AES_ALGORITHM = "AES";

    /** The content key length of records written by this release. */
    private static final int CONTENT_KEY_SIZE_IN_BITS = 256;

    /**
     * The content key length of records written before records described
     * themselves, which is all those records can say.
     */
    private static final int LEGACY_CONTENT_KEY_SIZE_IN_BITS = 128;

    /** Bytes of IV GCM is given, and what a record reserves for it. */
    private static final int IV_LENGTH_BYTES = 12;

    /** Bits in the GCM authentication tag. */
    private static final int GCM_TAG_LENGTH_BITS = 128;

    private static final int BITS_PER_BYTE = 8;

    /**
     * The three bytes a described record begins with. A record written before
     * records had a header begins with an RSA ciphertext instead, so about one
     * in sixteen million of those starts with these bytes by chance — see
     * {@link #decryptRecordWithLegacyFallback}.
     */
    private static final byte[] RECORD_MAGIC = { 'E', 'P', 'S' };

    /** The version of the record format written by this release. */
    private static final byte RECORD_VERSION = 1;

    /** Bytes before the IV in a described record: the magic, the version and the key length. */
    private static final int RECORD_HEADER_LENGTH_BYTES = RECORD_MAGIC.length + 2;

    private static final SecureRandom RANDOM = new SecureRandom();

    private final String itemId;
    private final String accessorId;
    private final PrivateKey modifyKey;
    private final PublicKey readKey;

    protected AccessControl(final String newItemId, final String newAccessorId,
                         final PrivateKey newModifyKey, final PublicKey newReadKey) {
        itemId = newItemId;
        accessorId = newAccessorId;
        modifyKey = newModifyKey;
        readKey = newReadKey;
    }

    public String getItemId() {
        return itemId;
    }

    public String getAccessorId() {
        return accessorId;
    }

    public PrivateKey getModifyKey() {
        return modifyKey;
    }

    public PublicKey getReadKey() {
        return readKey;
    }

    public final byte[] encrypt(final String data)
            throws GeneralSecurityException, UnsupportedEncodingException {
        if( data == null ) {
            return null;
        }
        return encryptToBinary(data);
    }

    /**
     * Writes a described record: a fresh content key sealed with the modify
     * key, and the data sealed with that content key under a fresh IV.
     */
    public final byte[] encryptToBinary(final String data)
            throws GeneralSecurityException, UnsupportedEncodingException {
        if (modifyKey == null) {
            throw new GeneralSecurityException("Illegal attempt to update an object");
        }

        byte[] contentKey = generateContentKey();
        byte[] wrappedKey = wrapWithModifyKey(contentKey);

        byte[] iv = new byte[IV_LENGTH_BYTES];
        RANDOM.nextBytes(iv);
        byte[] payload = encryptPayload(contentKey, iv, data);

        return ByteBuffer
                .allocate(RECORD_HEADER_LENGTH_BYTES + IV_LENGTH_BYTES + wrappedKey.length + payload.length)
                .put(RECORD_MAGIC)
                .put(RECORD_VERSION)
                .put((byte) contentKey.length)
                .put(iv)
                .put(wrappedKey)
                .put(payload)
                .array();
    }

    public final String decrypt(final byte[] data)
            throws GeneralSecurityException, UnsupportedEncodingException {
        if( data == null) {
            return null;
        }

        return decryptFromBinary(data);
    }

    public final String decryptFromBinary(final byte[] data)
            throws GeneralSecurityException, UnsupportedEncodingException {
        requireReadKey();

        byte[] decryptedData = beginsWithRecordMagic(data)
                ? decryptRecordWithLegacyFallback(data)
                : decryptLegacyRecord(data);

        return new String(decryptedData, Constants.STRING_CODING_FORMAT);
    }

    /**
     * Reads a record that begins with the header this release writes, falling
     * back on the pre-header format if the header is a coincidence.
     *
     * <p>About one legacy record in sixteen million starts with the three magic
     * bytes of its own accord. That cannot be resolved by looking at the bytes —
     * a legacy record has nothing to look at — but it does not have to be
     * guessed at either: a described record is sealed with an authenticated
     * cipher, so a record that is not one fails here rather than coming back as
     * something quietly different.</p>
     */
    private byte[] decryptRecordWithLegacyFallback(final byte[] data)
            throws GeneralSecurityException {
        try {
            return decryptRecord(data);
        } catch (GeneralSecurityException notDescribed) {
            try {
                return decryptLegacyRecord(data);
            } catch (GeneralSecurityException notLegacyEither) {
                GeneralSecurityException unreadable = new GeneralSecurityException(
                        "The record could not be read as a described record, or in the format"
                                + " used before records were described");
                unreadable.addSuppressed(notDescribed);
                unreadable.addSuppressed(notLegacyEither);
                throw unreadable;
            }
        }
    }

    private static boolean beginsWithRecordMagic(final byte[] data) {
        if (data.length < RECORD_HEADER_LENGTH_BYTES + IV_LENGTH_BYTES) {
            return false;
        }

        for (int i = 0; i < RECORD_MAGIC.length; i++) {
            if (data[i] != RECORD_MAGIC[i]) {
                return false;
            }
        }

        return true;
    }

    private byte[] decryptRecord(final byte[] data)
            throws GeneralSecurityException {
        ByteBuffer record = ByteBuffer.wrap(data);
        record.position(RECORD_MAGIC.length);

        byte version = record.get();
        if (version != RECORD_VERSION) {
            throw new GeneralSecurityException(
                    "The record was written in format version " + version
                            + ", which this version of the software does not understand");
        }

        int contentKeyLength = record.get() & 0xFF;
        byte[] iv = new byte[IV_LENGTH_BYTES];
        record.get(iv);

        int wrappedKeyLength = rsaBlockSizeInBytes(readKey);
        if (record.remaining() <= wrappedKeyLength) {
            throw new GeneralSecurityException("The record contains nothing beyond its wrapped key");
        }

        byte[] wrappedKey = new byte[wrappedKeyLength];
        record.get(wrappedKey);
        byte[] payload = new byte[record.remaining()];
        record.get(payload);

        Cipher cipher = Cipher.getInstance(PAYLOAD_TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE,
                new SecretKeySpec(unwrappedContentKey(wrappedKey, contentKeyLength), AES_ALGORITHM),
                new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));

        return cipher.doFinal(payload);
    }

    /**
     * Reads a record as it was written before records described themselves:
     * the wrapped content key, then the payload in electronic codebook mode,
     * with nothing authenticating either part.
     */
    private byte[] decryptLegacyRecord(final byte[] data)
            throws GeneralSecurityException {
        // A record is the wrapped content key followed by the data that key
        // encrypts, and only the RSA key says where the first part ends.
        int wrappedKeyLength = rsaBlockSizeInBytes(readKey);
        if (data.length <= wrappedKeyLength) {
            throw new GeneralSecurityException(
                    "The encrypted record contains nothing beyond its wrapped key");
        }

        SecretKeySpec contentKey = new SecretKeySpec(
                unwrappedContentKey(data, 0, wrappedKeyLength,
                        LEGACY_CONTENT_KEY_SIZE_IN_BITS / BITS_PER_BYTE),
                AES_ALGORITHM);

        Cipher cipher = Cipher.getInstance(LEGACY_PAYLOAD_TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, contentKey);
        return cipher.doFinal(data, wrappedKeyLength, data.length - wrappedKeyLength);
    }

    /**
     * The content key out of a wrapped one, restored to the length the record
     * says it should be. This is needed because the bouncy castle provider
     * drops leading zeros.
     */
    private byte[] unwrappedContentKey(final byte[] wrappedKey, final int offset,
                                       final int length, final int contentKeyLength)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(KEY_WRAP_TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, readKey);
        byte[] keyData = cipher.doFinal(wrappedKey, offset, length);

        int missingBytes = contentKeyLength - keyData.length;
        if (missingBytes <= 0) {
            return keyData;
        }

        byte[] restored = new byte[contentKeyLength];
        System.arraycopy(keyData, 0, restored, missingBytes, keyData.length);
        return restored;
    }

    private byte[] unwrappedContentKey(final byte[] wrappedKey, final int contentKeyLength)
            throws GeneralSecurityException {
        return unwrappedContentKey(wrappedKey, 0, wrappedKey.length, contentKeyLength);
    }

    private byte[] wrapWithModifyKey(final byte[] contentKey)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(KEY_WRAP_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, modifyKey);
        return cipher.doFinal(contentKey);
    }

    private byte[] encryptPayload(final byte[] contentKey, final byte[] iv, final String data)
            throws GeneralSecurityException, UnsupportedEncodingException {
        Cipher cipher = Cipher.getInstance(PAYLOAD_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(contentKey, AES_ALGORITHM),
                new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
        return cipher.doFinal(data.getBytes(Constants.STRING_CODING_FORMAT));
    }

    /**
     * A fresh key to seal this record with. AES-256 needs no special policy
     * files — unrestricted cryptography has been the default since Java 8u161
     * — so there is no reason for a record to be sealed with less.
     */
    private static byte[] generateContentKey()
            throws NoSuchAlgorithmException {
        KeyGenerator keyGenerator = KeyGenerator.getInstance(AES_ALGORITHM);
        keyGenerator.init(CONTENT_KEY_SIZE_IN_BITS);
        return keyGenerator.generateKey().getEncoded();
    }

    private void requireReadKey()
            throws GeneralSecurityException {
        if (readKey == null) {
            throw new GeneralSecurityException("Illegal attempt to read an object");
        }
    }

    /**
     * The size of an RSA key, which is what tells a described record from one
     * written before records were described.
     */
    private static int rsaKeySizeInBits(final Key key)
            throws GeneralSecurityException {
        if (! (key instanceof RSAKey)) {
            throw new GeneralSecurityException(
                    "Encrypted records can only be read using an RSA key");
        }

        return ((RSAKey) key).getModulus().bitLength();
    }

    /**
     * The number of bytes an RSA cipher writes for a given key, which is how
     * long the wrapped content key at the front of a record is.
     *
     * <p>This is a property of the RSA key, not of the AES key it seals. The
     * two are the same number only for an RSA-1024 key sealing a 128 bit AES
     * key; taking one from the other makes every record unreadable the moment
     * either size changes.</p>
     */
    private static int rsaBlockSizeInBytes(final Key key)
            throws GeneralSecurityException {
        return rsaKeySizeInBits(key) / BITS_PER_BYTE;
    }

    @Override
    public int compareTo(final AccessControl otherAc) {
        int itemIdComparison = itemId.compareTo(otherAc.itemId);
        if( itemIdComparison != 0 ) {
            return itemIdComparison;
        }

        int comparison = compareKeys(modifyKey, otherAc.modifyKey);
        if (comparison != 0) {
            return comparison;
        }

        return compareKeys(readKey, otherAc.readKey);
    }

    private int compareKeys(Key thisKey, Key otherKey) {
        if( thisKey == null) {
            return otherKey == null ? 0 : Integer.MIN_VALUE;
        }
        return otherKey == null ? Integer.MAX_VALUE : 0;
    }
}
