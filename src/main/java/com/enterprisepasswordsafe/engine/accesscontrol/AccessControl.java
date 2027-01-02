package com.enterprisepasswordsafe.engine.accesscontrol;

import com.enterprisepasswordsafe.engine.utils.Constants;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.UnsupportedEncodingException;
import java.security.*;
import java.security.interfaces.RSAKey;

public class AccessControl implements Comparable<AccessControl> {

    private static final String FIRST_LEVEL_ENCRYPTION_ALGORITHM = "RSA";
    private static final String SECOND_LEVEL_ENCRYPTION_ALGORITHM = "AES";
    private static final int AES_KEY_SIZE_IN_BITS = 128;
    private static final int BITS_PER_BYTE = 8;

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

    private byte[] generateSecondLevelKey()
            throws NoSuchAlgorithmException {
        KeyGenerator kgen = KeyGenerator.getInstance(SECOND_LEVEL_ENCRYPTION_ALGORITHM);
        kgen.init(AES_KEY_SIZE_IN_BITS);             // 192 and 256 bits may not be available
        SecretKey skey = kgen.generateKey();
        return skey.getEncoded();
    }

    public final byte[] encrypt(final String data)
            throws GeneralSecurityException, UnsupportedEncodingException {
        if( data == null ) {
            return null;
        }
        return encryptToBinary(data);
    }

    public final byte[] encryptToBinary(final String data)
            throws GeneralSecurityException, UnsupportedEncodingException {
        if (modifyKey == null) {
            throw new GeneralSecurityException("Illegal attempt to update an object");
        }

        // Decrypt the data
        Cipher cipher = Cipher.getInstance(FIRST_LEVEL_ENCRYPTION_ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, modifyKey);

        // Convert it into a string
        byte[] secondLevelKey = generateSecondLevelKey();
        byte[] encryptedKey = cipher.doFinal(secondLevelKey);

        // Encrypt the data.
        byte[] encryptedData = secondLevelEncrypt(secondLevelKey, data);

        // Combine the two blocks into one
        byte[] finalData = new byte[encryptedKey.length + encryptedData.length];
        System.arraycopy(encryptedKey, 0, finalData, 0, encryptedKey.length);
        System.arraycopy(encryptedData, 0, finalData, encryptedKey.length, encryptedData.length);

        return finalData;
    }

    private byte[] secondLevelEncrypt(final byte[] accessKey, final String data)
            throws GeneralSecurityException, UnsupportedEncodingException {
        if (data == null) {
            return null;
        }

        SecretKeySpec skeySpec = new SecretKeySpec(accessKey, SECOND_LEVEL_ENCRYPTION_ALGORITHM);
        Cipher cipher = Cipher.getInstance(SECOND_LEVEL_ENCRYPTION_ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, skeySpec);
        return cipher.doFinal(data.getBytes(Constants.STRING_CODING_FORMAT));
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
        byte[] decryptedData = decryptVersionTwoData(data);
        return new String(decryptedData, Constants.STRING_CODING_FORMAT);
    }

    private byte[] decryptVersionTwoData(final byte[] data)
            throws GeneralSecurityException {
        if (readKey == null) {
            throw new GeneralSecurityException("Illegal attempt to read an object");
        }

        // A record is the wrapped second level key followed by the data that
        // key encrypts, and only the RSA key says where the first part ends.
        int wrappedKeyLength = rsaBlockSizeInBytes(readKey);
        if (data.length <= wrappedKeyLength) {
            throw new GeneralSecurityException(
                    "The encrypted record contains nothing beyond its wrapped key");
        }

        // Extract the second level key and decode it.
        byte[] keyData = decryptVersionOneData(data, wrappedKeyLength);

        // This is needed because the bouncy castle provider drops leading zeros.
        int encryptionKeySizeBytes = AES_KEY_SIZE_IN_BITS / BITS_PER_BYTE;
        int missingBytes = encryptionKeySizeBytes - keyData.length;
        if (missingBytes > 0) {
            byte[] oldkeyData = keyData;
            keyData = new byte[encryptionKeySizeBytes];
            int i = 0;
            for (; i < missingBytes; i++) {
                keyData[i] = 0;
            }
            System.arraycopy(oldkeyData, 0, keyData, i, oldkeyData.length);
        }

        SecretKeySpec skeySpec = new SecretKeySpec(keyData, SECOND_LEVEL_ENCRYPTION_ALGORITHM);

        Cipher cipher = getVersionTwoCipher();
        cipher.init(Cipher.DECRYPT_MODE, skeySpec);
        return cipher.doFinal(data, wrappedKeyLength, data.length - wrappedKeyLength);
    }

    private byte[] decryptVersionOneData(final byte[] data, final int wrappedKeyLength)
            throws GeneralSecurityException {
        Cipher cipher = getVersionOneCipher();
        cipher.init(Cipher.DECRYPT_MODE, readKey);
        return cipher.doFinal(data, 0, wrappedKeyLength);
    }

    /**
     * The number of bytes an RSA cipher writes for a given key, which is how
     * long the wrapped second level key at the front of a record is.
     *
     * <p>This is a property of the RSA key, not of the AES key it seals. The
     * two are the same number only for an RSA-1024 key sealing a 128 bit AES
     * key; taking one from the other makes every record unreadable the moment
     * either size changes.</p>
     */
    private static int rsaBlockSizeInBytes(final Key key)
            throws GeneralSecurityException {
        if (! (key instanceof RSAKey)) {
            throw new GeneralSecurityException(
                    "Encrypted records can only be read using an RSA key");
        }

        return ((RSAKey) key).getModulus().bitLength() / BITS_PER_BYTE;
    }

    private static Cipher getVersionTwoCipher() throws NoSuchAlgorithmException, NoSuchPaddingException {
        return Cipher.getInstance(SECOND_LEVEL_ENCRYPTION_ALGORITHM);
    }

    private static Cipher getVersionOneCipher() throws NoSuchAlgorithmException, NoSuchPaddingException {
        return Cipher.getInstance(FIRST_LEVEL_ENCRYPTION_ALGORITHM);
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
