/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements. See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership. The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.apache.sshd.putty;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.IllegalCharsetNameException;
import java.nio.charset.StandardCharsets;
import java.nio.charset.UnsupportedCharsetException;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.apache.sshd.common.NamedResource;
import org.apache.sshd.common.config.keys.IdentityResourceLoader;
import org.apache.sshd.common.config.keys.loader.KeyPairResourceParser;
import org.apache.sshd.common.digest.BuiltinDigests;
import org.apache.sshd.common.util.GenericUtils;
import org.apache.sshd.common.util.MapEntryUtils;
import org.apache.sshd.common.util.ValidateUtils;
import org.apache.sshd.common.util.buffer.BufferUtils;
import org.apache.sshd.common.util.security.SecurityUtils;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

//CHECKSTYLE:OFF
/**
 * Loads a {@link KeyPair} from PuTTY's &quot;.ppk&quot; file.
 * <P>Note(s):</P>
 * <UL>
 *      <P><LI>
 *      The file appears to be a text file but it doesn't have a fixed encoding like UTF-8.
 *      We use UTF-8 as the default encoding - since the important part is all ASCII,
 *      this shouldn't really hurt the interpretation of the key.
 *      </LI></P>
 *
 *      <P><LI>
 *      Based on code from <A HREF="https://github.com/kohsuke/trilead-putty-extension">Kohsuke's Trilead Putty Extension</A>
 *      </LI></P>
 *
 *      <P><LI>
 *      Encrypted keys requires AES-256-CBC support, which is available only if the
 *      <A HREF="http://www.oracle.com/technetwork/java/javase/downloads/jce8-download-2133166.html">
 *      Java Cryptography Extension (JCE) Unlimited Strength Jurisdiction Policy Files</A> are installed
 *      </LI></P>
 * </UL>
 *
 * <P>Sample PuTTY file format</P>
 * <PRE>
 * PuTTY-User-Key-File-2: ssh-rsa
 * Encryption: none
 * Comment: rsa-key-20080514
 * Public-Lines: 4
 * AAAAB3NzaC1yc2EAAAABJQAAAIEAiPVUpONjGeVrwgRPOqy3Ym6kF/f8bltnmjA2
 * BMdAtaOpiD8A2ooqtLS5zWYuc0xkW0ogoKvORN+RF4JI+uNUlkxWxnzJM9JLpnvA
 * HrMoVFaQ0cgDMIHtE1Ob1cGAhlNInPCRnGNJpBNcJ/OJye3yt7WqHP4SPCCLb6nL
 * nmBUrLM=
 * Private-Lines: 8
 * AAAAgGtYgJzpktzyFjBIkSAmgeVdozVhgKmF6WsDMUID9HKwtU8cn83h6h7ug8qA
 * hUWcvVxO201/vViTjWVz9ALph3uMnpJiuQaaNYIGztGJBRsBwmQW9738pUXcsUXZ
 * 79KJP01oHn6Wkrgk26DIOsz04QOBI6C8RumBO4+F1WdfueM9AAAAQQDmA4hcK8Bx
 * nVtEpcF310mKD3nsbJqARdw5NV9kCxPnEsmy7Sy1L4Ob/nTIrynbc3MA9HQVJkUz
 * 7V0va5Pjm/T7AAAAQQCYbnG0UEekwk0LG1Hkxh1OrKMxCw2KWMN8ac3L0LVBg/Tk
 * 8EnB2oT45GGeJaw7KzdoOMFZz0iXLsVLNUjNn2mpAAAAQQCN6SEfWqiNzyc/w5n/
 * lFVDHExfVUJp0wXv+kzZzylnw4fs00lC3k4PZDSsb+jYCMesnfJjhDgkUA0XPyo8
 * Emdk
 * Private-MAC: 50c45751d18d74c00fca395deb7b7695e3ed6f77
 * </PRE>
 * @param <PUB> Generic public key type
 * @param <PRV> Generic private key type
 * @author <a href="mailto:dev@mina.apache.org">Apache MINA SSHD Project</a>
 */
//CHECKSTYLE:ON
public interface PuttyKeyPairResourceParser<PUB extends PublicKey, PRV extends PrivateKey>
        extends IdentityResourceLoader<PUB, PRV>, KeyPairResourceParser {
    String KEY_FILE_HEADER_PREFIX = "PuTTY-User-Key-File-";
    String COMMENT_HEADER = "Comment";
    String PUBLIC_LINES_HEADER = "Public-Lines";
    String PRIVATE_LINES_HEADER = "Private-Lines";
    String PRIVATE_MAC_HEADER = "Private-MAC";
    String SSHD_PASSWORD_ENCODING = "Sshd-Password-Encoding";
    String PPK_FILE_SUFFIX = ".ppk";

    List<String> KNOWN_HEADERS = Collections.unmodifiableList(
            Arrays.asList(
                    KEY_FILE_HEADER_PREFIX,
                    PUBLIC_LINES_HEADER,
                    PRIVATE_LINES_HEADER));

    /**
     * Value (case insensitive) used to denote that private key is not encrypted
     */
    String NO_PRIVATE_KEY_ENCRYPTION_VALUE = "none";

    /** PUTTY key v2 MAC key prefix and length */
    String FORMAT_2_MAC_KEY_PREFIX = "putty-private-key-file-mac-key";
    int FORMAT_2_MAC_KEY_LENGTH = 20;

    /** PUTTY key v3 MAC key length */
    int FORMAT_3_MAC_KEY_LENGTH = 32;

    /** Default upper bounds on Argon2 KDF parameters for PPK v3 files */
    int DEFAULT_MAX_ARGON2_MEMORY_KB = 256 * 1024;
    int DEFAULT_MAX_ARGON2_PASSES = 1024;
    int DEFAULT_MAX_ARGON2_PARALLELISM = 64;

    static int getMaxArgon2MemoryKb() {
        return AbstractPuttyKeyDecoder.MAX_ARGON2_MEMORY_KB.get();
    }

    static void setMaxArgon2MemoryKb(int value) {
        ValidateUtils.checkTrue(value > 0, "Invalid max. Argon2 memory value: %d", value);
        AbstractPuttyKeyDecoder.MAX_ARGON2_MEMORY_KB.set(value);
    }

    static int getMaxArgon2Passes() {
        return AbstractPuttyKeyDecoder.MAX_ARGON2_PASSES.get();
    }

    static void setMaxArgon2Passes(int value) {
        ValidateUtils.checkTrue(value > 0, "Invalid max. Argon2 passes value: %d", value);
        AbstractPuttyKeyDecoder.MAX_ARGON2_PASSES.set(value);
    }

    static int getMaxArgon2Parallelism() {
        return AbstractPuttyKeyDecoder.MAX_ARGON2_PARALLELISM.get();
    }

    static void setMaxArgon2Parallelism(int value) {
        ValidateUtils.checkTrue(value > 0, "Invalid max. Argon2 parallelism value: %d", value);
        AbstractPuttyKeyDecoder.MAX_ARGON2_PARALLELISM.set(value);
    }

    @Override
    default boolean canExtractKeyPairs(NamedResource resourceKey, List<String> lines)
            throws IOException, GeneralSecurityException {
        if (GenericUtils.isEmpty(lines)) {
            return false;
        }

        for (String l : lines) {
            l = GenericUtils.trimToEmpty(l);
            for (String hdr : KNOWN_HEADERS) {
                if (l.startsWith(hdr)) {
                    return true;
                }
            }
        }

        return false;
    }

    static byte[] decodePrivateKeyBytes(
            int formatVersion, byte[] prvBytes, String algName, int numBits, String algMode, String password,
            Map<String, String> headers)
            throws GeneralSecurityException {
        return decodePrivateKeyBytes(formatVersion, prvBytes, algName, numBits, algMode, password, null, headers);
    }

    static byte[] decodePrivateKeyBytes(
            int formatVersion, byte[] prvBytes, String algName, int numBits, String algMode, String password,
            byte[] macKey, Map<String, String> headers)
            throws GeneralSecurityException {
        Objects.requireNonNull(prvBytes, "No encrypted key bytes");
        ValidateUtils.checkNotNullAndNotEmpty(algName, "No encryption algorithm");
        ValidateUtils.checkTrue(numBits > 0, "Invalid encryption key size: %d", numBits);
        ValidateUtils.checkNotNullAndNotEmpty(algMode, "No encryption mode");
        ValidateUtils.hasContent(password, "No encryption password");

        if (!"AES".equalsIgnoreCase(algName)) {
            throw new NoSuchAlgorithmException("decodePrivateKeyBytes(" + algName + "-" + numBits + "-" + algMode + ") N/A");
        }

        if ((numBits != 128) && (numBits != 192) && (numBits != 256)) {
            throw new InvalidKeySpecException("Requested key size (" + numBits + ") is not supported");
        }

        byte[] initVector = new byte[16];
        byte[] keyValue = new byte[numBits / Byte.SIZE];
        decodeEncryptionKey(formatVersion, password, initVector, keyValue, macKey, headers);
        try {
            return decodePrivateKeyBytes(prvBytes, algName, algMode, numBits, initVector, keyValue);
        } finally {
            Arrays.fill(initVector, (byte) 0); // eliminate sensitive data a.s.a.p.
            Arrays.fill(keyValue, (byte) 0); // eliminate sensitive data a.s.a.p.
        }
    }

    static byte[] decodePrivateKeyBytes(
            byte[] encBytes, String cipherName, String cipherMode, int numBits, byte[] initVector, byte[] keyValue)
            throws GeneralSecurityException {
        String xform = cipherName + "/" + cipherMode + "/NoPadding";
        int maxAllowedBits = Cipher.getMaxAllowedKeyLength(xform);
        // see http://www.javamex.com/tutorials/cryptography/unrestricted_policy_files.shtml
        if (numBits > maxAllowedBits) {
            throw new InvalidKeySpecException("decodePrivateKeyBytes(" + xform + ")"
                                              + " required key length (" + numBits + ") exceeds max. available: "
                                              + maxAllowedBits);
        }

        SecretKeySpec skeySpec = new SecretKeySpec(keyValue, cipherName);
        IvParameterSpec ivspec = new IvParameterSpec(initVector);
        Cipher cipher = SecurityUtils.getCipher(xform);
        cipher.init(Cipher.DECRYPT_MODE, skeySpec, ivspec);

        return cipher.doFinal(encBytes);
    }

    /**
     * Converts a pass-phrase into a key, by following the conventions that PuTTY uses. Used to decrypt the private key
     * when it's encrypted.
     *
     * @param  formatVersion            The file format version
     * @param  passphrase               The password to be used as seed for the key; must not be {@code null}
     * @param  iv                       Initialization vector to be populated if necessary
     * @param  key                      Key to be populated
     * @param  headers                  Any extra headers found in the PPK file that might be used for KDF
     * @throws GeneralSecurityException If cannot derive the key bytes from the password
     */
    static void decodeEncryptionKey(
            int formatVersion, String passphrase, byte[] iv, byte[] key, Map<String, String> headers)
            throws GeneralSecurityException {
        decodeEncryptionKey(formatVersion, passphrase, iv, key, null, headers);
    }

    static void decodeEncryptionKey(
            int formatVersion, String passphrase, byte[] iv, byte[] key, byte[] macKey, Map<String, String> headers)
            throws GeneralSecurityException {
        String keyDerivationType = getStringHeaderValue(headers, "Key-Derivation");
        if (GenericUtils.isBlank(keyDerivationType)) {
            deriveFormat2EncryptionKey(passphrase, iv, key, (headers == null) ? Collections.emptyMap() : headers);
            if (macKey != null) {
                byte[] derivedMacKey = deriveFormat2MacKey(passphrase, headers);
                try {
                    ValidateUtils.checkTrue(macKey.length == derivedMacKey.length,
                            "Mismatched format 2 MAC key buffer length: expected=%d, actual=%d",
                            derivedMacKey.length, macKey.length);
                    System.arraycopy(derivedMacKey, 0, macKey, 0, derivedMacKey.length);
                } finally {
                    Arrays.fill(derivedMacKey, (byte) 0);
                }
            }
        } else if ("Argon2id".equalsIgnoreCase(keyDerivationType)
                || "Argon2i".equalsIgnoreCase(keyDerivationType)
                || "Argon2d".equalsIgnoreCase(keyDerivationType)) {
            deriveFormat3EncryptionKey(passphrase, keyDerivationType, iv, key, macKey, headers);
        } else {
            throw new NoSuchAlgorithmException("Unsupported KDF method: " + keyDerivationType);
        }
    }

    static void deriveFormat3EncryptionKey(
            String passphrase, String keyDerivationType, byte[] iv, byte[] key, Map<String, String> headers)
            throws GeneralSecurityException {
        deriveFormat3EncryptionKey(passphrase, keyDerivationType, iv, key, null, headers);
    }

    static void deriveFormat3EncryptionKey(
            String passphrase, String keyDerivationType, byte[] iv, byte[] key, byte[] macKey, Map<String, String> headers)
            throws GeneralSecurityException {
        ValidateUtils.checkNotNullAndNotEmpty(headers, "Mising file headers for KDF purposes");
        Objects.requireNonNull(passphrase, "No passphrase provded");

        int parallelism = getIntegerHeaderValue(headers, "Argon2-Parallelism");
        int iterations = getIntegerHeaderValue(headers, "Argon2-Passes");
        int memory = getIntegerHeaderValue(headers, "Argon2-Memory");

        int maxParallelism = getMaxArgon2Parallelism();
        if ((parallelism <= 0) || (parallelism > maxParallelism)) {
            throw new InvalidKeySpecException(
                    "Invalid Argon2-Parallelism value (" + parallelism + ") - allowed range: 1.." + maxParallelism);
        }
        int maxPasses = getMaxArgon2Passes();
        if ((iterations <= 0) || (iterations > maxPasses)) {
            throw new InvalidKeySpecException(
                    "Invalid Argon2-Passes value (" + iterations + ") - allowed range: 1.." + maxPasses);
        }
        int maxMemory = getMaxArgon2MemoryKb();
        if ((memory <= 0) || (memory > maxMemory)) {
            throw new InvalidKeySpecException(
                    "Invalid Argon2-Memory value (" + memory + " KB) - allowed range: 1.." + maxMemory);
        }

        byte[] salt = ValidateUtils.checkNotNullAndNotEmpty(
                getHexArrayHeaderValue(headers, "Argon2-Salt"), "No Argon2 salt value provided");
        byte[] hashValue = new byte[key.length + iv.length + FORMAT_3_MAC_KEY_LENGTH];
        Charset passwordEncoding = resolvePasswordEncoding(headers);
        byte[] passBytes = passphrase.getBytes(passwordEncoding);
        try {
            Argon2Parameters.Builder builder;
            if ("Argon2id".equalsIgnoreCase(keyDerivationType)) {
                builder = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id);
            } else if ("Argon2i".equalsIgnoreCase(keyDerivationType)) {
                builder = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_i);
            } else if ("Argon2d".equalsIgnoreCase(keyDerivationType)) {
                builder = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_d);
            } else {
                throw new NoSuchAlgorithmException("Unsupported key derivation type: " + keyDerivationType);
            }
            Argon2Parameters params = builder
                    .withSalt(salt)
                    .withParallelism(parallelism)
                    .withMemoryAsKB(memory)
                    .withIterations(iterations)
                    .build();
            Argon2BytesGenerator generator = new Argon2BytesGenerator();
            generator.init(params);
            generator.generateBytes(passBytes, hashValue);
        } finally {
            Arrays.fill(passBytes, (byte) 0); // eliminate sensitive data a.s.a.p.
        }

        try {
            System.arraycopy(hashValue, 0, key, 0, key.length);
            System.arraycopy(hashValue, key.length, iv, 0, iv.length);
            if (macKey != null) {
                ValidateUtils.checkTrue(macKey.length == FORMAT_3_MAC_KEY_LENGTH,
                        "Mismatched format 3 MAC key buffer length: expected=%d, actual=%d",
                        FORMAT_3_MAC_KEY_LENGTH, macKey.length);
                System.arraycopy(hashValue, key.length + iv.length, macKey, 0, FORMAT_3_MAC_KEY_LENGTH);
            }
        } finally {
            Arrays.fill(hashValue, (byte) 0); // eliminate sensitive data a.s.a.p.
        }
    }

    static Charset resolvePasswordEncoding(Map<String, String> headers) {
        Charset passwordEncoding = StandardCharsets.UTF_8;
        String charsetName = getStringHeaderValue(headers, SSHD_PASSWORD_ENCODING);
        if (charsetName != null) {
            try {
                passwordEncoding = Charset.forName(charsetName);
            } catch (IllegalCharsetNameException | UnsupportedCharsetException e) {
                // Ignore
            }
        }
        return passwordEncoding;
    }

    static byte[] deriveFormat2MacKey(String passphrase, Map<String, String> headers) throws GeneralSecurityException {
        MessageDigest hash = SecurityUtils.getMessageDigest(BuiltinDigests.sha1.getAlgorithm());
        hash.update(FORMAT_2_MAC_KEY_PREFIX.getBytes(StandardCharsets.US_ASCII));
        if (!GenericUtils.isEmpty(passphrase)) {
            byte[] passBytes = passphrase.getBytes(resolvePasswordEncoding(headers));
            try {
                hash.update(passBytes);
            } finally {
                Arrays.fill(passBytes, (byte) 0);
            }
        }
        return hash.digest();
    }

    static void verifyPrivateMac(
            int formatVersion, String keyType, String encryption, String comment,
            byte[] pubBytes, byte[] prvBytes, byte[] macKey, String expectedMacHex)
            throws GeneralSecurityException {
        String hmacAlg;
        if (formatVersion == 2) {
            hmacAlg = "HmacSHA1";
        } else if (formatVersion == 3) {
            hmacAlg = "HmacSHA256";
        } else {
            return;
        }

        byte[] expectedMac;
        try {
            expectedMac = BufferUtils.decodeHex(BufferUtils.EMPTY_HEX_SEPARATOR, expectedMacHex);
        } catch (IllegalArgumentException e) {
            throw new InvalidKeyException("Malformed Private-MAC header value", e);
        }

        // JCA SecretKeySpec does not accept a 0-length key; for HMAC a single 0x00 byte pads identically to an empty key
        byte[] effectiveKey = ((macKey == null) || (macKey.length == 0)) ? new byte[1] : macKey;
        Mac mac = SecurityUtils.getMac(hmacAlg);
        mac.init(new SecretKeySpec(effectiveKey, hmacAlg));
        AbstractPuttyKeyDecoder.updateMacWithSshString(mac, keyType.getBytes(StandardCharsets.UTF_8));
        AbstractPuttyKeyDecoder.updateMacWithSshString(mac, encryption.getBytes(StandardCharsets.UTF_8));
        AbstractPuttyKeyDecoder.updateMacWithSshString(
                mac, (comment == null) ? GenericUtils.EMPTY_BYTE_ARRAY : comment.getBytes(StandardCharsets.UTF_8));
        AbstractPuttyKeyDecoder.updateMacWithSshString(mac, pubBytes);
        AbstractPuttyKeyDecoder.updateMacWithSshString(mac, prvBytes);
        byte[] actualMac = mac.doFinal();
        if (!MessageDigest.isEqual(expectedMac, actualMac)) {
            throw new InvalidKeyException("Private-MAC verification failed");
        }
    }

    static String getStringHeaderValue(Map<String, String> headers, String key) {
        return MapEntryUtils.isEmpty(headers) ? null : headers.get(key);
    }

    static byte[] getHexArrayHeaderValue(Map<String, String> headers, String key) {
        String value = getStringHeaderValue(headers, key);
        return BufferUtils.decodeHex(BufferUtils.EMPTY_HEX_SEPARATOR, value);
    }

    static int getIntegerHeaderValue(Map<String, String> headers, String key) {
        String value
                = ValidateUtils.checkNotNullAndNotEmpty(getStringHeaderValue(headers, key), "Missing %s header value", key);
        return Integer.parseInt(value);
    }

    /**
     * Uses the &quot;legacy&quot; KDF via SHA-1
     *
     * @param  passphrase               The password to be used as seed for the key; must not be {@code null}
     * @param  iv                       Initialization vector to be populated if necessary
     * @param  key                      Key to be populated
     * @throws GeneralSecurityException If cannot retrieve SHA-1 digest
     * @see                             <A HREF=
     *                                  "http://security.stackexchange.com/questions/71341/how-does-putty-derive-the-encryption-key-in-its-ppk-format">
     *                                  How does Putty derive the encryption key in its .ppk format ?</A>
     */
    static void deriveFormat2EncryptionKey(String passphrase, byte[] iv, byte[] key) throws GeneralSecurityException {
        deriveFormat2EncryptionKey(passphrase, iv, key, new HashMap<>());
    }

    /**
     * Uses the &quot;legacy&quot; KDF via SHA-1
     *
     * @param  passphrase               The password to be used as seed for the key; must not be {@code null}
     * @param  iv                       Initialization vector to be populated if necessary
     * @param  key                      Key to be populated
     * @param  headers                  Extra headers from the PPK file
     * @throws GeneralSecurityException If cannot retrieve SHA-1 digest
     * @see                             <A HREF=
     *                                  "http://security.stackexchange.com/questions/71341/how-does-putty-derive-the-encryption-key-in-its-ppk-format">
     *                                  How does Putty derive the encryption key in its .ppk format ?</A>
     */
    static void deriveFormat2EncryptionKey(String passphrase, byte[] iv, byte[] key, Map<String, String> headers)
            throws GeneralSecurityException {
        Objects.requireNonNull(passphrase, "No passphrase provded");

        Charset passwordEncoding = StandardCharsets.UTF_8;
        String charsetName = headers.get(SSHD_PASSWORD_ENCODING);
        if (charsetName != null) {
            try {
                passwordEncoding = Charset.forName(charsetName);
            } catch (IllegalCharsetNameException | UnsupportedCharsetException e) {
                // Ignore
            }
        }
        byte[] passBytes = passphrase.getBytes(passwordEncoding);
        try {
            MessageDigest hash = SecurityUtils.getMessageDigest(BuiltinDigests.sha1.getAlgorithm());
            byte[] stateValue = { 0, 0, 0, 0 };
            try {
                for (int i = 0, remLen = key.length; remLen > 0; i++) {
                    hash.reset(); // just making sure

                    stateValue[3] = (byte) i;
                    hash.update(stateValue);
                    hash.update(passBytes);

                    byte[] digest = hash.digest();
                    try {
                        System.arraycopy(digest, 0, key, i * 20, Math.min(20, remLen));
                    } finally {
                        Arrays.fill(digest, (byte) 0); // eliminate sensitive data a.s.a.p.
                    }
                    remLen -= 20;
                }
            } finally {
                Arrays.fill(stateValue, (byte) 0); // eliminate sensitive data a.s.a.p.
            }

            Arrays.fill(iv, (byte) 0);
        } finally {
            Arrays.fill(passBytes, (byte) 0); // eliminate sensitive data a.s.a.p.
        }
    }
}
