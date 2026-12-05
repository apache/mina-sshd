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
package org.apache.sshd.common.util.security.mldsa;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Objects;

import org.apache.sshd.common.util.GenericUtils;
import org.apache.sshd.common.util.io.der.ASN1Object;
import org.apache.sshd.common.util.io.der.DERParser;
import org.apache.sshd.common.util.io.der.DERWriter;
import org.apache.sshd.common.util.security.MLDSAParameterSets;
import org.apache.sshd.common.util.security.SecurityUtils;
import org.apache.sshd.common.util.security.bouncycastle.BouncyCastleMLDSAAccessor;

/**
 * Utilities to extract ML-DSA key bytes and construct keys using RFC 9881 encodings.
 *
 * @see    <a href="https://www.rfc-editor.org/rfc/rfc9881">RFC 9881</a>
 * @author <a href="mailto:dev@mina.apache.org">Apache MINA SSHD Project</a>
 */
public final class MLDSAUtils {

    private static final int TAG_IMPLICIT = 0x00;

    private static final int TAG_INTEGER = 0x02;

    private static final int TAG_BITSTRING = 0x03;

    private static final int TAG_OCTETSTRING = 0x04;

    private static final int TAG_OID = 0x06;

    private static final int TAG_SEQUENCE = 0x30;

    private static final int TAG_TAGGED = 0x80;

    private static final byte[] NO_UNUSED_BITS = { 0 };

    private static final byte[] OID_PREFIX = { 0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03 };

    private static final byte[] VERSION_ZERO = { 0x02, 0x01, 0x00 };

    private MLDSAUtils() {
        throw new UnsupportedOperationException("No instance allowed");
    }

    /**
     * Retrieves the parameter set of an ML-DSA key.
     *
     * @param  key                     the key
     * @return                         the parameter set
     * @throws InvalidKeySpecException if the key is not an ML-DSA key or its encoding is invalid
     */
    public static MLDSAParameterSets getParameters(Key key) throws InvalidKeySpecException {
        Objects.requireNonNull(key, "No key provided");
        String algorithm = key.getAlgorithm();
        MLDSAParameterSets named = MLDSAParameterSets.fromJceName(algorithm);
        if (named == null && !SecurityUtils.ML_DSA.equals(algorithm)) {
            throw new InvalidKeySpecException("Not an ML-DSA key: " + algorithm);
        }
        if (named != null && key.getEncoded() == null) {
            return named;
        }
        try (DERParser encoded = sequence(key.getEncoded())) {
            if (key instanceof PrivateKey) {
                encoded.readObject(TAG_INTEGER);
            }
            MLDSAParameterSets params = readAlgorithm(encoded);
            if (named != null && named != params) {
                throw new InvalidKeySpecException("ML-DSA algorithm and OID disagree");
            }
            return params;
        } catch (IOException e) {
            throw new InvalidKeySpecException("Invalid ML-DSA key encoding", e);
        }
    }

    /**
     * Retrieves the raw bytes from an ML-DSA public key.
     *
     * @param  key                     the public key
     * @return                         the raw public key bytes
     * @throws InvalidKeySpecException if the public key encoding is invalid
     */
    public static byte[] getRawBytes(PublicKey key) throws InvalidKeySpecException {
        Objects.requireNonNull(key, "No public key provided");
        try (DERParser encoded = sequence(key.getEncoded())) {
            MLDSAParameterSets params = readAlgorithm(encoded);
            byte[] bits = encoded.readObject(TAG_BITSTRING).getValue();
            encoded.requireEnd();
            if (bits.length != params.getPublicKeySize() + 1 || bits[0] != 0) {
                throw new InvalidKeySpecException("Invalid ML-DSA public key BIT STRING");
            }
            MLDSAParameterSets named = MLDSAParameterSets.fromJceName(key.getAlgorithm());
            if (named != null && named != params) {
                throw new InvalidKeySpecException("ML-DSA algorithm and OID disagree");
            }
            return Arrays.copyOfRange(bits, 1, bits.length);
        } catch (IOException e) {
            throw new InvalidKeySpecException("Invalid ML-DSA public key encoding", e);
        }
    }

    /**
     * Retrieves the raw bytes from an ML-DSA private key.
     * <p>
     * The raw bytes may be either the 32-byte seed or the full expanded key. With Bouncy Castle it depends on how the
     * MLDSAPrivateKey was created whether its PKCS#8 encoding contains the seed. The JDK by default encodes the seed,
     * but this can be overridden by security property {@code jdk.mldsa.pkcs8.encoding}. This property can have the
     * values "seed", "expandedkey", or "both" and determines how the JDK serializes the private key. If a seed is in
     * the encoding, this method returns the seed.
     *
     * @param  key                     the public key
     * @return                         the raw public key bytes
     * @throws InvalidKeySpecException if the public key encoding is invalid
     *
     * @see                            <a href="https://www.rfc-editor.org/rfc/rfc9881.html#name-private-key-format">RFC
     *                                 9881: Internet X.509 Public Key Infrastructure -- Algorithm Identifiers for the
     *                                 Module-Lattice-Based Digital Signature Algorithm (ML-DSA)</a>
     */
    public static byte[] getRawBytes(PrivateKey key) throws InvalidKeySpecException {
        byte[] result = BouncyCastleMLDSAAccessor.INSTANCE.getRawBytes(key);
        if (result != null) {
            return result;
        }
        // Not a Bouncy Castle ML-DSA private key, or Bouncy Castle not available. Extract the private key bytes from
        // the PKCS#8 encoding.
        if (!"PKCS#8".equalsIgnoreCase(key.getFormat())) {
            throw new IllegalArgumentException("Cannot extract private key bytes from a non-PKCS#8 encoding");
        }
        byte[] encoded = key.getEncoded();
        if (encoded == null) {
            throw new IllegalArgumentException(
                    "Private key " + key.getClass().getCanonicalName() + " does not support encoding");
        }
        try {
            return asn1Parse(encoded);
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
    }

    /**
     * Extracts the private key bytes from an encoded EdDSA private key by parsing the bytes as ASN.1 according to RFC
     * 5958 (PKCS #8 encoding):
     *
     * <pre>
     * OneAsymmetricKey ::= SEQUENCE {
     *   version Version,
     *   privateKeyAlgorithm PrivateKeyAlgorithmIdentifier,
     *   privateKey PrivateKey,
     *   ...
     * }
     *
     * Version ::= INTEGER
     * PrivateKeyAlgorithmIdentifier ::= AlgorithmIdentifier
     * PrivateKey ::= OCTET STRING
     *
     * AlgorithmIdentifier  ::=  SEQUENCE  {
     *   algorithm   OBJECT IDENTIFIER,
     *   parameters  ANY DEFINED BY algorithm OPTIONAL
     * }
     * </pre>
     * <p>
     * and RFC 9881:
     * </p>
     *
     * <pre>
     * ML-DSA-44-PrivateKey ::= CHOICE {
     *   seed [0] OCTET STRING (SIZE (32)),
     *   expandedKey OCTET STRING (SIZE (2560)),
     *   both SEQUENCE {
     *       seed OCTET STRING (SIZE (32)),
     *       expandedKey OCTET STRING (SIZE (2560))
     *       }
     *   }
     *
     * ML-DSA-65-PrivateKey ::= CHOICE {
     *   seed [0] OCTET STRING (SIZE (32)),
     *   expandedKey OCTET STRING (SIZE (4032)),
     *   both SEQUENCE {
     *       seed OCTET STRING (SIZE (32)),
     *       expandedKey OCTET STRING (SIZE (4032))
     *       }
     *   }
     *
     * ML-DSA-87-PrivateKey ::= CHOICE {
     *   seed [0] OCTET STRING (SIZE (32)),
     *   expandedKey OCTET STRING (SIZE (4896)),
     *   both SEQUENCE {
     *       seed OCTET STRING (SIZE (32)),
     *       expandedKey OCTET STRING (SIZE (4896))
     *       }
     *   }
     * </pre>
     *
     * @param  encoded                 encoded private key to extract the private key bytes from
     * @return                         the extracted private key bytes
     * @throws InvalidKeySpecException if the private key cannot be extracted
     * @see                            <a href="https://tools.ietf.org/html/rfc5958">RFC 5958</a>
     * @see                            <a href="https://tools.ietf.org/html/rfc9981">RFC 9981</a>
     */
    private static byte[] asn1Parse(byte[] encoded) throws InvalidKeySpecException {
        byte[] privateKey = GenericUtils.EMPTY_BYTE_ARRAY;
        try (DERParser byteParser = new DERParser(encoded);
             DERParser oneAsymmetricKey = byteParser.readObject(TAG_SEQUENCE).createParser()) {
            oneAsymmetricKey.readObject(TAG_INTEGER); // Skip version
            MLDSAParameterSets variant;
            try (DERParser algorithmIdentifier = oneAsymmetricKey.readObject(TAG_SEQUENCE).createParser()) {
                byte[] oid = algorithmIdentifier.readObject(TAG_OID).getValue();
                if (!MessageDigest.isEqual(OID_PREFIX, Arrays.copyOf(oid, oid.length - 1))) {
                    throw new InvalidKeySpecException("Not an ML-DSA private key");
                }
                variant = MLDSAParameterSets.fromOid(oid[oid.length - 1]);
                if (variant == null) {
                    throw new InvalidKeySpecException("Not an ML-DSA private key");
                }
            }
            privateKey = oneAsymmetricKey.readObject(TAG_OCTETSTRING).getValue();
            switch (privateKey[0]) {
                case (byte) (TAG_TAGGED | TAG_IMPLICIT):
                    if (privateKey.length != MLDSAParameterSets.SEED_SIZE + 2
                            || privateKey[1] != MLDSAParameterSets.SEED_SIZE) {
                        throw new InvalidKeySpecException("ML_DSA key has wrong seed length");
                    }
                    return Arrays.copyOfRange(privateKey, 2, privateKey.length);
                case TAG_OCTETSTRING:
                    try (DERParser expanded = new DERParser(privateKey)) {
                        byte[] result = expanded.readObject().getValue();
                        if (result.length != variant.getPrivateKeySize()) {
                            Arrays.fill(result, (byte) 0);
                            throw new InvalidKeySpecException("ML_DSA key has wrong private key length");
                        }
                        return result;
                    }
                case TAG_SEQUENCE:
                    try (DERParser both = new DERParser(privateKey);
                         DERParser seq = both.readObject().createParser()) {
                        byte[] result = seq.readObject(TAG_OCTETSTRING).getValue();
                        if (result.length != MLDSAParameterSets.SEED_SIZE) {
                            Arrays.fill(result, (byte) 0);
                            throw new InvalidKeySpecException("ML_DSA key has wrong seed length");
                        }
                        return result;
                    }
                default:
                    throw new InvalidKeySpecException(
                            "PKCS#8 for ML-DSA does not conform to RFC 9881: must have either seed, expanded key, or both");
            }
            // Depending on the version there may be optional stuff following, but we don't care about that.
        } catch (IOException e) {
            throw new InvalidKeySpecException("Cannot parse ML-DSA private key", e);
        } finally {
            Arrays.fill(privateKey, (byte) 0);
        }
    }

    /**
     * Constructs an ML-DSA public key from raw bytes.
     *
     * @param  params                   the parameter set
     * @param  raw                      the raw public key bytes
     * @return                          the public key
     * @throws GeneralSecurityException if the bytes have the wrong length or the key cannot be constructed
     */
    public static PublicKey getPublicKey(MLDSAParameterSets params, byte[] raw) throws GeneralSecurityException {
        Objects.requireNonNull(params, "No ML-DSA parameters provided");
        int size = params.getPublicKeySize();
        if (raw == null || raw.length != size) {
            throw new InvalidKeySpecException("ML-DSA public key must contain " + size + " bytes");
        }
        try {
            byte[] encoded = encode(TAG_SEQUENCE, algorithm(params), encode(TAG_BITSTRING, NO_UNUSED_BITS, raw));
            return SecurityUtils.getKeyFactory(params.getJceName()).generatePublic(new X509EncodedKeySpec(encoded));
        } catch (IOException e) {
            throw new InvalidKeySpecException("Cannot encode ML-DSA public key", e);
        }
    }

    /**
     * Constructs an ML-DSA private key from raw bytes, which may be either a 32 byte seed or the full expanded private
     * key bytes.
     *
     * @param  params                   the parameter set
     * @param  raw                      the raw private key bytes (32-byte seed or fully expanded)
     * @return                          the private key
     * @throws GeneralSecurityException if the bytes have the wrong length or the key cannot be constructed
     */
    public static PrivateKey getPrivateKey(MLDSAParameterSets params, byte[] raw) throws GeneralSecurityException {
        Objects.requireNonNull(params, "No ML-DSA parameters provided");
        Objects.requireNonNull(raw, "No raw key data provided");

        byte[] privateKey = GenericUtils.EMPTY_BYTE_ARRAY;
        byte[] encoded = GenericUtils.EMPTY_BYTE_ARRAY;
        try {
            // RFC 9881: either seed or fully expanded (or both, but we don't do that).
            if (raw.length == MLDSAParameterSets.SEED_SIZE) {
                privateKey = encode(TAG_TAGGED | TAG_IMPLICIT, raw);
            } else {
                int size = params.getPrivateKeySize();
                if (raw.length != size) {
                    throw new InvalidKeySpecException("ML-DSA private key must contain " + size + " bytes");
                }
                privateKey = encode(TAG_OCTETSTRING, raw);
            }
            encoded = encode(TAG_SEQUENCE, VERSION_ZERO, algorithm(params), encode(TAG_OCTETSTRING, privateKey));
            return SecurityUtils.getKeyFactory(params.getJceName()).generatePrivate(new PKCS8EncodedKeySpec(encoded));
        } catch (IOException e) {
            throw new InvalidKeySpecException("Cannot encode ML-DSA private key", e);
        } finally {
            Arrays.fill(privateKey, (byte) 0);
            Arrays.fill(encoded, (byte) 0);
        }
    }

    private static MLDSAParameterSets readAlgorithm(DERParser encoded) throws IOException, InvalidKeySpecException {
        try (DERParser algorithm = new DERParser(encoded.readObject(0x30).getValue())) {
            byte[] oid = algorithm.readObject(TAG_OID).getValue();
            algorithm.requireEnd(); // RFC 9881 parameters MUST be absent.
            if (oid.length == OID_PREFIX.length + 1
                    && Arrays.equals(OID_PREFIX, Arrays.copyOf(oid, OID_PREFIX.length))) {
                for (MLDSAParameterSets params : MLDSAParameterSets.values()) {
                    if (oid[OID_PREFIX.length] == params.getOid()) {
                        return params;
                    }
                }
            }
        }
        throw new InvalidKeySpecException("Unknown ML-DSA algorithm OID");
    }

    private static byte[] algorithm(MLDSAParameterSets params) throws IOException {
        return encode(TAG_SEQUENCE, encode(TAG_OID, OID_PREFIX, new byte[] { (byte) params.getOid() }));
    }

    private static DERParser sequence(byte[] bytes) throws IOException, InvalidKeySpecException {
        if (bytes == null) {
            throw new InvalidKeySpecException("Key has no encoding");
        }
        try (DERParser input = new DERParser(bytes)) {
            ASN1Object sequence = input.readObject(TAG_SEQUENCE);
            input.requireEnd();
            return new DERParser(sequence.getValue());
        }
    }

    private static byte[] encode(int tag, byte[]... values) throws IOException {
        try (DERWriter writer = new DERWriter()) {
            int length = 0;
            for (byte[] value : values) {
                length += value.length;
            }
            writer.write(tag);
            writer.writeLength(length);
            for (byte[] value : values) {
                writer.write(value);
            }
            return writer.toByteArray();
        }
    }
}
