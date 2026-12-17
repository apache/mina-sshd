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

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.StreamCorruptedException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Base64.Decoder;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicInteger;

import javax.crypto.Mac;

import org.apache.sshd.common.NamedResource;
import org.apache.sshd.common.config.keys.FilePasswordProvider;
import org.apache.sshd.common.config.keys.impl.AbstractIdentityResourceLoader;
import org.apache.sshd.common.config.keys.loader.KeyPairResourceParser;
import org.apache.sshd.common.session.SessionContext;
import org.apache.sshd.common.util.GenericUtils;
import org.apache.sshd.common.util.ValidateUtils;

/**
 * @param  <PUB> Generic public key type
 * @param  <PRV> Generic private key type
 * @author       <a href="mailto:dev@mina.apache.org">Apache MINA SSHD Project</a>
 */
public abstract class AbstractPuttyKeyDecoder<PUB extends PublicKey, PRV extends PrivateKey>
        extends AbstractIdentityResourceLoader<PUB, PRV>
        implements PuttyKeyPairResourceParser<PUB, PRV> {
    public static final String ENCRYPTION_HEADER = "Encryption";

    static final AtomicInteger MAX_ARGON2_MEMORY_KB = new AtomicInteger(DEFAULT_MAX_ARGON2_MEMORY_KB);
    static final AtomicInteger MAX_ARGON2_PASSES = new AtomicInteger(DEFAULT_MAX_ARGON2_PASSES);
    static final AtomicInteger MAX_ARGON2_PARALLELISM = new AtomicInteger(DEFAULT_MAX_ARGON2_PARALLELISM);

    protected AbstractPuttyKeyDecoder(Class<PUB> pubType, Class<PRV> prvType, Collection<String> names) {
        super(pubType, prvType, names);
    }

    @Override
    public boolean canExtractKeyPairs(NamedResource resourceKey, List<String> lines)
            throws IOException, GeneralSecurityException {
        if (!PuttyKeyPairResourceParser.super.canExtractKeyPairs(resourceKey, lines)) {
            return false;
        }

        for (String l : lines) {
            l = GenericUtils.trimToEmpty(l);
            if (!l.startsWith(KEY_FILE_HEADER_PREFIX)) {
                continue;
            }

            int pos = l.indexOf(':');
            if ((pos <= 0) || (pos >= (l.length() - 1))) {
                return false;
            }

            Collection<String> supported = getSupportedKeyTypes();
            String typeValue = l.substring(pos + 1).trim();
            return supported.contains(typeValue);
        }

        return false;
    }

    @Override
    public Collection<KeyPair> loadKeyPairs(
            SessionContext session, NamedResource resourceKey, FilePasswordProvider passwordProvider, List<String> lines)
            throws IOException, GeneralSecurityException {
        List<String> pubLines = Collections.emptyList();
        List<String> prvLines = Collections.emptyList();
        Map<String, String> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        String prvEncryption = null;
        int formatVersion = -1;
        for (int index = 0, numLines = lines.size(); index < numLines; index++) {
            String l = lines.get(index);
            l = GenericUtils.trimToEmpty(l);
            int pos = l.indexOf(':');
            if ((pos <= 0) || (pos >= (l.length() - 1))) {
                continue;
            }

            String hdrName = l.substring(0, pos).trim();
            String hdrValue = l.substring(pos + 1).trim();
            headers.put(hdrName, hdrValue);
            if (hdrName.startsWith(KEY_FILE_HEADER_PREFIX)) {
                String versionValue = hdrName.substring(KEY_FILE_HEADER_PREFIX.length());
                int fileVersion = Integer.parseInt(versionValue);
                if ((formatVersion >= 0) && (fileVersion != formatVersion)) {
                    throw new InvalidKeySpecException(
                            "Inconsistent key file version specification: " + formatVersion + " and " + fileVersion);
                }
                formatVersion = fileVersion;
            }

            switch (hdrName) {
                case ENCRYPTION_HEADER:
                    if (prvEncryption != null) {
                        throw new StreamCorruptedException("Duplicate " + hdrName + " in" + resourceKey);
                    }
                    prvEncryption = hdrValue;
                    break;
                case PUBLIC_LINES_HEADER:
                    pubLines = extractDataLines(resourceKey, lines, index + 1, hdrName, hdrValue, pubLines);
                    index += pubLines.size();
                    break;
                case PRIVATE_LINES_HEADER:
                    prvLines = extractDataLines(resourceKey, lines, index + 1, hdrName, hdrValue, prvLines);
                    index += prvLines.size();
                    break;
                default: // ignored
            }
        }

        return loadKeyPairs(session, resourceKey, formatVersion, pubLines, prvLines, prvEncryption, passwordProvider, headers);
    }

    public static List<String> extractDataLines(
            NamedResource resourceKey, List<String> lines, int startIndex, String hdrName, String hdrValue,
            List<String> curLines)
            throws IOException {
        if (GenericUtils.size(curLines) > 0) {
            throw new StreamCorruptedException("Duplicate " + hdrName + " in " + resourceKey);
        }

        int numLines;
        try {
            numLines = Integer.parseInt(hdrValue);
        } catch (NumberFormatException e) {
            throw new StreamCorruptedException("Bad " + hdrName + " value (" + hdrValue + ") in " + resourceKey);
        }

        int endIndex = startIndex + numLines;
        int totalLines = lines.size();
        if (endIndex > totalLines) {
            throw new StreamCorruptedException("Excessive " + hdrName + " value (" + hdrValue + ") in " + resourceKey);
        }

        return lines.subList(startIndex, endIndex);
    }

    public Collection<KeyPair> loadKeyPairs(
            SessionContext session, NamedResource resourceKey, int formatVersion,
            List<String> pubLines, List<String> prvLines, String prvEncryption,
            FilePasswordProvider passwordProvider, Map<String, String> headers)
            throws IOException, GeneralSecurityException {
        return loadKeyPairs(session, resourceKey, formatVersion,
                KeyPairResourceParser.joinDataLines(pubLines), KeyPairResourceParser.joinDataLines(prvLines),
                prvEncryption, passwordProvider, headers);
    }

    private interface KeyDecoder {
        byte[] decode() throws GeneralSecurityException;
    }

    public Collection<KeyPair> loadKeyPairs(
            SessionContext session, NamedResource resourceKey, int formatVersion,
            String pubData, String prvData, String prvEncryption,
            FilePasswordProvider passwordProvider, Map<String, String> headers)
            throws IOException, GeneralSecurityException {
        Decoder b64Decoder = Base64.getDecoder();
        byte[] pubBytes = b64Decoder.decode(pubData);
        byte[] prvBytes = b64Decoder.decode(prvData);
        if (GenericUtils.isEmpty(prvEncryption) || NO_PRIVATE_KEY_ENCRYPTION_VALUE.equalsIgnoreCase(prvEncryption)) {
            try {
                verifyPrivateMacIfPresent(formatVersion, pubBytes, prvBytes,
                        GenericUtils.isEmpty(prvEncryption) ? NO_PRIVATE_KEY_ENCRYPTION_VALUE : prvEncryption,
                        null, headers);
                return loadKeyPairs(resourceKey, formatVersion, pubBytes, prvBytes, headers);
            } finally {
                Arrays.fill(prvBytes, (byte) 0);
            }
        }

        // format is "<cipher><bits>-<mode>" - e.g., "aes256-cbc"
        int pos = prvEncryption.indexOf('-');
        if (pos <= 0) {
            throw new StreamCorruptedException("Missing private key encryption mode in " + prvEncryption);
        }

        String mode = prvEncryption.substring(pos + 1).toUpperCase();
        String algName = null;
        int numBits = 0;
        for (int index = 0; index < pos; index++) {
            char ch = prvEncryption.charAt(index);
            if ((ch >= '0') && (ch <= '9')) {
                algName = prvEncryption.substring(0, index).toUpperCase();
                numBits = Integer.parseInt(prvEncryption.substring(index, pos));
                break;
            }
        }

        if (GenericUtils.isEmpty(algName) || (numBits <= 0)) {
            throw new StreamCorruptedException("Missing private key encryption algorithm details in " + prvEncryption);
        }

        String algorithm = algName;
        int bits = numBits;
        Collection<KeyPair> keys = passwordProvider.decode(session, resourceKey, password -> {
            KeyDecoder decoder = () -> {
                byte[] macKey = createMacKeyBuffer(formatVersion, headers);
                try {
                    byte[] decBytes = PuttyKeyPairResourceParser.decodePrivateKeyBytes(formatVersion, prvBytes, algorithm,
                            bits, mode, password, macKey, headers);
                    try {
                        verifyPrivateMacIfPresent(formatVersion, pubBytes, decBytes, prvEncryption, macKey, headers);
                        byte[] result = decBytes;
                        decBytes = null;
                        return result;
                    } finally {
                        if (decBytes != null) {
                            Arrays.fill(decBytes, (byte) 0);
                        }
                    }
                } finally {
                    if (macKey != null) {
                        Arrays.fill(macKey, (byte) 0);
                    }
                }
            };
            try {
                return loadEncryptedKeyPairs(resourceKey, formatVersion, pubBytes, headers, decoder);
            } catch (GeneralSecurityException | IOException e) {
                // If the password contains non-ASCII characters, Putty may use whatever the current ANSI codepage was
                // on Windows when the key was generated. In the Western world that's most likely Windows-1252, which is
                // close to ISO-8859-1.
                //
                // So let's try with the native encoding, and if that fails, with ISO-8859-1.
                if (password.chars().anyMatch(val -> val != (val & 0x7F))) {
                    // JEP 400: Java 18 populates this system property.
                    String encoding = System.getProperty("native.encoding"); //$NON-NLS-1$
                    if (encoding == null || encoding.isEmpty()) {
                        encoding = Charset.defaultCharset().name();
                    }
                    if (encoding != null && !encoding.isEmpty() && !StandardCharsets.UTF_8.name().equals(encoding)) {
                        try {
                            headers.put(PuttyKeyPairResourceParser.SSHD_PASSWORD_ENCODING, encoding);
                            return loadEncryptedKeyPairs(resourceKey, formatVersion, pubBytes, headers, decoder);
                        } catch (GeneralSecurityException | IOException e2) {
                            if (StandardCharsets.ISO_8859_1.name().equals(encoding)) {
                                // No point trying again
                                throw e2;
                            }
                            // Ignore and try ISO-8859-1 below
                        }
                    }
                    headers.put(PuttyKeyPairResourceParser.SSHD_PASSWORD_ENCODING, StandardCharsets.ISO_8859_1.name());
                    return loadEncryptedKeyPairs(resourceKey, formatVersion, pubBytes, headers, decoder);
                } else {
                    throw e;
                }
            } finally {
                headers.remove(PuttyKeyPairResourceParser.SSHD_PASSWORD_ENCODING);
            }
        });
        return keys == null ? Collections.emptyList() : keys;
    }

    private static byte[] createMacKeyBuffer(int formatVersion, Map<String, String> headers) {
        String expectedMac = PuttyKeyPairResourceParser.getStringHeaderValue(headers, PRIVATE_MAC_HEADER);
        if (GenericUtils.isEmpty(expectedMac)) {
            return null;
        }
        String kdf = PuttyKeyPairResourceParser.getStringHeaderValue(headers, "Key-Derivation");
        if ((formatVersion == 2) && GenericUtils.isBlank(kdf)) {
            return new byte[FORMAT_2_MAC_KEY_LENGTH];
        }
        if ((formatVersion == 3) && !GenericUtils.isBlank(kdf)) {
            return new byte[FORMAT_3_MAC_KEY_LENGTH];
        }
        return null;
    }

    private static void verifyPrivateMacIfPresent(
            int formatVersion, byte[] pubBytes, byte[] prvBytes, String encryption,
            byte[] macKey, Map<String, String> headers)
            throws GeneralSecurityException {
        if ((formatVersion != 2) && (formatVersion != 3)) {
            return;
        }
        String expectedMac = PuttyKeyPairResourceParser.getStringHeaderValue(headers, PRIVATE_MAC_HEADER);
        if (GenericUtils.isEmpty(expectedMac)) {
            return;
        }
        String keyType = PuttyKeyPairResourceParser.getStringHeaderValue(headers, KEY_FILE_HEADER_PREFIX + formatVersion);
        if (GenericUtils.isEmpty(keyType)) {
            return;
        }
        String comment = PuttyKeyPairResourceParser.getStringHeaderValue(headers, COMMENT_HEADER);
        byte[] derivedKey = null;
        try {
            byte[] effectiveMacKey = macKey;
            if ((effectiveMacKey == null) && (formatVersion == 2)) {
                derivedKey = PuttyKeyPairResourceParser.deriveFormat2MacKey("", headers);
                effectiveMacKey = derivedKey;
            }
            PuttyKeyPairResourceParser.verifyPrivateMac(
                    formatVersion, keyType, encryption, comment, pubBytes, prvBytes, effectiveMacKey, expectedMac);
        } finally {
            if (derivedKey != null) {
                Arrays.fill(derivedKey, (byte) 0);
            }
        }
    }

    static void updateMacWithSshString(Mac mac, byte[] data) {
        int len = (data == null) ? 0 : data.length;
        mac.update((byte) ((len >>> 24) & 0xFF));
        mac.update((byte) ((len >>> 16) & 0xFF));
        mac.update((byte) ((len >>> 8) & 0xFF));
        mac.update((byte) (len & 0xFF));
        if (len > 0) {
            mac.update(data);
        }
    }

    private Collection<KeyPair> loadEncryptedKeyPairs(
            NamedResource resourceKey, int formatVersion, byte[] pubBytes, Map<String, String> headers, KeyDecoder decoder)
            throws GeneralSecurityException, IOException {
        byte[] decBytes = decoder.decode();
        try {
            return loadKeyPairs(resourceKey, formatVersion, pubBytes, decBytes, headers);
        } finally {
            Arrays.fill(decBytes, (byte) 0);
        }
    }

    public Collection<KeyPair> loadKeyPairs(
            NamedResource resourceKey, int formatVersion, byte[] pubData, byte[] prvData, Map<String, String> headers)
            throws IOException, GeneralSecurityException {
        ValidateUtils.checkNotNullAndNotEmpty(pubData, "No public key data in %s", resourceKey);
        ValidateUtils.checkNotNullAndNotEmpty(prvData, "No private key data in %s", resourceKey);
        try (InputStream pubStream = new ByteArrayInputStream(pubData);
             InputStream prvStream = new ByteArrayInputStream(prvData)) {
            return loadKeyPairs(resourceKey, formatVersion, pubStream, prvStream, headers);
        }
    }

    public Collection<KeyPair> loadKeyPairs(
            NamedResource resourceKey, int formatVersion,
            InputStream pubData, InputStream prvData, Map<String, String> headers)
            throws IOException, GeneralSecurityException {
        try (PuttyKeyReader pubReader
                = new PuttyKeyReader(ValidateUtils.checkNotNull(pubData, "No public key data in %s", resourceKey));
             PuttyKeyReader prvReader
                     = new PuttyKeyReader(ValidateUtils.checkNotNull(prvData, "No private key data in %s", resourceKey))) {
            return loadKeyPairs(resourceKey, formatVersion, pubReader, prvReader, headers);
        }
    }

    public abstract Collection<KeyPair> loadKeyPairs(
            NamedResource resourceKey, int formatVersion, PuttyKeyReader pubReader, PuttyKeyReader prvReader,
            Map<String, String> headers)
            throws IOException, GeneralSecurityException;
}
