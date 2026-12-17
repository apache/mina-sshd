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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.spec.InvalidKeySpecException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.apache.sshd.common.NamedResource;
import org.apache.sshd.common.cipher.BuiltinCiphers;
import org.apache.sshd.common.config.keys.FilePasswordProvider;
import org.apache.sshd.common.config.keys.FilePasswordProvider.ResourceDecodeResult;
import org.apache.sshd.common.config.keys.KeyEntryResolver;
import org.apache.sshd.common.config.keys.loader.KeyPairResourceParser;
import org.apache.sshd.common.session.SessionContext;
import org.apache.sshd.common.util.GenericUtils;
import org.apache.sshd.common.util.buffer.BufferUtils;
import org.apache.sshd.common.util.functors.UnaryEquator;
import org.apache.sshd.common.util.io.IoUtils;
import org.apache.sshd.common.util.security.SecurityUtils;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.MethodOrderer.MethodName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.Mockito;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * @author <a href="mailto:dev@mina.apache.org">Apache MINA SSHD Project</a>
 */
@TestMethodOrder(MethodName.class) // see https://github.com/junit-team/junit/wiki/Parameterized-tests
@Tag("NoIoTestCase")
public class PuttyKeyUtilsTest extends AbstractPuttyTestSupport {
    public static final String PASSWORD = "super secret passphrase";

    private String keyType;
    private String regularFile;
    private String encryptedFile;
    private PuttyKeyPairResourceParser<?, ?> parser;

    public void initPuttyKeyUtilsTest(String keyType) {
        this.keyType = keyType;
        this.parser = PuttyKeyUtils.BY_KEY_TYPE.get(keyType);
        this.regularFile = getClass().getSimpleName()
                           + "-" + keyType + "-" + KeyPair.class.getSimpleName()
                           + PuttyKeyPairResourceParser.PPK_FILE_SUFFIX;
        this.encryptedFile = PASSWORD.replace(' ', '-') + "-AES-256-CBC"
                             + "-" + keyType + "-" + KeyPair.class.getSimpleName()
                             + PuttyKeyPairResourceParser.PPK_FILE_SUFFIX;
    }

    public static List<Object[]> parameters() {
        return parameterize(PuttyKeyUtils.BY_KEY_TYPE.keySet());
    }

    @MethodSource("parameters")
    @ParameterizedTest(name = "{0}")
    public void canDecodePuttyKeyFile(String keyType) throws IOException, GeneralSecurityException {
        initPuttyKeyUtilsTest(keyType);
        for (String resource : new String[] { regularFile, encryptedFile }) {
            URL url = getClass().getResource(resource);
            if (UnaryEquator.isSameReference(regularFile, resource)) {
                assertNotNull(url, "Missing test resource: " + resource);
            } else {
                if (url == null) {
                    outputDebugMessage("Skip non-existing encrypted file: %s", resource);
                    continue;
                }
            }

            List<String> lines = IoUtils.readAllLines(url);
            NamedResource resourceKey = NamedResource.ofName(resource);
            assertTrue(parser.canExtractKeyPairs(resourceKey, lines), resource + " - can extract key pair");

            for (PuttyKeyPairResourceParser<?, ?> other : PuttyKeyUtils.BY_KEY_TYPE.values()) {
                if (parser == other) {
                    continue;
                }

                assertFalse(other.canExtractKeyPairs(resourceKey, lines),
                        other.getClass().getSimpleName() + "/" + resource + " - unexpected extraction capability");
            }
        }
    }

    @MethodSource("parameters")
    @ParameterizedTest(name = "{0}")
    public void decodePuttyKeyFile(String keyType) throws IOException, GeneralSecurityException {
        initPuttyKeyUtilsTest(keyType);
        URL url = getClass().getResource(regularFile);
        assertNotNull(url, "Missing test resource: " + regularFile);

        Collection<KeyPair> keys = parser.loadKeyPairs(null, url, null);
        assertEquals(1, GenericUtils.size(keys), "Mismatched loaded keys count from " + regularFile);
        assertLoadedKeyPair(regularFile, GenericUtils.head(keys));
    }

    @MethodSource("parameters")
    @ParameterizedTest(name = "{0}")
    public void decodeEncryptedPuttyKeyFile(String keyType) throws IOException, GeneralSecurityException {
        initPuttyKeyUtilsTest(keyType);
        testDecodeEncryptedPuttyKeyFile(encryptedFile, true, PASSWORD, parser, keyType);
    }

    @MethodSource("parameters")
    @ParameterizedTest(name = "{0}")
    public void decideEncryptedFileWithRetries(String keyType) throws IOException, GeneralSecurityException {
        initPuttyKeyUtilsTest(keyType);
        Assumptions.assumeTrue(BuiltinCiphers.aes256cbc.isSupported(), BuiltinCiphers.aes256cbc.getTransformation() + " N/A");

        URL url = getClass().getResource(encryptedFile);
        Assumptions.assumeTrue(url != null, "Skip non-existent encrypted file: " + encryptedFile);
        assertNotNull(url, "Missing test resource: " + encryptedFile);

        int maxRetries = 3;
        SessionContext mockSession = Mockito.mock(SessionContext.class);
        for (ResourceDecodeResult result : ResourceDecodeResult.values()) {
            AtomicInteger retriesCount = new AtomicInteger(0);
            FilePasswordProvider provider = new FilePasswordProvider() {
                @Override
                public String getPassword(SessionContext session, NamedResource resourceKey, int retryIndex)
                        throws IOException {
                    assertSame(mockSession, session, "Mismatched session context");

                    switch (result) {
                        case IGNORE:
                        case TERMINATE:
                            assertEquals(0, retryIndex, "Mismatched retries invocation count");
                            assertEquals(retryIndex, retriesCount.get(), "Mismatched retries tracking count");
                            return "qwertyuiop123456!@#$%^";
                        case RETRY: {
                            int count = retriesCount.incrementAndGet();
                            assertEquals(retryIndex + 1, count, "Mismatched retries count");
                            if (count == maxRetries) {
                                return PASSWORD;
                            } else {
                                return "retry #" + count;
                            }
                        }
                        default:
                            throw new UnsupportedOperationException("Unknown decode result type: " + result);
                    }
                }

                @Override
                public ResourceDecodeResult handleDecodeAttemptResult(
                        SessionContext session, NamedResource resourceKey, int retryIndex, String password, Exception err)
                        throws IOException, GeneralSecurityException {
                    assertSame(mockSession, session, "Mismatched session context");
                    if (err == null) {
                        return null;
                    }

                    if (result == ResourceDecodeResult.RETRY) {
                        if (retriesCount.get() >= maxRetries) {
                            return ResourceDecodeResult.TERMINATE;
                        }
                    }

                    return result;
                }

                @Override
                public String toString() {
                    return FilePasswordProvider.class.getSimpleName() + "[" + result + "]";
                }
            };

            try {
                Collection<KeyPair> keys = parser.loadKeyPairs(mockSession, url, provider);
                if (result == ResourceDecodeResult.IGNORE) {
                    assertEquals(0, GenericUtils.size(keys), "Unexpected loaded keys count from " + encryptedFile);
                    assertEquals(0, retriesCount.get(), "Mismatched " + result + " retries count");
                } else {
                    assertEquals(1, GenericUtils.size(keys), "Mismatched loaded keys count from " + encryptedFile);
                    assertEquals(maxRetries, retriesCount.get(), "Mismatched " + result + " retries count");
                    assertLoadedKeyPair(encryptedFile, GenericUtils.head(keys));
                }
            } catch (IOException | GeneralSecurityException | RuntimeException e) {
                if (result != ResourceDecodeResult.TERMINATE) {
                    throw e;
                }

                assertEquals(0, retriesCount.get(), "Mismatched " + result + " retries count");
            }
        }
    }

    @Test
    public void decodeArgon2dEncryptedPuttyKeyFile() throws Exception {
        Assumptions.assumeTrue(SecurityUtils.isBouncyCastleRegistered(), "BC provider available");
        Assumptions.assumeTrue(BuiltinCiphers.aes256cbc.isSupported(), BuiltinCiphers.aes256cbc.getTransformation() + " N/A");

        String rsaFixture = getClass().getSimpleName() + "-ssh-rsa-" + KeyPair.class.getSimpleName()
                            + PuttyKeyPairResourceParser.PPK_FILE_SUFFIX;
        URL url = getClass().getResource(rsaFixture);
        assertNotNull(url, "Missing test resource: " + rsaFixture);
        List<String> origLines = IoUtils.readAllLines(url);

        List<String> pubLines = new ArrayList<>();
        List<String> prvLines = new ArrayList<>();
        for (int i = 0; i < origLines.size(); i++) {
            String l = origLines.get(i).trim();
            if (l.startsWith(PuttyKeyPairResourceParser.PUBLIC_LINES_HEADER + ":")) {
                int n = Integer.parseInt(l.substring(l.indexOf(':') + 1).trim());
                pubLines.addAll(origLines.subList(i + 1, i + 1 + n));
                i += n;
            } else if (l.startsWith(PuttyKeyPairResourceParser.PRIVATE_LINES_HEADER + ":")) {
                int n = Integer.parseInt(l.substring(l.indexOf(':') + 1).trim());
                prvLines.addAll(origLines.subList(i + 1, i + 1 + n));
                i += n;
            }
        }

        byte[] rawPrvBytes = Base64.getDecoder().decode(KeyPairResourceParser.joinDataLines(prvLines));
        int paddedLen = ((rawPrvBytes.length + 15) / 16) * 16;
        byte[] paddedPrvBytes = new byte[paddedLen];
        System.arraycopy(rawPrvBytes, 0, paddedPrvBytes, 0, rawPrvBytes.length);

        byte[] salt = BufferUtils.decodeHex(BufferUtils.EMPTY_HEX_SEPARATOR, "0123456789abcdef0123456789abcdef");
        int memoryKb = 1024;
        int passes = 2;
        int parallelism = 1;
        byte[] derived = new byte[32 + 16 + PuttyKeyPairResourceParser.FORMAT_3_MAC_KEY_LENGTH];
        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_d)
                .withSalt(salt)
                .withParallelism(parallelism)
                .withMemoryAsKB(memoryKb)
                .withIterations(passes)
                .build();
        Argon2BytesGenerator gen = new Argon2BytesGenerator();
        gen.init(params);
        gen.generateBytes(PASSWORD.getBytes(StandardCharsets.UTF_8), derived);

        byte[] key = new byte[32];
        byte[] iv = new byte[16];
        byte[] macKey = new byte[PuttyKeyPairResourceParser.FORMAT_3_MAC_KEY_LENGTH];
        System.arraycopy(derived, 0, key, 0, key.length);
        System.arraycopy(derived, key.length, iv, 0, iv.length);
        System.arraycopy(derived, key.length + iv.length, macKey, 0, macKey.length);

        Cipher cipher = SecurityUtils.getCipher("AES/CBC/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        byte[] encPrvBytes = cipher.doFinal(paddedPrvBytes);

        String comment = "argon2d-test-key";
        ByteArrayOutputStream macPayload = new ByteArrayOutputStream();
        KeyEntryResolver.encodeString(macPayload, "ssh-rsa");
        KeyEntryResolver.encodeString(macPayload, "aes256-cbc");
        KeyEntryResolver.encodeString(macPayload, comment);
        byte[] pubBytes = Base64.getDecoder().decode(KeyPairResourceParser.joinDataLines(pubLines));
        KeyEntryResolver.writeRLEBytes(macPayload, pubBytes);
        KeyEntryResolver.writeRLEBytes(macPayload, paddedPrvBytes);
        Mac hmac = SecurityUtils.getMac("HmacSHA256");
        hmac.init(new SecretKeySpec(macKey, "HmacSHA256"));
        String macHex = BufferUtils.toHex(BufferUtils.EMPTY_HEX_SEPARATOR, hmac.doFinal(macPayload.toByteArray()));

        String encB64 = Base64.getEncoder().encodeToString(encPrvBytes);
        List<String> ppkLines = new ArrayList<>();
        ppkLines.add("PuTTY-User-Key-File-3: ssh-rsa");
        ppkLines.add("Encryption: aes256-cbc");
        ppkLines.add("Comment: " + comment);
        ppkLines.add("Public-Lines: " + pubLines.size());
        ppkLines.addAll(pubLines);
        ppkLines.add("Key-Derivation: Argon2d");
        ppkLines.add("Argon2-Memory: " + memoryKb);
        ppkLines.add("Argon2-Passes: " + passes);
        ppkLines.add("Argon2-Parallelism: " + parallelism);
        ppkLines.add("Argon2-Salt: 0123456789abcdef0123456789abcdef");
        ppkLines.add("Private-Lines: 1");
        ppkLines.add(encB64);
        ppkLines.add("Private-MAC: " + macHex);

        PuttyKeyPairResourceParser<?, ?> rsaParser = PuttyKeyUtils.BY_KEY_TYPE.get("ssh-rsa");
        Collection<KeyPair> keys = rsaParser.loadKeyPairs(
                null, NamedResource.ofName("argon2d-test.ppk"), FilePasswordProvider.of(PASSWORD), ppkLines);
        assertEquals(1, GenericUtils.size(keys), "Expected 1 loaded Argon2d key pair");
        assertLoadedKeyPair("argon2d-test.ppk", GenericUtils.head(keys), "ssh-rsa");
    }

    @Test
    public void rejectInvalidOrExcessiveArgon2Parameters() {
        Assumptions.assumeTrue(SecurityUtils.isBouncyCastleRegistered(), "BC provider available");

        byte[] iv = new byte[16];
        byte[] key = new byte[32];

        Map<String, String> excessiveParallelism = new HashMap<>();
        excessiveParallelism.put("Argon2-Salt", "0123456789abcdef0123456789abcdef");
        excessiveParallelism.put("Argon2-Memory", "1024");
        excessiveParallelism.put("Argon2-Passes", "1");
        excessiveParallelism.put("Argon2-Parallelism", "128");
        assertThrows(InvalidKeySpecException.class,
                () -> PuttyKeyPairResourceParser.deriveFormat3EncryptionKey(
                        PASSWORD, "Argon2id", iv, key, excessiveParallelism));

        Map<String, String> excessivePasses = new HashMap<>();
        excessivePasses.put("Argon2-Salt", "0123456789abcdef0123456789abcdef");
        excessivePasses.put("Argon2-Memory", "8");
        excessivePasses.put("Argon2-Passes", "2000");
        excessivePasses.put("Argon2-Parallelism", "1");
        assertThrows(InvalidKeySpecException.class,
                () -> PuttyKeyPairResourceParser.deriveFormat3EncryptionKey(
                        PASSWORD, "Argon2id", iv, key, excessivePasses));

        Map<String, String> excessiveMemory = new HashMap<>();
        excessiveMemory.put("Argon2-Salt", "0123456789abcdef0123456789abcdef");
        excessiveMemory.put("Argon2-Memory", String.valueOf(300 * 1024));
        excessiveMemory.put("Argon2-Passes", "1");
        excessiveMemory.put("Argon2-Parallelism", "1");
        assertThrows(InvalidKeySpecException.class,
                () -> PuttyKeyPairResourceParser.deriveFormat3EncryptionKey(
                        PASSWORD, "Argon2id", iv, key, excessiveMemory));

        Map<String, String> nonPositiveMemory = new HashMap<>();
        nonPositiveMemory.put("Argon2-Salt", "0123456789abcdef0123456789abcdef");
        nonPositiveMemory.put("Argon2-Memory", "0");
        nonPositiveMemory.put("Argon2-Passes", "1");
        nonPositiveMemory.put("Argon2-Parallelism", "1");
        assertThrows(InvalidKeySpecException.class,
                () -> PuttyKeyPairResourceParser.deriveFormat3EncryptionKey(
                        PASSWORD, "Argon2id", iv, key, nonPositiveMemory));

        int prevMaxMemory = PuttyKeyPairResourceParser.getMaxArgon2MemoryKb();
        try {
            PuttyKeyPairResourceParser.setMaxArgon2MemoryKb(512);
            Map<String, String> customLimit = new HashMap<>();
            customLimit.put("Argon2-Salt", "0123456789abcdef0123456789abcdef");
            customLimit.put("Argon2-Memory", "1024");
            customLimit.put("Argon2-Passes", "1");
            customLimit.put("Argon2-Parallelism", "1");
            assertThrows(InvalidKeySpecException.class,
                    () -> PuttyKeyPairResourceParser.deriveFormat3EncryptionKey(
                            PASSWORD, "Argon2id", iv, key, customLimit));
        } finally {
            PuttyKeyPairResourceParser.setMaxArgon2MemoryKb(prevMaxMemory);
        }
    }

    @Test
    public void rejectTamperedPrivateMac() throws Exception {
        String rsaFixture = getClass().getSimpleName() + "-ssh-rsa-" + KeyPair.class.getSimpleName()
                            + PuttyKeyPairResourceParser.PPK_FILE_SUFFIX;
        URL url = getClass().getResource(rsaFixture);
        assertNotNull(url, "Missing test resource: " + rsaFixture);
        List<String> lines = flipPrivateMac(IoUtils.readAllLines(url));
        PuttyKeyPairResourceParser<?, ?> rsaParser = PuttyKeyUtils.BY_KEY_TYPE.get("ssh-rsa");
        assertThrows(GeneralSecurityException.class,
                () -> rsaParser.loadKeyPairs(null, NamedResource.ofName("tampered-v2-mac.ppk"), null, lines));

        if (SecurityUtils.isBouncyCastleRegistered() && BuiltinCiphers.aes256cbc.isSupported()) {
            String v3Fixture = "PuttySpecialKeysTest-ssh-rsa-argon2id-" + KeyPair.class.getSimpleName()
                               + "-123456" + PuttyKeyPairResourceParser.PPK_FILE_SUFFIX;
            URL v3Url = getClass().getResource(v3Fixture);
            assertNotNull(v3Url, "Missing test resource: " + v3Fixture);
            List<String> v3Lines = flipPrivateMac(IoUtils.readAllLines(v3Url));
            assertThrows(GeneralSecurityException.class,
                    () -> rsaParser.loadKeyPairs(
                            null, NamedResource.ofName("tampered-v3-mac.ppk"), FilePasswordProvider.of("123456"), v3Lines));
        }
    }

    private static List<String> flipPrivateMac(List<String> original) {
        List<String> lines = new ArrayList<>(original);
        for (int i = 0; i < lines.size(); i++) {
            if (lines.get(i).startsWith(PuttyKeyPairResourceParser.PRIVATE_MAC_HEADER + ":")) {
                String line = lines.get(i);
                char last = line.charAt(line.length() - 1);
                char flipped = (last == '0') ? '1' : '0';
                lines.set(i, line.substring(0, line.length() - 1) + flipped);
            }
        }
        return lines;
    }

    private KeyPair assertLoadedKeyPair(String prefix, KeyPair kp) throws GeneralSecurityException {
        return assertLoadedKeyPair(prefix, kp, keyType);
    }
}
