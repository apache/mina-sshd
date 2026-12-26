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

package org.apache.sshd.client.keyverifier;

import java.io.IOException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.config.keys.PublicKeyEntry;
import org.apache.sshd.common.util.net.SshdSocketAddress;
import org.apache.sshd.util.test.BaseTestSupport;
import org.apache.sshd.util.test.CommonTestSupportUtils;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

public class KnownHostsResourceTest extends BaseTestSupport {

    public KnownHostsResourceTest() {
        super();
    }

    @Test
    void readOnlyResourceInJar() throws Exception {
        PublicKey knownKey = CommonTestSupportUtils.generateKeyPair(KeyUtils.RSA_ALGORITHM, 1024).getPublic();
        PublicKey changedKey = CommonTestSupportUtils.generateKeyPair(KeyUtils.RSA_ALGORITHM, 1024).getPublic();
        Path jar = getResourceTestPath("known-hosts.jar");
        try (JarOutputStream output = new JarOutputStream(Files.newOutputStream(jar))) {
            output.putNextEntry(new JarEntry("known_hosts"));
            output.write(("example.org " + PublicKeyEntry.toString(knownKey) + "\n").getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
        byte[] original = Files.readAllBytes(jar);
        URL resource = new URL("jar:" + jar.toUri().toURL() + "!/known_hosts");
        AtomicInteger unknownCount = new AtomicInteger();
        KnownHostsServerKeyVerifier verifier = new KnownHostsServerKeyVerifier((session, address, key) -> {
            unknownCount.incrementAndGet();
            return true;
        }, resource);
        verifier.setModifiedServerKeyAcceptor((session, address, entry, expected, actual) -> true);

        assertTrue(verify(verifier, "example.org", knownKey));
        assertEquals(0, unknownCount.get());
        assertTrue(verify(verifier, "example.org", changedKey));
        assertTrue(verify(verifier, "unknown.example.org", changedKey));
        assertEquals(1, unknownCount.get());
        assertTrue(Arrays.equals(original, Files.readAllBytes(jar)), "Resource must remain unchanged");
        assertNull(verifier.getPath());
        assertFalse(verifier.checkReloadRequired());
    }

    @Test
    void unreadableResourceIsRejected() throws Exception {
        Path missing = getResourceTestPath("missing-known-hosts");
        Files.deleteIfExists(missing);
        KnownHostsServerKeyVerifier verifier = new KnownHostsServerKeyVerifier(
                AcceptAllServerKeyVerifier.INSTANCE, missing.toUri().toURL());
        PublicKey key = CommonTestSupportUtils.generateKeyPair(KeyUtils.RSA_ALGORITHM, 1024).getPublic();
        assertFalse(verify(verifier, "example.org", key));
    }

    private Path getResourceTestPath(String name) throws IOException {
        Path path = getTempTargetRelativeFile(getClass().getSimpleName(), getCurrentTestName(), name);
        assertHierarchyTargetFolderExists(path.getParent());
        return path;
    }

    private static boolean verify(KnownHostsServerKeyVerifier verifier, String hostname, PublicKey key) {
        SshdSocketAddress address = new SshdSocketAddress(hostname, 22);
        ClientSession session = Mockito.mock(ClientSession.class);
        Mockito.when(session.getConnectAddress()).thenReturn(address);
        return verifier.verifyServerKey(session, address, key);
    }
}
