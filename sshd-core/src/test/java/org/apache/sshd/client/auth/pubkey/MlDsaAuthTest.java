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
package org.apache.sshd.client.auth.pubkey;

import java.security.KeyPair;
import java.util.Collections;

import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.future.AuthFuture;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.auth.UserAuthMethodFactory;
import org.apache.sshd.common.config.keys.BuiltinIdentities;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.util.security.SecurityUtils;
import org.apache.sshd.core.CoreModuleProperties;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.util.test.BaseTestSupport;
import org.apache.sshd.util.test.CoreTestSupportUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class MlDsaAuthTest extends BaseTestSupport {

    private static final String USER_NAME = "foo";

    private SshServer sshd;
    private SshClient client;
    private int port;

    MlDsaAuthTest() {
        super();
    }

    @BeforeEach
    public void setupClientAndServer() throws Exception {
        sshd = CoreTestSupportUtils.setupTestServer(MlDsaAuthTest.class);
        sshd.start();
        port = sshd.getPort();
        client = CoreTestSupportUtils.setupTestClient(MlDsaAuthTest.class);
        client.setUserAuthFactoriesNames(UserAuthMethodFactory.PUBLIC_KEY);
        client.start();
    }

    @AfterEach
    public void teardownClientAndServer() throws Exception {
        if (sshd != null) {
            try {
                sshd.stop(true);
            } finally {
                sshd = null;
            }
        }
        if (client != null) {
            try {
                client.stop();
            } finally {
                client = null;
            }
        }
    }

    @ParameterizedTest
    @ValueSource(strings = { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" })
    void testConnect(String algorithm) throws Exception {
        BuiltinIdentities identity = BuiltinIdentities.fromAlgorithm(algorithm);
        Assumptions.assumeTrue(identity != null && identity.isSupported(), "Identity not supported: " + identity);
        KeyPair userKey = SecurityUtils.getKeyPairGenerator(algorithm).generateKeyPair();
        CoreModuleProperties.AUTH_METHODS.set(sshd, "publickey");
        sshd.setPublickeyAuthenticator((u, k, s) -> {
            if (!USER_NAME.equals(u)) {
                return false;
            }
            boolean areEqual = KeyUtils.compareKeys(userKey.getPublic(), k);
            System.err.println("Keys: " + areEqual);
            return areEqual;
        });
        try (ClientSession session = createClientSession(USER_NAME, client, port)) {
            session.setKeyIdentityProvider(ctx -> Collections.singletonList(userKey));
            AuthFuture auth = session.auth().verify(AUTH_TIMEOUT);
            assertTrue(auth.isDone() && auth.isSuccess());
        }
    }

}
