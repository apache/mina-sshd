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
package org.apache.sshd.server.auth;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.future.AuthFuture;
import org.apache.sshd.client.session.ClientConnectionServiceFactory;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.client.session.ClientUserAuthServiceFactory;
import org.apache.sshd.common.ServiceFactory;
import org.apache.sshd.common.SshConstants;
import org.apache.sshd.common.SshException;
import org.apache.sshd.common.auth.AbstractUserAuthServiceFactory;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.kex.extension.DefaultServerKexExtensionHandler;
import org.apache.sshd.common.keyprovider.KeyIdentityProvider;
import org.apache.sshd.common.session.Session;
import org.apache.sshd.common.util.security.SecurityUtils;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.auth.pubkey.PublickeyAuthenticator;
import org.apache.sshd.util.test.BaseTestSupport;
import org.apache.sshd.util.test.CoreTestSupportUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Tests the behavior of the ServerUserAuthService: should disconnect on invalid/unknown service names.
 */
class UnknownServiceTest extends BaseTestSupport {

    private static final String USER_NAME = "bob";

    private SshServer sshd;
    private SshClient client;
    private int port;

    private KeyPair userKey;

    private String fakeName;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator gen = SecurityUtils.getKeyPairGenerator(KeyUtils.EC_ALGORITHM);
        gen.initialize(256);
        userKey = gen.generateKeyPair();
        Map<String, PublicKey> authorizedKeys = new ConcurrentHashMap<>();
        authorizedKeys.put(USER_NAME, userKey.getPublic());
        sshd = CoreTestSupportUtils.setupTestServer(UnknownServiceTest.class);
        PublickeyAuthenticator perUser = (user, key, session) -> {
            PublicKey k = authorizedKeys.get(user);
            return k != null && KeyUtils.compareKeys(k, key);
        };
        sshd.setPublickeyAuthenticator(perUser);
        sshd.setPasswordAuthenticator(null);
        sshd.setKeyboardInteractiveAuthenticator(null);
        sshd.setHostBasedAuthenticator(null);
        sshd.start();
        port = sshd.getPort();

        client = CoreTestSupportUtils.setupTestClient(UnknownServiceTest.class);
        List<ServiceFactory> services = new ArrayList<>();
        services.add(ClientUserAuthServiceFactory.INSTANCE);
        services.add(new ClientConnectionServiceFactory() {
            @Override
            public String getName() {
                return fakeName != null ? fakeName : super.getName();
            }
        });
        client.setServiceFactories(services);
        client.start();
    }

    @AfterEach
    void tearDown() throws Exception {
        if (client != null) {
            client.stop();
        }
        if (sshd != null) {
            sshd.stop(true);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = { "ssh-foo", AbstractUserAuthServiceFactory.DEFAULT_NAME })
    void authShouldFail(String wrongName) throws Exception {
        fakeName = wrongName;
        AuthFuture authed = null;
        AtomicBoolean wasAuthenticated = new AtomicBoolean();
        sshd.setKexExtensionHandler(new DefaultServerKexExtensionHandler() {
            @Override
            public void sendKexExtensions(Session session, KexPhase phase) throws Exception {
                if (phase == KexPhase.AUTHOK) {
                    wasAuthenticated.set(true);
                }
                super.sendKexExtensions(session, phase);
            }
        });
        SshException failure = null;
        try (ClientSession session = createClientSession(USER_NAME, client, port)) {
            session.setKeyIdentityProvider(KeyIdentityProvider.wrapKeyPairs(userKey));
            authed = session.auth();
            authed.verify(AUTH_TIMEOUT);
        } catch (SshException e) {
            failure = e;
        }
        assertNotNull(authed);
        assertTrue(!authed.isDone() || authed.isFailure());
        assertFalse(wasAuthenticated.get());
        if (failure != null) {
            assertEquals(SshConstants.SSH2_DISCONNECT_SERVICE_NOT_AVAILABLE, failure.getDisconnectCode());
            assertTrue(failure.getMessage().contains(fakeName));
        }
    }

}
