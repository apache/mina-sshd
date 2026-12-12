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

import java.io.IOException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.util.Collections;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.auth.pubkey.UserAuthPublicKey;
import org.apache.sshd.client.auth.pubkey.UserAuthPublicKeyFactory;
import org.apache.sshd.client.future.AuthFuture;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.client.session.ClientUserAuthServiceFactory;
import org.apache.sshd.common.SshConstants;
import org.apache.sshd.common.SshException;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.keyprovider.KeyIdentityProvider;
import org.apache.sshd.common.util.buffer.Buffer;
import org.apache.sshd.common.util.security.SecurityUtils;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.auth.pubkey.CachingPublicKeyAuthenticator;
import org.apache.sshd.server.auth.pubkey.PublickeyAuthenticator;
import org.apache.sshd.util.test.BaseTestSupport;
import org.apache.sshd.util.test.CoreTestSupportUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class ServiceSwitchTest extends BaseTestSupport {

    private static final String USER_NAME = "bob";

    private SshServer sshd;
    private SshClient client;
    private int port;

    private KeyPair userKey;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator gen = SecurityUtils.getKeyPairGenerator(KeyUtils.EC_ALGORITHM);
        gen.initialize(256);
        userKey = gen.generateKeyPair();
        Map<String, PublicKey> authorizedKeys = new ConcurrentHashMap<>();
        authorizedKeys.put(USER_NAME, userKey.getPublic());
        sshd = CoreTestSupportUtils.setupTestServer(ServiceSwitchTest.class);
        PublickeyAuthenticator perUser = (user, key, session) -> {
            PublicKey k = authorizedKeys.get(user);
            return k != null && KeyUtils.compareKeys(k, key);
        };
        sshd.setPublickeyAuthenticator(new CachingPublicKeyAuthenticator(perUser));
        sshd.setPasswordAuthenticator(null);
        sshd.setKeyboardInteractiveAuthenticator(null);
        sshd.setHostBasedAuthenticator(null);
        sshd.start();
        port = sshd.getPort();

        client = CoreTestSupportUtils.setupTestClient(ServiceSwitchTest.class);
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

    @Test
    void authShouldSucceed() throws Exception {
        client.setUserAuthFactories(Collections.singletonList(new ServiceResetAuthFactory(TestMode.NONE)));
        try (ClientSession session = createClientSession(USER_NAME, client, port)) {
            session.setKeyIdentityProvider(KeyIdentityProvider.wrapKeyPairs(userKey));
            AuthFuture authed = session.auth().verify(AUTH_TIMEOUT);
            assertTrue(authed.isDone() && authed.isSuccess());
        }
    }

    @Test
    void userNameChange() throws Exception {
        client.setUserAuthFactories(Collections.singletonList(new ServiceResetAuthFactory(TestMode.USER_CHANGE)));
        try (ClientSession session = createClientSession(USER_NAME, client, port)) {
            session.setKeyIdentityProvider(KeyIdentityProvider.wrapKeyPairs(userKey));
            AuthFuture authed = session.auth().verify(AUTH_TIMEOUT);
            assertTrue(authed.isDone() && authed.isFailure());
        } catch (SshException e) {
            assertTrue(e.getMessage().contains("Change of username"));
        }
    }

    @Test
    void serviceSwitch() throws Exception {
        client.setUserAuthFactories(Collections.singletonList(new ServiceResetAuthFactory(TestMode.SERVICE_CHANGE)));
        try (ClientSession session = createClientSession(USER_NAME, client, port)) {
            session.setKeyIdentityProvider(KeyIdentityProvider.wrapKeyPairs(userKey));
            AuthFuture authed = session.auth().verify(AUTH_TIMEOUT);
            assertTrue(authed.isDone());
            assertFalse(authed.isSuccess());
            assertTrue(authed.isFailure());
        } catch (SshException e) {
            String msg = e.getMessage();
            assertTrue(msg.contains("Bad service request") || msg.contains("No more authentication methods"));
        }
    }

    private enum TestMode {
        NONE,
        USER_CHANGE,
        SERVICE_CHANGE
    }

    private static class ServiceResetAuth extends org.apache.sshd.client.auth.pubkey.UserAuthPublicKey {

        private final AtomicInteger count = new AtomicInteger();

        private final TestMode testMode;

        ServiceResetAuth(TestMode testMode) {
            super(null);
            this.testMode = testMode;
        }

        @Override
        protected boolean processAuthDataRequest(ClientSession session, String service, Buffer buffer) throws Exception {
            int cmd = buffer.rawByte(buffer.rpos()) & 0xFF;
            if (cmd != SshConstants.SSH_MSG_USERAUTH_PK_OK) {
                return super.processAuthDataRequest(session, service, buffer);
            }
            if (count.getAndIncrement() == 0) {
                if (TestMode.SERVICE_CHANGE == testMode) {
                    // Switch the service: if the server creates a new UserAuthService, it might accept user "alice"
                    // with bob's key since the CachingPublicKeyAuthenticator might have cached bob's key as accepted.
                    String serviceName = ClientUserAuthServiceFactory.DEFAULT_NAME;
                    Buffer request = session.createBuffer(SshConstants.SSH_MSG_SERVICE_REQUEST,
                            serviceName.length() + Byte.SIZE);
                    request.putString(serviceName);
                    session.writePacket(request);
                }
                if (TestMode.NONE != testMode) {
                    session.setUsername("alice");
                }
            }
            return super.processAuthDataRequest(session, service, buffer);
        }

    }

    private static class ServiceResetAuthFactory extends UserAuthPublicKeyFactory {

        private final TestMode testMode;

        ServiceResetAuthFactory(TestMode switchService) {
            super(null);
            this.testMode = switchService;
        }

        @Override
        public UserAuthPublicKey createUserAuth(ClientSession session) throws IOException {
            return new ServiceResetAuth(testMode);
        }
    }

}
