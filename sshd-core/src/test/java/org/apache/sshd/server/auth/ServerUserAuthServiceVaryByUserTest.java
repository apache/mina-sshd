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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Function;

import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.auth.password.PasswordIdentityProvider;
import org.apache.sshd.client.future.AuthFuture;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.SshException;
import org.apache.sshd.common.session.Session;
import org.apache.sshd.core.CoreModuleProperties;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.auth.password.UserAuthPassword;
import org.apache.sshd.server.auth.password.UserAuthPasswordFactory;
import org.apache.sshd.server.session.ServerConnectionServiceFactory;
import org.apache.sshd.server.session.ServerUserAuthService;
import org.apache.sshd.server.session.ServerUserAuthServiceFactory;
import org.apache.sshd.util.test.BaseTestSupport;
import org.apache.sshd.util.test.CoreTestSupportUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class ServerUserAuthServiceVaryByUserTest extends BaseTestSupport {

    private static final String USER_NAME = "user";
    private static final String USER_PWD = "!secret";

    private SshServer sshd;
    private SshClient client;
    private int port;
    private Function<String, String> resolveUserAuthMethods;

    @BeforeEach
    void setUp() throws Exception {
        sshd = CoreTestSupportUtils.setupTestServer(ServerUserAuthServiceVaryByUserTest.class);

        List<UserAuthFactory> factories = new ArrayList<>();
        factories.add(UserAuthPasswordFactory.INSTANCE);
        factories.add(UserAuthNoneFactory.INSTANCE);
        sshd.setUserAuthFactories(factories);
        sshd.setPasswordAuthenticator(
                (username, password, session) -> USER_NAME.equals(username) && USER_PWD.equals(password));
        CoreModuleProperties.AUTH_METHODS.set(sshd, UserAuthPassword.NAME);

        resolveUserAuthMethods = user -> "";
        sshd.setServiceFactories(
                Arrays.asList(
                        new PerUserAuthServiceFactory(), ServerConnectionServiceFactory.INSTANCE));

        sshd.start();
        port = sshd.getPort();

        client = CoreTestSupportUtils.setupTestClient(ServerUserAuthServiceVaryByUserTest.class);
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
    void passwordAuthSucceedsByDefault() throws Exception {
        try (ClientSession session = createClientSession(USER_NAME, client, port)) {
            session.setPasswordIdentityProvider(PasswordIdentityProvider.wrapPasswords(USER_PWD));
            AuthFuture authed = session.auth().verify(AUTH_TIMEOUT);
            assertTrue(authed.isDone());
            assertTrue(authed.isSuccess());
            assertTrue(session.isAuthenticated());
            assertTrue(session.isOpen());
        }
    }

    @Test
    void noneAuthFailsByDefault() throws Exception {
        try (ClientSession session = createClientSession(USER_NAME, client, port)) {
            assertThrows(SshException.class, () -> session.auth().verify(AUTH_TIMEOUT));
        }
    }

    @Test
    void noneAuthSucceedsWithUserOverride() throws Exception {
        resolveUserAuthMethods = u -> USER_NAME.equals(u) ? UserAuthNone.NAME : null;
        try (ClientSession session = createClientSession(USER_NAME, client, port)) {
            AuthFuture authed = session.auth().verify(AUTH_TIMEOUT);
            assertTrue(authed.isDone());
            assertTrue(authed.isSuccess());
            assertTrue(session.isAuthenticated());
            assertTrue(session.isOpen());
        }
    }

    class PerUserAuthServiceFactory extends ServerUserAuthServiceFactory {
        @Override
        public ServerUserAuthService create(Session session) throws IOException {
            return new ServerUserAuthService(session) {
                @Override
                protected String getUserAuthenticationMethods(String username) {
                    return resolveUserAuthMethods.apply(username);
                }
            };
        }
    }
}
