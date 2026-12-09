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
package org.apache.sshd.client.auth;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.logging.Level;

import org.apache.mina.core.buffer.IoBuffer;
import org.apache.mina.core.service.IoHandlerAdapter;
import org.apache.mina.core.session.IoSession;
import org.apache.mina.transport.socket.nio.NioSocketAcceptor;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.future.AuthFuture;
import org.apache.sshd.client.keyverifier.RejectAllServerKeyVerifier;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.SshConstants;
import org.apache.sshd.common.SshException;
import org.apache.sshd.common.util.buffer.BufferUtils;
import org.apache.sshd.common.util.buffer.ByteArrayBuffer;
import org.apache.sshd.common.util.logging.SimplifiedLog;
import org.apache.sshd.util.test.BaseTestSupport;
import org.apache.sshd.util.test.CoreTestSupportUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

class FakeServerTest extends BaseTestSupport {

    private static final Logger LOG = LoggerFactory.getLogger(FakeServerTest.class);

    private static final String USER_NAME = "bob";

    private FakeServer srv;
    private SshClient client;
    private int port;

    @BeforeEach
    void setUp() throws Exception {
        srv = new FakeServer();
        srv.start();
        port = srv.getPort();

        client = CoreTestSupportUtils.setupTestClient(FakeServerTest.class);
        // No SSH connection should ever succeed.
        client.setServerKeyVerifier(RejectAllServerKeyVerifier.INSTANCE);
        client.start();
    }

    @AfterEach
    void tearDown() throws Exception {
        if (client != null) {
            client.stop();
        }
        if (srv != null) {
            srv.stop();
        }
    }

    @Test
    void authShouldFail() throws Exception {
        CountDownLatch authCalled = new CountDownLatch(1);
        Thread mimDriver = new Thread(() -> {
            try {
                srv.waitForConnection();
                authCalled.await();
                srv.write(srv.sshpacket(SshConstants.SSH_MSG_USERAUTH_SUCCESS));
                Thread.sleep(2000); // Give the client time to open its channel
                ByteArrayBuffer msg = new ByteArrayBuffer();
                ByteArrayBuffer buf = new ByteArrayBuffer();
                buf.putByte(SshConstants.SSH_MSG_CHANNEL_OPEN_CONFIRMATION);
                buf.putUInt(0);
                buf.putUInt(0);
                buf.putUInt(0x200000);
                buf.putUInt(0x8000);
                msg.putRawBytes(srv.sshpacket(buf.getCompactData()));
                buf.clear();
                buf.putByte(SshConstants.SSH_MSG_CHANNEL_DATA);
                buf.putUInt(0);
                buf.putString("From server");
                msg.putRawBytes(srv.sshpacket(buf.getCompactData()));
                buf.clear();
                buf.putByte(SshConstants.SSH_MSG_CHANNEL_REQUEST);
                buf.putUInt(0);
                buf.putString("exit-status");
                buf.putByte((byte) 0);
                buf.putUInt(0);
                msg.putRawBytes(srv.sshpacket(buf.getCompactData()));
                buf.clear();
                buf.putByte(SshConstants.SSH_MSG_CHANNEL_REQUEST);
                buf.putUInt(0);
                buf.putString("exit-status");
                buf.putByte((byte) 0);
                buf.putUInt(0);
                msg.putRawBytes(srv.sshpacket(buf.getCompactData()));
                buf.clear();
                buf.putByte(SshConstants.SSH_MSG_CHANNEL_EOF);
                buf.putUInt(0);
                msg.putRawBytes(srv.sshpacket(buf.getCompactData()));
                buf.clear();
                buf.putByte(SshConstants.SSH_MSG_CHANNEL_CLOSE);
                buf.putUInt(0);
                msg.putRawBytes(srv.sshpacket(buf.getCompactData()));
                srv.write(msg.getCompactData());
            } catch (InterruptedException e) {
                // Ignore.
            }
        });
        mimDriver.start();
        boolean authenticated = false;
        String text = null;
        SshException failure = null;
        try (ClientSession session = createClientSession(USER_NAME, client, port)) {
            session.addPasswordIdentity("wrong-password");
            AuthFuture authed = session.auth();
            authCalled.countDown();
            authed.verify(AUTH_TIMEOUT);
            authenticated = session.isAuthenticated();
            LOG.error("Session authentication: " + authenticated);
            text = session.executeRemoteCommand("whatever");
            LOG.error("From fake server: " + text);
        } catch (SshException e) {
            failure = e;
        }
        assertFalse(authenticated);
        assertNull(text);
        assertNotNull(failure);
    }

    private static class FakeServer {

        private final CountDownLatch connectionStarted = new CountDownLatch(1);

        private NioSocketAcceptor acceptor;

        private IoSession session;

        private final SimplifiedLog dump = new SimplifiedLog() {

            @Override
            public void log(Level level, Object message, Throwable t) {
                LOG.info("{}", message, t);
            }

            @Override
            public boolean isEnabledLevel(Level level) {
                return true;
            }
        };

        FakeServer() {
            super();
        }

        void waitForConnection() throws InterruptedException {
            connectionStarted.await();
        }

        void start() throws IOException {
            NioSocketAcceptor acceptor = new NioSocketAcceptor();
            acceptor.setHandler(new IoHandlerAdapter() {

                @Override
                public void sessionCreated(IoSession session) throws Exception {
                    FakeServer.this.session = session;
                }

                @Override
                public void sessionOpened(IoSession session) throws Exception {
                    write("SSH-2.0-FakeServer\r\n".getBytes(StandardCharsets.US_ASCII));
                    connectionStarted.countDown();
                }

                @Override
                public void messageReceived(IoSession session, Object message) throws Exception {
                    IoBuffer recv = (IoBuffer) message;
                    byte[] data = new byte[recv.remaining()];
                    recv.get(data);
                    BufferUtils.dumpHex(dump, Level.INFO, "buffer", ' ', 32, data);
                }
            });
            acceptor.setReuseAddress(true);
            acceptor.bind(new InetSocketAddress(0));
            this.acceptor = acceptor;

        }

        int getPort() {
            return acceptor.getLocalAddress().getPort();
        }

        void stop() {
            session.closeNow();
            acceptor.unbind();
            acceptor.dispose();
        }

        byte[] sshpacket(byte... data) {
            int pad = 8 - (5 + data.length) % 8;
            if (pad < 4) {
                pad += 8;
            }
            ByteArrayBuffer b = new ByteArrayBuffer();
            b.putUInt(1 + data.length + pad);
            b.putByte((byte) pad);
            b.putRawBytes(data);
            while (pad > 0) {
                b.putByte((byte) 0);
                pad--;
            }
            return b.getCompactData();
        }

        void write(byte[] data) {
            IoBuffer toSend = IoBuffer.allocate(data.length);
            toSend.put(data);
            toSend.flip();
            session.write(toSend);
        }
    }
}
