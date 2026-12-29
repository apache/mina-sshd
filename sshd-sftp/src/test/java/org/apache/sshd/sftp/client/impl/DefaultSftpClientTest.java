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
package org.apache.sshd.sftp.client.impl;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.util.buffer.Buffer;
import org.apache.sshd.common.util.buffer.ByteArrayBuffer;
import org.apache.sshd.server.subsystem.SubsystemFactory;
import org.apache.sshd.sftp.client.AbstractSftpClientTestSupport;
import org.apache.sshd.sftp.client.RawSftpClient;
import org.apache.sshd.sftp.client.SftpClient;
import org.apache.sshd.sftp.common.SftpConstants;
import org.apache.sshd.sftp.server.SftpFileSystemAccessor;
import org.apache.sshd.sftp.server.SftpSubsystemFactory;
import org.apache.sshd.sftp.server.SftpSubsystemProxy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests replies that arrive when the caller does not wait for them anymore.
 *
 * @author <a href="mailto:dev@mina.apache.org">Apache MINA SSHD Project</a>
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class DefaultSftpClientTest extends AbstractSftpClientTestSupport {

    private final CountDownLatch requestReceived = new CountDownLatch(1);
    private final CountDownLatch sendReply = new CountDownLatch(1);
    private List<? extends SubsystemFactory> originalFactories;

    DefaultSftpClientTest() {
        super();
    }

    @BeforeEach
    void setUp() throws Exception {
        setupServer();
        originalFactories = sshd.getSubsystemFactories();
        SftpSubsystemFactory factory = new SftpSubsystemFactory();
        factory.setFileSystemAccessor(new SftpFileSystemAccessor() {
            @Override
            public Map<String, ?> readFileAttributes(
                    SftpSubsystemProxy subsystem, Path file, String view, LinkOption... options)
                    throws IOException {
                requestReceived.countDown();
                try {
                    sendReply.await();
                } catch (InterruptedException e) {
                    throw new InterruptedIOException(e.getMessage());
                }
                return Files.readAttributes(file, view, options);
            }
        });
        sshd.setSubsystemFactories(Collections.singletonList(factory));
    }

    @AfterEach
    void tearDown() {
        sendReply.countDown();
        sshd.setSubsystemFactories(originalFactories);
    }

    @Test
    void replyAfterInterrupt() throws Exception {
        try (ClientSession session = createAuthenticatedClientSession();
             SftpClient sftp = createSftpClient(session);
             SftpClient other = createSftpClient(session)) {
            AtomicReference<Exception> failure = new AtomicReference<>();
            Thread caller = new Thread(() -> {
                try {
                    sftp.stat(".");
                } catch (Exception e) {
                    failure.set(e);
                }
            });
            caller.start();
            requestReceived.await();
            caller.interrupt();
            caller.join();
            assertInstanceOf(InterruptedIOException.class, failure.get());

            sendReply.countDown();
            // The server answers in order: the late reply has been received when this call returns
            assertNotNull(sftp.canonicalPath("."));
            assertNotNull(other.canonicalPath("."));
            assertTrue(session.isOpen());
        }
    }

    @Test
    void replyAfterTimeout() throws Exception {
        try (ClientSession session = createAuthenticatedClientSession();
             SftpClient sftp = createSftpClient(session)) {
            RawSftpClient raw = assertInstanceOf(RawSftpClient.class, sftp);
            Buffer request = new ByteArrayBuffer();
            request.putString(".");
            if (sftp.getVersion() >= SftpConstants.SFTP_V4) {
                request.putInt(SftpConstants.SSH_FILEXFER_ATTR_SIZE);
            }
            int id = raw.send(SftpConstants.SSH_FXP_STAT, request);
            requestReceived.await();
            assertNull(raw.receive(id, Duration.ofMillis(10)));

            sendReply.countDown();
            assertNotNull(raw.receive(id, Duration.ofSeconds(30)));
            assertNotNull(sftp.canonicalPath("."));
        }
    }

    @Test
    void unsolicitedReply() throws Exception {
        try (ClientSession session = createAuthenticatedClientSession();
             SftpClient sftp = createSftpClient(session)) {
            DefaultSftpClient client = assertInstanceOf(DefaultSftpClient.class, sftp);
            Buffer reply = new ByteArrayBuffer();
            reply.putInt(1 + Integer.BYTES);
            reply.putByte((byte) SftpConstants.SSH_FXP_STATUS);
            reply.putInt(Integer.MAX_VALUE);
            assertThrows(IOException.class, () -> client.process(reply));
        }
    }
}
