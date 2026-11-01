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
package org.apache.sshd.sftp.server;

import java.io.IOException;
import java.nio.channels.Channel;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.attribute.FileAttribute;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.file.virtualfs.VirtualFileSystemFactory;
import org.apache.sshd.common.util.buffer.Buffer;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.sftp.client.SftpClient;
import org.apache.sshd.sftp.client.SftpClientFactory;
import org.apache.sshd.sftp.client.SftpErrorDataHandler;
import org.apache.sshd.sftp.client.SftpVersionSelector;
import org.apache.sshd.sftp.client.impl.DefaultSftpClient;
import org.apache.sshd.sftp.client.impl.DefaultSftpClientFactory;
import org.apache.sshd.sftp.common.SftpConstants;
import org.apache.sshd.util.test.BaseTestSupport;
import org.apache.sshd.util.test.CommonTestSupportUtils;
import org.apache.sshd.util.test.CoreTestSupportUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

@Tag("NoIoTestCase")
class HandleLeakTest extends BaseTestSupport {

    private SshServer server;

    private CountingAccessor accessor;

    private SshClient client;

    HandleLeakTest() {
        super();
    }

    @BeforeEach
    void setup() throws Exception {
        server = CoreTestSupportUtils.setupTestServer(HandleLeakTest.class);
        server.setPasswordAuthenticator((u, p, s) -> true);
        SftpSubsystemFactory factory = new SftpSubsystemFactory();
        accessor = new CountingAccessor();
        factory.setFileSystemAccessor(accessor);
        server.setSubsystemFactories(Collections.singletonList(factory));
        Path targetPath = detectTargetFolder();
        server.setFileSystemFactory(new VirtualFileSystemFactory(targetPath.getParent()));
        server.start();
        client = CoreTestSupportUtils.setupTestClient(HandleLeakTest.class);
        client.start();
    }

    @AfterEach
    void shutdown() throws Exception {
        if (client != null) {
            client.stop();
        }
        if (server != null) {
            server.stop(true);
        }
    }

    @Test
    void leakTest() throws Exception {
        Path targetPath = detectTargetFolder();
        Path parentPath = targetPath.getParent();
        Path lclSftp = CommonTestSupportUtils.resolve(targetPath, SftpConstants.SFTP_SUBSYSTEM_NAME, getClass().getSimpleName(),
                getCurrentTestName());
        Path testFile = assertHierarchyTargetFolderExists(lclSftp).resolve("baseline.txt");
        String fileName = CommonTestSupportUtils.resolveRelativeRemotePath(parentPath, testFile);
        try (ClientSession session = createAuthenticatedClientSession(client, server.getPort())) {
            try (SftpClient sftp = SftpClientFactory.instance().createSftpClient(session)) {
                // Baseline: successful open is balanced
                for (int i = 0; i < 5; i++) {
                    Files.deleteIfExists(testFile);
                    try (SftpClient.CloseableHandle h = sftp.open(fileName,
                            EnumSet.of(SftpClient.OpenMode.Write, SftpClient.OpenMode.Create))) {
                        sftp.write(h, 0L, "x".getBytes(StandardCharsets.US_ASCII));
                    }
                }
            }
            assertEquals(0, accessor.leakedHandleChannels(), "Should not leak file handles");
            assertEquals(5, accessor.handleOpens.get());
            assertEquals(5, accessor.handleCloses.get());
            assertEquals(0, accessor.auxOpens.get());
            assertEquals(0, accessor.auxCloses.get());
            for (Channel c : accessor.allChannels) {
                assertFalse(c.isOpen());
            }
            accessor.reset();
            // A custom SftpClientFactory to create a client that sends attributes with the open requests that will make
            // the open fail (size = -1).
            SftpClientFactory customFactory = new DefaultSftpClientFactory() {

                @Override
                protected DefaultSftpClient createDefaultSftpClient(
                        ClientSession session, SftpVersionSelector selector,
                        SftpErrorDataHandler errorDataHandler) throws IOException {
                    return new DefaultSftpClient(session, selector, errorDataHandler) {
                        @Override
                        protected <B extends Buffer> B writeAttributes(int cmd, B buffer, Attributes attributes) {
                            if (cmd == SftpConstants.SSH_FXP_OPEN) {
                                Attributes newAttrs = new Attributes();
                                newAttrs.setType(attributes.getType());
                                newAttrs.setSize(-1);
                                return super.writeAttributes(cmd, buffer, newAttrs);
                            } else {
                                return super.writeAttributes(cmd, buffer, attributes);
                            }
                        }
                    };
                }
            };
            int exceptions = 0;
            int successes = 0;
            try (SftpClient sftp = customFactory.createSftpClient(session)) {
                for (int i = 0; i < 5; i++) {
                    testFile = lclSftp.resolve("err" + i + ".txt");
                    Files.deleteIfExists(testFile);
                    String testFileName = CommonTestSupportUtils.resolveRelativeRemotePath(parentPath, testFile);
                    try (SftpClient.CloseableHandle h = sftp.open(testFileName,
                            EnumSet.of(SftpClient.OpenMode.Write, SftpClient.OpenMode.Create))) {
                        successes++;
                    } catch (IOException e) {
                        exceptions++;
                    }
                }
            }
            // Negative size should always fail on file creation.
            assertEquals(5, exceptions);
            assertEquals(0, successes);
            assertEquals(0, accessor.leakedHandleChannels(), "Should not leak file handles");
            assertEquals(5, accessor.handleOpens.get());
            assertEquals(5, accessor.handleCloses.get());
            assertEquals(5, accessor.auxOpens.get());
            assertEquals(0, accessor.auxCloses.get());
            for (Channel c : accessor.allChannels) {
                assertFalse(c.isOpen());
            }
        }
    }

    private static class CountingAccessor implements SftpFileSystemAccessor {

        final AtomicInteger handleOpens = new AtomicInteger();
        final AtomicInteger handleCloses = new AtomicInteger();
        final AtomicInteger auxOpens = new AtomicInteger();
        final AtomicInteger auxCloses = new AtomicInteger();

        final CopyOnWriteArrayList<Channel> allChannels = new CopyOnWriteArrayList<>();

        CountingAccessor() {
            super();
        }

        @Override
        public SeekableByteChannel openFile(
                SftpSubsystemProxy subsystem, FileHandle fileHandle, Path file, String handle,
                Set<? extends OpenOption> options, FileAttribute<?>... attrs) throws IOException {
            SeekableByteChannel channel = SftpFileSystemAccessor.super.openFile(subsystem, fileHandle, file, handle, options,
                    attrs);
            if (fileHandle != null) {
                handleOpens.incrementAndGet();
            } else {
                auxOpens.incrementAndGet();
            }
            allChannels.add(channel);
            return channel;
        }

        @Override
        public void closeFile(
                SftpSubsystemProxy subsystem, FileHandle fileHandle, Path file, String handle, Channel channel,
                Set<? extends OpenOption> options) throws IOException {
            SftpFileSystemAccessor.super.closeFile(subsystem, fileHandle, file, handle, channel, options);
            if (fileHandle != null) {
                handleCloses.incrementAndGet();
            } else {
                auxCloses.incrementAndGet();
            }
        }

        int leakedHandleChannels() {
            return handleOpens.get() - handleCloses.get();
        }

        void reset() {
            handleOpens.set(0);
            handleCloses.set(0);
            auxOpens.set(0);
            auxCloses.set(0);
            allChannels.clear();
        }

    }
}
