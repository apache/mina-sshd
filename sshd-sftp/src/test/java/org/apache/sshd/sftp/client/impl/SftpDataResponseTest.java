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
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collections;
import java.util.NavigableMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.sshd.client.channel.ClientChannel;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.SshException;
import org.apache.sshd.common.util.buffer.Buffer;
import org.apache.sshd.common.util.buffer.ByteArrayBuffer;
import org.apache.sshd.sftp.client.SftpClient;
import org.apache.sshd.sftp.client.SftpErrorDataHandler;
import org.apache.sshd.sftp.client.SftpMessage;
import org.apache.sshd.sftp.common.SftpConstants;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Unit tests for {@link AbstractSftpClient#checkDataResponse} and {@link SftpInputStreamAsync#fillData}.
 */
@Tag("NoIoTestCase")
public class SftpDataResponseTest {

    private static class StubSftpClient extends AbstractSftpClient {
        private final int version;
        private final ClientChannel channel;
        private final ClientSession session;

        StubSftpClient(int version) {
            super(SftpErrorDataHandler.EMPTY);
            this.version = version;
            this.channel = Mockito.mock(ClientChannel.class);
            this.session = Mockito.mock(ClientSession.class);
        }

        @Override
        public int getVersion() {
            return version;
        }

        @Override
        public ClientSession getClientSession() {
            return session;
        }

        @Override
        public ClientChannel getClientChannel() {
            return channel;
        }

        @Override
        public String getName() {
            return SftpConstants.SFTP_SUBSYSTEM_NAME;
        }

        @Override
        public Charset getNameDecodingCharset() {
            return StandardCharsets.UTF_8;
        }

        @Override
        public void setNameDecodingCharset(Charset cs) {
            // no-op
        }

        @Override
        public NavigableMap<String, byte[]> getServerExtensions() {
            return Collections.emptyNavigableMap();
        }

        @Override
        public boolean isClosing() {
            return false;
        }

        @Override
        public boolean isOpen() {
            return true;
        }

        @Override
        public void close() {
            // no-op
        }

        @Override
        public int send(int cmd, Buffer buffer) {
            throw new UnsupportedOperationException();
        }

        @Override
        public SftpMessage write(int cmd, Buffer buffer) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Buffer receive(int id) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Buffer receive(int id, long timeout) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Buffer receive(int id, Duration timeout) {
            throw new UnsupportedOperationException();
        }

        @Override
        public SftpResponse response(int cmd, int id) {
            throw new UnsupportedOperationException();
        }
    }

    private static SftpResponse buildDataResponse(int id, byte[] data, Boolean eofFlag) throws IOException {
        Buffer payload = new ByteArrayBuffer();
        payload.putInt(0); // length placeholder
        payload.putByte((byte) SftpConstants.SSH_FXP_DATA);
        payload.putInt(id);
        payload.putBytes(data);
        if (eofFlag != null) {
            payload.putBoolean(eofFlag.booleanValue());
        }
        int totalLen = payload.wpos() - Integer.BYTES;
        byte[] raw = payload.getCompactData();
        raw[0] = (byte) ((totalLen >>> 24) & 0xFF);
        raw[1] = (byte) ((totalLen >>> 16) & 0xFF);
        raw[2] = (byte) ((totalLen >>> 8) & 0xFF);
        raw[3] = (byte) (totalLen & 0xFF);
        return SftpResponse.parse(SftpConstants.SSH_FXP_READ, new ByteArrayBuffer(raw));
    }

    private static SftpResponse buildStatusResponse(int id, int statusCode) throws IOException {
        Buffer payload = new ByteArrayBuffer();
        payload.putInt(0); // length placeholder
        payload.putByte((byte) SftpConstants.SSH_FXP_STATUS);
        payload.putInt(id);
        payload.putInt(statusCode);
        payload.putString("status");
        payload.putString("en");
        int totalLen = payload.wpos() - Integer.BYTES;
        byte[] raw = payload.getCompactData();
        raw[0] = (byte) ((totalLen >>> 24) & 0xFF);
        raw[1] = (byte) ((totalLen >>> 16) & 0xFF);
        raw[2] = (byte) ((totalLen >>> 8) & 0xFF);
        raw[3] = (byte) (totalLen & 0xFF);
        return SftpResponse.parse(SftpConstants.SSH_FXP_READ, new ByteArrayBuffer(raw));
    }

    @Test
    void checkDataResponseRejectsZeroByteDataWithoutEof() throws Exception {
        StubSftpClient v3Client = new StubSftpClient(SftpConstants.SFTP_V3);
        SftpAckData ack = new SftpAckData(1, 0L, 1024);
        SftpResponse v3ZeroData = buildDataResponse(1, new byte[0], null);
        assertThrows(SshException.class,
                () -> v3Client.checkDataResponse(ack, v3ZeroData, new AtomicReference<>()),
                "SFTP v3 0-byte SSH_FXP_DATA for non-zero read must fail");

        StubSftpClient v6Client = new StubSftpClient(SftpConstants.SFTP_V6);
        SftpResponse v6ZeroDataNoEof = buildDataResponse(2, new byte[0], Boolean.FALSE);
        assertThrows(SshException.class,
                () -> v6Client.checkDataResponse(new SftpAckData(2, 0L, 1024), v6ZeroDataNoEof, new AtomicReference<>()),
                "SFTP v6 0-byte SSH_FXP_DATA with eof=false for non-zero read must fail");
    }

    @Test
    void checkDataResponseAllowsSftpV6ZeroByteDataWithEof() throws Exception {
        StubSftpClient v6Client = new StubSftpClient(SftpConstants.SFTP_V6);
        AtomicReference<Boolean> eof = new AtomicReference<>();
        SftpResponse v6ZeroDataEof = buildDataResponse(3, new byte[0], Boolean.TRUE);
        Buffer buf = v6Client.checkDataResponse(new SftpAckData(3, 0L, 1024), v6ZeroDataEof, eof);
        assertNotNull(buf, "Expected non-null buffer for SFTP v6 EOF data packet");
        assertEquals(0, buf.available(), "Expected empty buffer");
        assertTrue(Boolean.TRUE.equals(eof.get()), "Expected EOF indicator to be true");
    }

    @Test
    void checkDataResponseRejectsStatusOkOnRead() throws Exception {
        StubSftpClient v3Client = new StubSftpClient(SftpConstants.SFTP_V3);
        SftpAckData ack = new SftpAckData(4, 0L, 1024);
        SftpResponse statusOk = buildStatusResponse(4, SftpConstants.SSH_FX_OK);
        assertThrows(SshException.class,
                () -> v3Client.checkDataResponse(ack, statusOk, new AtomicReference<>()),
                "SSH_FX_OK response to SSH_FXP_READ must fail");
    }

    @Test
    void asyncInputStreamFillDataRejectsZeroByteReadWithoutEof() throws Exception {
        AtomicInteger readCalls = new AtomicInteger();
        StubSftpClient client = new StubSftpClient(SftpConstants.SFTP_V3) {
            @Override
            public SftpResponse response(int cmd, int id) {
                try {
                    return buildDataResponse(id, "tail".getBytes(StandardCharsets.UTF_8), null);
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
            }

            @Override
            public int read(
                    Handle handle, long fileOffset, byte[] dst, int dstOffset, int len,
                    AtomicReference<Boolean> eofSignalled) {
                if (readCalls.incrementAndGet() > 10) {
                    fail("Infinite loop in SftpInputStreamAsync.fillData on 0-byte read without EOF");
                }
                return 0;
            }
        };

        SftpClient.CloseableHandle handle = Mockito.mock(SftpClient.CloseableHandle.class);
        Mockito.when(handle.isOpen()).thenReturn(true);
        Mockito.when(handle.getIdentifier()).thenReturn(new byte[] { 1, 2, 3, 4 });

        SftpInputStreamAsync stream = new SftpInputStreamAsync(client, 1024, 0L, 2048L, "/dummy", handle, false);
        // Enqueue an ack at offset 16 (> clientOffset 0) so fillData() enters the synchronous gap-filling loop
        stream.pendingReads.add(new SftpAckData(5, 16L, 1024));
        assertThrows(SshException.class, stream::fillData,
                "fillData should fail instead of spinning on 0-byte read without EOF");
        assertEquals(1, readCalls.get(), "Expected fillData to abort on the first 0-byte read without EOF");
    }
}
