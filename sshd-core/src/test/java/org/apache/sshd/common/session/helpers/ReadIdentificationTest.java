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
package org.apache.sshd.common.session.helpers;

import java.io.StreamCorruptedException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import org.apache.sshd.client.ClientFactoryManager;
import org.apache.sshd.client.session.ClientSessionImpl;
import org.apache.sshd.common.AttributeRepository;
import org.apache.sshd.common.Service;
import org.apache.sshd.common.ServiceFactory;
import org.apache.sshd.common.auth.AbstractUserAuthServiceFactory;
import org.apache.sshd.common.io.IoSession;
import org.apache.sshd.common.random.JceRandomFactory;
import org.apache.sshd.common.session.Session;
import org.apache.sshd.common.util.buffer.ByteArrayBuffer;
import org.apache.sshd.core.CoreModuleProperties;
import org.apache.sshd.server.ServerFactoryManager;
import org.apache.sshd.server.session.ServerSessionImpl;
import org.apache.sshd.util.test.JUnitTestSupport;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

/**
 * Test reading an identification according to RFC 4253, section 4.2.
 */
@Tag("NoIoTestCase")
class ReadIdentificationTest extends JUnitTestSupport {

    private static final int MAX_SIZE = 2048;

    private AbstractSession srv;

    private AbstractSession client;

    @BeforeEach
    void mockSession() throws Exception {
        ServerFactoryManager manager = Mockito.mock(ServerFactoryManager.class);
        Mockito.when(manager.getRandomFactory()).then(x -> JceRandomFactory.INSTANCE);
        srv = new ServerSessionImpl(manager, Mockito.mock(IoSession.class));
        ClientFactoryManager clientManager = Mockito.mock(ClientFactoryManager.class);
        Mockito.when(clientManager.getRandomFactory()).then(x -> JceRandomFactory.INSTANCE);
        ServiceFactory mockFactory = Mockito.mock(ServiceFactory.class);
        Service mockService = Mockito.mock(Service.class);
        Mockito.when(mockFactory.create(Mockito.any(Session.class))).thenReturn(mockService);
        Mockito.when(mockFactory.getName()).thenReturn(AbstractUserAuthServiceFactory.DEFAULT_NAME);
        List<ServiceFactory> factories = Collections.singletonList(mockFactory);
        Mockito.when(clientManager.getServiceFactories()).then(x -> factories);
        IoSession ioSession = Mockito.mock(IoSession.class);
        AttributeRepository attributes = Mockito.mock(AttributeRepository.class);
        Mockito.when(ioSession.getAttribute(AttributeRepository.class)).thenReturn(attributes);
        client = new ClientSessionImpl(clientManager, ioSession);
        CoreModuleProperties.MAX_IDENTIFICATION_SIZE.set(client, MAX_SIZE);
    }

    @Test
    void validId() throws Exception {
        String id = "SSH-2.0-Foo Bar";
        ByteArrayBuffer buffer = new ByteArrayBuffer((id + "\r\n").getBytes(StandardCharsets.US_ASCII));
        List<String> lines = client.doReadIdentification(buffer, false);
        assertNotNull(lines);
        assertEquals(1, lines.size());
        assertEquals(id, lines.get(0));
        buffer.rpos(0);
        lines = srv.doReadIdentification(buffer, true);
        assertNotNull(lines);
        assertEquals(1, lines.size());
        assertEquals(id, lines.get(0));
    }

    @Test
    void serverAcceptsNoPreamble() throws Exception {
        String bogus = "Foo\r\nSSH-2.0-Foo\r\n";
        ByteArrayBuffer buffer = new ByteArrayBuffer(bogus.getBytes(StandardCharsets.US_ASCII));
        assertThrows(Exception.class, () -> srv.doReadIdentification(buffer, true));
    }

    @Test
    void clientAcceptsPreamble() throws Exception {
        String bogus = "Foo\r\nSSH-2.0-Foo\r\n";
        ByteArrayBuffer buffer = new ByteArrayBuffer(bogus.getBytes(StandardCharsets.US_ASCII));
        List<String> lines = client.doReadIdentification(buffer, false);
        assertNotNull(lines);
        assertEquals(2, lines.size());
        assertEquals("Foo", lines.get(0));
        assertEquals("SSH-2.0-Foo", lines.get(1));
    }

    @Test
    void acceptsUTF8Comment() throws Exception {
        String id = "SSH-2.0-Foo äöü";
        ByteArrayBuffer buffer = new ByteArrayBuffer((id + "\r\n").getBytes(StandardCharsets.UTF_8));
        List<String> lines = client.doReadIdentification(buffer, false);
        assertNotNull(lines);
        assertEquals(1, lines.size());
        assertEquals(id, lines.get(0));
        buffer.rpos(0);
        lines = srv.doReadIdentification(buffer, true);
        assertNotNull(lines);
        assertEquals(1, lines.size());
        assertEquals(id, lines.get(0));
    }

    @Test
    void limitIs255Chars() throws Exception {
        // Chars, not bytes!
        StringBuilder b = new StringBuilder("SSH-2.0-Foo ");
        while (b.length() < 253) {
            b.append('ä');
        }
        String id = b.toString();
        assertEquals(253, id.length());
        byte[] data = (id + "\r\n").getBytes(StandardCharsets.UTF_8);
        assertTrue(data.length > 255);
        ByteArrayBuffer buffer = new ByteArrayBuffer(data);
        List<String> lines = client.doReadIdentification(buffer, false);
        assertNotNull(lines);
        assertEquals(1, lines.size());
        assertEquals(id, lines.get(0));
        buffer.rpos(0);
        lines = srv.doReadIdentification(buffer, true);
        assertNotNull(lines);
        assertEquals(1, lines.size());
        assertEquals(id, lines.get(0));
    }

    @Test
    void failsOnMoreThan255Characters() throws Exception {
        StringBuilder bogus = new StringBuilder("SSH-2.0-Foo ");
        while (bogus.length() < 254) {
            bogus.append('a');
        }
        bogus.append("\r\n");
        String id = bogus.toString();
        assertEquals(256, id.length());
        ByteArrayBuffer buffer = new ByteArrayBuffer(id.getBytes(StandardCharsets.UTF_8));
        assertThrows(StreamCorruptedException.class, () -> client.doReadIdentification(buffer, false));
        buffer.rpos(0);
        assertThrows(StreamCorruptedException.class, () -> srv.doReadIdentification(buffer, true));
    }

    @Test
    void failsOnNul() throws Exception {
        String bogus = "SSH-2.0-Foo a\u0000b\r\n";
        ByteArrayBuffer buffer = new ByteArrayBuffer(bogus.getBytes(StandardCharsets.UTF_8));
        assertThrows(StreamCorruptedException.class, () -> client.doReadIdentification(buffer, false));
        buffer.rpos(0);
        assertThrows(StreamCorruptedException.class, () -> srv.doReadIdentification(buffer, true));
    }

    @Test
    void nulInPreambleAccepted() throws Exception {
        String id = "F\u0000o\r\nSSH-2.0-Foo ab\r\n";
        ByteArrayBuffer buffer = new ByteArrayBuffer(id.getBytes(StandardCharsets.UTF_8));
        List<String> lines = client.doReadIdentification(buffer, false);
        assertNotNull(lines);
        assertEquals(2, lines.size());
        assertEquals("F\u0000o", lines.get(0));
        assertEquals("SSH-2.0-Foo ab", lines.get(1));
    }

    @Test
    void longLineInPreambleAccepted() throws Exception {
        StringBuilder b = new StringBuilder();
        while (b.length() < 300) {
            b.append("0123456789");
        }
        b.append("\r\nSSH-2.0-Foo ab\r\n");
        ByteArrayBuffer buffer = new ByteArrayBuffer(b.toString().getBytes(StandardCharsets.UTF_8));
        List<String> lines = client.doReadIdentification(buffer, false);
        assertNotNull(lines);
        assertEquals(2, lines.size());
        assertEquals(300, lines.get(0).length());
        assertEquals("SSH-2.0-Foo ab", lines.get(1));
    }

    @Test
    void allCRs() throws Exception {
        byte[] data = new byte[MAX_SIZE + 1];
        Arrays.fill(data, (byte) '\r');
        ByteArrayBuffer buffer = new ByteArrayBuffer(data);
        assertThrows(StreamCorruptedException.class, () -> client.doReadIdentification(buffer, false));
        buffer.rpos(0);
        assertThrows(Exception.class, () -> srv.doReadIdentification(buffer, true));
    }

    @Test
    void longPreamble() throws Exception {
        ByteArrayBuffer buffer = new ByteArrayBuffer();
        while (buffer.available() <= MAX_SIZE) {
            buffer.putRawBytes("This is a test line\r\n".getBytes(StandardCharsets.US_ASCII));
        }
        assertThrows(StreamCorruptedException.class, () -> client.doReadIdentification(buffer, false));
        buffer.rpos(0);
        assertThrows(Exception.class, () -> srv.doReadIdentification(buffer, true));
    }

}
