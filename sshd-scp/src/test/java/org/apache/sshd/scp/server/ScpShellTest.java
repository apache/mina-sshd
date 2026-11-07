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
package org.apache.sshd.scp.server;

import java.io.OutputStream;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;

import org.apache.sshd.client.channel.ChannelShell;
import org.apache.sshd.client.channel.ClientChannelEvent;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.core.CoreModuleProperties;
import org.apache.sshd.scp.ScpModuleProperties;
import org.apache.sshd.scp.client.AbstractScpTestSupport;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer.MethodName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

/**
 * Test for SCP support.
 *
 * @author <a href="mailto:dev@mina.apache.org">Apache MINA SSHD Project</a>
 */
@TestMethodOrder(MethodName.class)
public class ScpShellTest extends AbstractScpTestSupport {
    public ScpShellTest() {
        super();
    }

    @BeforeAll
    static void setupClientAndServer() throws Exception {
        setupClientAndServer(ScpShellTest.class);
        CoreModuleProperties.CLIENT_IDENTIFICATION.set(client, "WinSCP_6.3.6");
        ScpModuleProperties.SHELL_MAX_COMMAND_LENGTH.set(sshd, ScpModuleProperties.SHELL_MIN_COMMAND_LENGTH);
    }

    @Test
    void scpCommandLength() throws Exception {
        try (ClientSession session = createAuthenticatedClientSession(); ChannelShell shell = session.createShellChannel()) {
            shell.open().verify(OPEN_TIMEOUT);
            OutputStream out = shell.getInvertedIn();
            out.write(longCommand());
            out.flush();
            Collection<ClientChannelEvent> evts = shell.waitFor(Collections.singleton(ClientChannelEvent.EXIT_STATUS),
                    AUTH_TIMEOUT);
            assertTrue(evts.contains(ClientChannelEvent.EXIT_STATUS));
            Integer status = shell.getExitStatus();
            assertNotNull(status);
            assertNotEquals(0, status);
        }
    }

    private byte[] longCommand() {
        byte[] result = new byte[ScpModuleProperties.SHELL_MIN_COMMAND_LENGTH + 20];
        Arrays.fill(result, (byte) 'A');
        result[0] = (byte) 'e';
        result[1] = (byte) 'c';
        result[2] = (byte) 'h';
        result[3] = (byte) 'o';
        result[4] = (byte) ' ';
        result[result.length - 1] = (byte) '\n';
        return result;
    }

}
