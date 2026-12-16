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
package org.apache.sshd.git.pack;

import org.apache.sshd.server.session.ServerSession;
import org.eclipse.jgit.transport.ReceivePack;
import org.eclipse.jgit.transport.UploadPack;

/**
 * Interface specifying methods that can be used to configure JGit's pack objects.
 */
public interface GitPackConfiguration {

    GitPackConfiguration NOTHING = new GitPackConfiguration() {
    };

    /**
     * Configure a {@link ReceivePack} before it receives a push.
     * <p>
     * The pack passed in already has
     * {@link ReceivePack#setCheckReferencedObjectsAreReachable(boolean)} enabled, so a push
     * referencing objects that are neither in the received pack nor reachable in the
     * repository is rejected. Implementations may explicitly disable that check here if
     * they really want to accept such pushes.
     *
     * @param session The server session
     * @param pack    The receive pack to configure
     */
    default void configureReceivePack(ServerSession session, ReceivePack pack) {
        // Nothing by default
    }

    default void configureUploadPack(ServerSession session, UploadPack pack) {
        // Nothing by default
    }
}
