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
package org.apache.sshd.common.io.nio2;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.channels.AsynchronousChannelGroup;
import java.nio.channels.AsynchronousServerSocketChannel;
import java.nio.channels.AsynchronousSocketChannel;
import java.nio.channels.CompletionHandler;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;

import org.apache.sshd.util.test.BaseTestSupport;
import org.junit.jupiter.api.MethodOrderer.MethodName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

import static org.junit.jupiter.api.Assertions.assertThrows;

@TestMethodOrder(MethodName.class)
public class Nio2ServiceFactoryTest extends BaseTestSupport {
    public Nio2ServiceFactoryTest() {
        super();
    }

    // see GH-409
    @Test
    void ioEventAfterExecutorShutdown() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(2);
        CompletableFuture<Void> executed = new CompletableFuture<>();
        ExecutorService executor = new Nio2ServiceFactory.ChannelGroupExecutor(pool) {
            @Override
            public void execute(Runnable command) {
                try {
                    super.execute(command);
                    executed.complete(null);
                } catch (RuntimeException e) {
                    executed.completeExceptionally(e);
                    throw e;
                }
            }
        };
        AsynchronousChannelGroup group = AsynchronousChannelGroup.withThreadPool(executor);
        try (AsynchronousServerSocketChannel server = AsynchronousServerSocketChannel.open(group)) {
            server.bind(new InetSocketAddress(InetAddress.getByName(TEST_LOCALHOST), 0));
            Future<AsynchronousSocketChannel> accepted = server.accept();
            int port = ((InetSocketAddress) server.getLocalAddress()).getPort();
            try (Socket client = new Socket(TEST_LOCALHOST, port);
                 AsynchronousSocketChannel channel = accepted.get(10, TimeUnit.SECONDS)) {
                channel.read(ByteBuffer.allocate(1), null, new CompletionHandler<Integer, Void>() {
                    @Override
                    public void completed(Integer result, Void attachment) {
                        // Nothing to do
                    }

                    @Override
                    public void failed(Throwable exc, Void attachment) {
                        // Nothing to do
                    }
                });
                // Simulate the group having shut down the executor while an I/O event is still in flight
                executor.shutdown();
                client.getOutputStream().write(1);
                executed.get(10, TimeUnit.SECONDS);
            }
        } finally {
            group.shutdownNow();
            pool.shutdownNow();
        }
    }

    @Test
    void rejectionBeforeShutdownIsPropagated() {
        ExecutorService pool = Executors.newSingleThreadExecutor();
        pool.shutdownNow();
        ExecutorService executor = new Nio2ServiceFactory.ChannelGroupExecutor(pool);
        assertThrows(RejectedExecutionException.class, () -> executor.execute(() -> {
        }));
    }
}
