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

package org.apache.sshd.client;

import java.util.EnumSet;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.sshd.client.channel.AbstractClientChannel;
import org.apache.sshd.client.channel.ClientChannelEvent;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.client.session.ClientSession.ClientSessionEvent;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.util.test.BaseTestSupport;
import org.apache.sshd.util.test.CoreTestSupportUtils;
import org.junit.jupiter.api.MethodOrderer.MethodName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies that {@link AbstractClientChannel#waitFor} and {@link ClientSession#waitFor} restore the caller's interrupt
 * flag when interrupted while waiting.
 */
@TestMethodOrder(MethodName.class)
public class WaitForInterruptTest extends BaseTestSupport {

    public WaitForInterruptTest() {
        super();
    }

    private static void awaitState(Thread thread, Thread.State expectedState, boolean requireNotInterrupted)
            throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5L);
        while (System.nanoTime() < deadline) {
            if (thread.getState() == expectedState && (!requireNotInterrupted || !thread.isInterrupted())) {
                return;
            }
            Thread.yield();
        }
        throw new AssertionError(
                "Timed out waiting for thread state " + expectedState + " (actual=" + thread.getState()
                                 + ", interrupted=" + thread.isInterrupted() + ")");
    }

    @Test
    void clientChannelWaitForRestoresInterruptFlagOnTimeout() throws Exception {
        try (AbstractClientChannel channel = new AbstractClientChannel("test") {
            @Override
            protected void doOpen() {
                // no-op
            }
        }) {
            CountDownLatch started = new CountDownLatch(1);
            AtomicBoolean sawInterruptFlag = new AtomicBoolean();
            AtomicReference<Set<ClientChannelEvent>> result = new AtomicReference<>();
            AtomicReference<Throwable> failure = new AtomicReference<>();

            Thread waiter = new Thread(() -> {
                try {
                    started.countDown();
                    result.set(channel.waitFor(EnumSet.of(ClientChannelEvent.CLOSED), 500L));
                    sawInterruptFlag.set(Thread.interrupted());
                } catch (Throwable t) {
                    failure.set(t);
                }
            });
            waiter.setDaemon(true);
            waiter.start();
            assertTrue(started.await(5L, TimeUnit.SECONDS), "Waiter did not start");
            awaitState(waiter, Thread.State.TIMED_WAITING, false);
            waiter.interrupt();
            waiter.join(5000L);

            assertFalse(waiter.isAlive(), "Waiter thread did not finish");
            if (failure.get() != null) {
                throw new AssertionError("Unexpected failure in waiter", failure.get());
            }
            assertTrue(result.get().contains(ClientChannelEvent.TIMEOUT), "Expected TIMEOUT event");
            assertTrue(sawInterruptFlag.get(), "AbstractClientChannel.waitFor must restore interrupt flag");
        }
    }

    @Test
    void clientChannelWaitForRestoresInterruptFlagOnEvent() throws Exception {
        try (AbstractClientChannel channel = new AbstractClientChannel("test") {
            @Override
            protected void doOpen() {
                // no-op
            }
        }) {
            CountDownLatch started = new CountDownLatch(1);
            AtomicBoolean sawInterruptFlag = new AtomicBoolean();
            AtomicReference<Set<ClientChannelEvent>> result = new AtomicReference<>();
            AtomicReference<Throwable> failure = new AtomicReference<>();

            Thread waiter = new Thread(() -> {
                try {
                    started.countDown();
                    result.set(channel.waitFor(EnumSet.of(ClientChannelEvent.CLOSED), 5000L));
                    sawInterruptFlag.set(Thread.interrupted());
                } catch (Throwable t) {
                    failure.set(t);
                }
            });
            waiter.setDaemon(true);
            waiter.start();
            assertTrue(started.await(5L, TimeUnit.SECONDS), "Waiter did not start");
            awaitState(waiter, Thread.State.TIMED_WAITING, false);
            waiter.interrupt();
            awaitState(waiter, Thread.State.TIMED_WAITING, true);
            channel.close(true);
            waiter.join(5000L);

            assertFalse(waiter.isAlive(), "Waiter thread did not finish");
            if (failure.get() != null) {
                throw new AssertionError("Unexpected failure in waiter", failure.get());
            }
            assertTrue(result.get().contains(ClientChannelEvent.CLOSED), "Expected CLOSED event");
            assertTrue(sawInterruptFlag.get(), "AbstractClientChannel.waitFor must restore interrupt flag");
        }
    }

    @Test
    void clientSessionWaitForRestoresInterruptFlagOnTimeout() throws Exception {
        try (SshServer sshd = CoreTestSupportUtils.setupTestServer(WaitForInterruptTest.class);
             SshClient client = CoreTestSupportUtils.setupTestClient(WaitForInterruptTest.class)) {
            sshd.start();
            client.start();

            try (ClientSession session = client.connect(getCurrentTestName(), TEST_LOCALHOST, sshd.getPort())
                    .verify(CONNECT_TIMEOUT).getSession()) {
                session.addPasswordIdentity(getCurrentTestName());
                session.auth().verify(AUTH_TIMEOUT);

                CountDownLatch started = new CountDownLatch(1);
                AtomicBoolean sawInterruptFlag = new AtomicBoolean();
                AtomicReference<Set<ClientSessionEvent>> result = new AtomicReference<>();
                AtomicReference<Throwable> failure = new AtomicReference<>();

                Thread waiter = new Thread(() -> {
                    try {
                        started.countDown();
                        result.set(session.waitFor(EnumSet.of(ClientSessionEvent.CLOSED), 500L));
                        sawInterruptFlag.set(Thread.interrupted());
                    } catch (Throwable t) {
                        failure.set(t);
                    }
                });
                waiter.setDaemon(true);
                waiter.start();
                assertTrue(started.await(5L, TimeUnit.SECONDS), "Waiter did not start");
                awaitState(waiter, Thread.State.TIMED_WAITING, false);
                waiter.interrupt();
                waiter.join(5000L);

                assertFalse(waiter.isAlive(), "Waiter thread did not finish");
                if (failure.get() != null) {
                    throw new AssertionError("Unexpected failure in waiter", failure.get());
                }
                assertTrue(result.get().contains(ClientSessionEvent.TIMEOUT), "Expected TIMEOUT event");
                assertTrue(sawInterruptFlag.get(), "ClientSession.waitFor must restore interrupt flag on timeout");
            } finally {
                client.stop();
                sshd.stop(true);
            }
        }
    }

    @Test
    void clientSessionWaitForRestoresInterruptFlagOnEvent() throws Exception {
        try (SshServer sshd = CoreTestSupportUtils.setupTestServer(WaitForInterruptTest.class);
             SshClient client = CoreTestSupportUtils.setupTestClient(WaitForInterruptTest.class)) {
            sshd.start();
            client.start();

            try (ClientSession session = client.connect(getCurrentTestName(), TEST_LOCALHOST, sshd.getPort())
                    .verify(CONNECT_TIMEOUT).getSession()) {
                session.addPasswordIdentity(getCurrentTestName());
                session.auth().verify(AUTH_TIMEOUT);

                CountDownLatch started = new CountDownLatch(1);
                AtomicBoolean sawInterruptFlag = new AtomicBoolean();
                AtomicReference<Set<ClientSessionEvent>> result = new AtomicReference<>();
                AtomicReference<Throwable> failure = new AtomicReference<>();

                Thread waiter = new Thread(() -> {
                    try {
                        started.countDown();
                        result.set(session.waitFor(EnumSet.of(ClientSessionEvent.CLOSED), 5000L));
                        sawInterruptFlag.set(Thread.interrupted());
                    } catch (Throwable t) {
                        failure.set(t);
                    }
                });
                waiter.setDaemon(true);
                waiter.start();
                assertTrue(started.await(5L, TimeUnit.SECONDS), "Waiter did not start");
                awaitState(waiter, Thread.State.TIMED_WAITING, false);
                waiter.interrupt();
                awaitState(waiter, Thread.State.TIMED_WAITING, true);
                session.close(true);
                waiter.join(5000L);

                assertFalse(waiter.isAlive(), "Waiter thread did not finish");
                if (failure.get() != null) {
                    throw new AssertionError("Unexpected failure in waiter", failure.get());
                }
                assertTrue(result.get().contains(ClientSessionEvent.CLOSED), "Expected CLOSED event");
                assertTrue(sawInterruptFlag.get(), "ClientSession.waitFor must restore interrupt flag on event");
            } finally {
                client.stop();
                sshd.stop(true);
            }
        }
    }
}
