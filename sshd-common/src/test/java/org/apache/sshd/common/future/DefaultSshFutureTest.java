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
package org.apache.sshd.common.future;

import java.io.InterruptedIOException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.sshd.util.test.JUnitTestSupport;
import org.junit.jupiter.api.MethodOrderer.MethodName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.mockito.Mockito;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * @author <a href="mailto:dev@mina.apache.org">Apache MINA SSHD Project</a>
 */
@TestMethodOrder(MethodName.class)
@Tag("NoIoTestCase")
public class DefaultSshFutureTest extends JUnitTestSupport {
    public DefaultSshFutureTest() {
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
    @SuppressWarnings("rawtypes")
    void awaitUninterrupted() {
        DefaultSshFuture future = new DefaultSshFuture(getCurrentTestName(), null);
        Object expected = new Object();
        new Thread() {
            @Override
            public void run() {
                try {
                    Thread.sleep(TimeUnit.SECONDS.toMillis(2L));
                } catch (InterruptedException e) {
                    throw new RuntimeException(e);
                }
                future.setValue(expected);
            }
        }.start();

        future.awaitUninterruptibly();
        assertSame(expected, future.getValue(), "Mismatched signalled value");
    }

    @Test
    @SuppressWarnings("rawtypes")
    void awaitUninterruptiblyRestoresInterruptFlagOnTimeout() throws Exception {
        DefaultSshFuture future = new DefaultSshFuture(getCurrentTestName(), null);
        CountDownLatch started = new CountDownLatch(1);
        AtomicBoolean sawInterruptFlag = new AtomicBoolean();
        AtomicBoolean awaited = new AtomicBoolean(true);
        AtomicReference<Throwable> failure = new AtomicReference<>();

        Thread waiter = new Thread(() -> {
            try {
                started.countDown();
                awaited.set(future.awaitUninterruptibly(500L));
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
        assertFalse(awaited.get(), "Uncompleted future should time out");
        assertTrue(sawInterruptFlag.get(), "awaitUninterruptibly must restore the caller's interrupt flag on timeout");
    }

    @Test
    @SuppressWarnings("rawtypes")
    void awaitUninterruptiblyRestoresInterruptFlagOnCompletion() throws Exception {
        DefaultSshFuture future = new DefaultSshFuture(getCurrentTestName(), null);
        Object expected = new Object();
        CountDownLatch started = new CountDownLatch(1);
        AtomicBoolean sawInterruptFlag = new AtomicBoolean();
        AtomicBoolean awaited = new AtomicBoolean();
        AtomicReference<Throwable> failure = new AtomicReference<>();

        Thread waiter = new Thread(() -> {
            try {
                started.countDown();
                awaited.set(future.awaitUninterruptibly(5000L));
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
        future.setValue(expected);
        waiter.join(5000L);

        assertFalse(waiter.isAlive(), "Waiter thread did not finish");
        if (failure.get() != null) {
            throw new AssertionError("Unexpected failure in waiter", failure.get());
        }
        assertTrue(awaited.get(), "Completed future should return true");
        assertSame(expected, future.getValue(), "Mismatched signalled value");
        assertTrue(sawInterruptFlag.get(), "awaitUninterruptibly must restore the caller's interrupt flag on completion");
    }

    @Test
    @SuppressWarnings("rawtypes")
    void awaitInterruptibleThrowsAndDoesNotRestoreFlag() throws Exception {
        DefaultSshFuture future = new DefaultSshFuture(getCurrentTestName(), null);
        CountDownLatch started = new CountDownLatch(1);
        AtomicBoolean flagAfterException = new AtomicBoolean(true);
        AtomicReference<Throwable> failure = new AtomicReference<>();

        Thread waiter = new Thread(() -> {
            try {
                started.countDown();
                assertThrows(InterruptedIOException.class, () -> future.await(5000L));
                flagAfterException.set(Thread.interrupted());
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
        assertFalse(flagAfterException.get(), "Interruptible await should leave interrupt flag cleared after throwing");
    }

    @Test
    @SuppressWarnings("rawtypes")
    void awaitUninterruptiblyPreservesPreExistingInterruptFlag() {
        DefaultSshFuture future = new DefaultSshFuture(getCurrentTestName(), null);
        Thread.currentThread().interrupt();
        try {
            assertFalse(future.awaitUninterruptibly(100L), "Uncompleted future should still time out");
            assertTrue(Thread.interrupted(), "Pre-existing interrupt flag must be preserved");
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    @SuppressWarnings({ "rawtypes", "unchecked" })
    void awaitUninterruptiblyRestoresInterruptFlagAfterCancelOnTimeoutListener() throws Exception {
        DefaultSshFuture future = new DefaultSshFuture(getCurrentTestName(), null) {
            @Override
            protected CancelFuture createCancellation() {
                return new DefaultCancelFuture(getId());
            }
        };
        AtomicBoolean listenerCalled = new AtomicBoolean();
        AtomicBoolean listenerSawInterrupted = new AtomicBoolean(true);
        future.addListener(f -> {
            listenerCalled.set(true);
            listenerSawInterrupted.set(Thread.currentThread().isInterrupted());
        });

        CountDownLatch started = new CountDownLatch(1);
        AtomicBoolean sawInterruptFlag = new AtomicBoolean();
        AtomicBoolean awaited = new AtomicBoolean(true);
        AtomicReference<Throwable> failure = new AtomicReference<>();

        Thread waiter = new Thread(() -> {
            try {
                started.countDown();
                awaited.set(future.awaitUninterruptibly(500L, CancelOption.CANCEL_ON_TIMEOUT));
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
        assertFalse(awaited.get(), "Timed-out future should return false");
        assertTrue(listenerCalled.get(), "CANCEL_ON_TIMEOUT listener should be notified");
        assertFalse(listenerSawInterrupted.get(), "Listener should run before interrupt flag is restored");
        assertTrue(sawInterruptFlag.get(), "Caller interrupt flag must be restored after listener notification");
    }

    @Test
    @SuppressWarnings({ "rawtypes", "unchecked" })
    void notifyMultipleListeners() {
        DefaultSshFuture future = new DefaultSshFuture(getCurrentTestName(), null);
        AtomicInteger listenerCount = new AtomicInteger(0);
        Object expected = new Object();
        SshFutureListener listener = f -> {
            assertSame(future, f, "Mismatched future instance");
            assertSame(expected, future.getValue(), "Mismatched value object");
            listenerCount.incrementAndGet();
        };

        int numListeners = Byte.SIZE;
        for (int index = 0; index < numListeners; index++) {
            future.addListener(listener);
        }

        future.setValue(expected);
        assertEquals(numListeners, listenerCount.get(), "Mismatched listeners invocation count");
    }

    @Test
    @SuppressWarnings({ "rawtypes", "unchecked" })
    void listenerInvokedDirectlyAfterResultSet() {
        DefaultSshFuture future = new DefaultSshFuture(getCurrentTestName(), null);
        AtomicInteger listenerCount = new AtomicInteger(0);
        Object expected = new Object();
        SshFutureListener listener = f -> {
            assertSame(future, f, "Mismatched future instance");
            assertSame(expected, future.getValue(), "Mismatched value object");
            listenerCount.incrementAndGet();
        };
        future.setValue(expected);

        future.addListener(listener);
        assertEquals(0, future.getNumRegisteredListeners(), "Mismatched number of registered listeners");
        assertEquals(1, listenerCount.get(), "Listener not invoked");
    }

    @Test
    @SuppressWarnings({ "rawtypes", "unchecked" })
    void addAndRemoveRegisteredListenersBeforeResultSet() {
        DefaultSshFuture future = new DefaultSshFuture(getCurrentTestName(), null);
        SshFutureListener listener = Mockito.mock(SshFutureListener.class);
        for (int index = 1; index <= Byte.SIZE; index++) {
            future.addListener(listener);
            assertEquals(index, future.getNumRegisteredListeners(), "Mismatched number of added listeners");
        }

        for (int index = future.getNumRegisteredListeners() - 1; index >= 0; index--) {
            future.removeListener(listener);
            assertEquals(index, future.getNumRegisteredListeners(), "Mismatched number of remaining listeners");
        }
    }

    @Test
    @SuppressWarnings({ "rawtypes", "unchecked" })
    void listenerNotRemovedIfResultSet() {
        DefaultSshFuture future = new DefaultSshFuture(getCurrentTestName(), null);
        AtomicInteger listenerCount = new AtomicInteger(0);
        Object expected = new Object();
        SshFutureListener listener = f -> {
            assertSame(future, f, "Mismatched future instance");
            assertSame(expected, future.getValue(), "Mismatched value object");
            listenerCount.incrementAndGet();
        };
        future.addListener(listener);
        future.setValue(expected);
        assertEquals(1, future.getNumRegisteredListeners(), "Mismatched number of registered listeners");
        assertEquals(1, listenerCount.get(), "Listener not invoked");

        future.removeListener(listener);
        assertEquals(1, future.getNumRegisteredListeners(), "Mismatched number of remaining listeners");
    }
}
