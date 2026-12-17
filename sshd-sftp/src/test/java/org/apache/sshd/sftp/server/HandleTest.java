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

import java.nio.channels.Channel;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.FileAttribute;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.sshd.common.util.buffer.Buffer;
import org.apache.sshd.common.util.buffer.BufferUtils;
import org.apache.sshd.common.util.buffer.ByteArrayBuffer;
import org.apache.sshd.sftp.common.SftpConstants;
import org.apache.sshd.sftp.common.SftpException;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("NoIoTestCase")
public class HandleTest {

    public HandleTest() {
        super();
    }

    private void roundtrip(long x) {
        byte[] buf = new byte[Integer.BYTES];
        BufferUtils.putUInt(x, buf);
        String s = new String(buf, StandardCharsets.ISO_8859_1);
        int h = s.hashCode();
        Buffer buffer = new ByteArrayBuffer();
        buffer.putString(s, StandardCharsets.ISO_8859_1);
        String t = buffer.getString(StandardCharsets.ISO_8859_1);
        assertEquals(h, t.hashCode(), "Hash for " + x + " different");
        assertEquals(s, t, "String for " + x + " different");
        byte[] b = t.getBytes(StandardCharsets.ISO_8859_1);
        long j = BufferUtils.getUInt(b);
        assertEquals(x, j, "Values different");
    }

    @Test
    void integerStringRoundtrip() {
        final int limit = 100_000;
        for (long i = 0; i <= limit; i++) {
            roundtrip(i);
        }
        for (long i = Integer.MAX_VALUE; i >= Integer.MAX_VALUE - limit; i--) {
            roundtrip(i);
        }
        roundtrip(0x01020304);
        roundtrip(0x77ccdd01);
    }

    @Test
    void concurrentLockAndUnlockOnFileHandle() throws Exception {
        FileChannel mockChannel = Mockito.mock(FileChannel.class);
        Mockito.when(mockChannel.size()).thenReturn(1_000_000L);

        SftpFileSystemAccessor accessor = new SftpFileSystemAccessor() {
            @Override
            public SeekableByteChannel openFile(
                    SftpSubsystemProxy subsystem, FileHandle fileHandle, Path file, String handle,
                    Set<? extends OpenOption> options, FileAttribute<?>... attrs) {
                return mockChannel;
            }

            @Override
            public FileLock tryLock(
                    SftpSubsystemProxy subsystem, FileHandle fileHandle, Path file, String handle,
                    Channel channel, long position, long size, boolean shared) {
                return new FileLock(mockChannel, position, size, shared) {
                    private volatile boolean valid = true;

                    @Override
                    public boolean isValid() {
                        return valid;
                    }

                    @Override
                    public void release() {
                        valid = false;
                    }
                };
            }

            @Override
            public void closeFile(
                    SftpSubsystemProxy subsystem, FileHandle fileHandle, Path file, String handle,
                    Channel channel, Set<? extends OpenOption> options) {
                // no-op
            }
        };

        SftpSubsystem subsystem = Mockito.mock(SftpSubsystem.class);
        Mockito.when(subsystem.getSftpEventListenerProxy()).thenReturn(new SftpEventListener() {
        });
        Mockito.when(subsystem.getFileSystemAccessor()).thenReturn(accessor);

        try (FileHandle fh = new FileHandle(
                subsystem, Paths.get("dummy.bin"), "h1",
                SftpConstants.SSH_FXF_READ, SftpConstants.ACE4_READ_DATA, Collections.emptyMap())) {
            int initialLocks = 200;
            for (int i = 0; i < initialLocks; i++) {
                fh.lock(i * 2L, 1L, SftpConstants.SSH_FXF_READ_LOCK);
            }

            CountDownLatch startLatch = new CountDownLatch(1);
            AtomicBoolean writerDone = new AtomicBoolean(false);
            AtomicReference<Throwable> failure = new AtomicReference<>();

            int addedLocks = 1000;
            Thread locker = new Thread(() -> {
                try {
                    startLatch.await();
                    for (int i = 0; i < addedLocks; i++) {
                        fh.lock((initialLocks + i) * 2L, 1L, SftpConstants.SSH_FXF_READ_LOCK);
                    }
                } catch (Throwable t) {
                    failure.compareAndSet(null, t);
                } finally {
                    writerDone.set(true);
                }
            }, "filehandle-locker");

            Thread unlocker = new Thread(() -> {
                try {
                    startLatch.await();
                    while (!writerDone.get() && failure.get() == null) {
                        try {
                            fh.unlock(999_999L, 1L);
                        } catch (SftpException expected) {
                            assertEquals(SftpConstants.SSH_FX_NO_MATCHING_BYTE_RANGE_LOCK, expected.getStatus());
                        }
                    }
                } catch (Throwable t) {
                    failure.compareAndSet(null, t);
                }
            }, "filehandle-unlocker");

            locker.start();
            unlocker.start();
            startLatch.countDown();

            locker.join(TimeUnit.SECONDS.toMillis(10));
            unlocker.join(TimeUnit.SECONDS.toMillis(10));
            assertTrue(!locker.isAlive() && !unlocker.isAlive(), "Worker threads did not complete in time");
            assertNull(failure.get(), () -> "Unexpected concurrent failure: " + failure.get());
        }
    }
}
