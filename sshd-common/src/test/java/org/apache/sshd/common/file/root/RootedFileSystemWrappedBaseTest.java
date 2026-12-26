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
package org.apache.sshd.common.file.root;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.file.FileStore;
import java.nio.file.FileSystem;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.nio.file.WatchService;
import java.nio.file.attribute.UserPrincipalLookupService;
import java.nio.file.spi.FileSystemProvider;
import java.util.Collections;
import java.util.Set;

import org.apache.sshd.util.test.JUnitTestSupport;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Tests a {@link RootedFileSystem} on top of a file system for which {@link Path#getFileSystem()} returns a new but
 * equal object on each call. This is what happens on Android when NIO core library desugaring is used.
 *
 * @author <a href="mailto:dev@mina.apache.org">Apache MINA SSHD Project</a>
 */
@Tag("NoIoTestCase")
class RootedFileSystemWrappedBaseTest extends JUnitTestSupport {

    private final Path root = getTargetRelativeFile().toAbsolutePath();
    private final RootedFileSystemProvider provider = new RootedFileSystemProvider();
    private final RootedFileSystem rootedFs = new RootedFileSystem(provider, wrap(root), Collections.emptyMap());

    @Test
    void rootPath() {
        Path entry = wrap(root.resolve("file.txt"));
        assertNotSame(entry.getFileSystem(), entry.getFileSystem());
        assertEquals("/file.txt", provider.root(rootedFs, entry).toString());
    }

    @Test
    void directoryStreamFilter() throws IOException {
        RootedDirectoryStream.Filter filter = new RootedDirectoryStream.Filter(
                p -> "/file.txt".equals(p.toString()), rootedFs);
        assertTrue(filter.accept(wrap(root.resolve("file.txt"))));
        assertFalse(filter.accept(wrap(root.resolve("other.txt"))));
    }

    private static Path wrap(Path path) {
        return (Path) Proxy.newProxyInstance(RootedFileSystemWrappedBaseTest.class.getClassLoader(),
                new Class<?>[] { Path.class }, (proxy, method, args) -> {
                    if ("getFileSystem".equals(method.getName())) {
                        return new FileSystemWrapper(path.getFileSystem());
                    }
                    if ("startsWith".equals(method.getName()) && (args[0] instanceof Path)) {
                        // The argument is wrapped, too
                        return path.startsWith(args[0].toString());
                    }
                    try {
                        return method.invoke(path, args);
                    } catch (InvocationTargetException e) {
                        throw e.getCause();
                    }
                });
    }

    private static class FileSystemWrapper extends FileSystem {

        private final FileSystem delegate;

        FileSystemWrapper(FileSystem delegate) {
            this.delegate = delegate;
        }

        @Override
        public boolean equals(Object obj) {
            return (obj instanceof FileSystemWrapper) && delegate.equals(((FileSystemWrapper) obj).delegate);
        }

        @Override
        public int hashCode() {
            return delegate.hashCode();
        }

        @Override
        public FileSystemProvider provider() {
            return delegate.provider();
        }

        @Override
        public void close() throws IOException {
            delegate.close();
        }

        @Override
        public boolean isOpen() {
            return delegate.isOpen();
        }

        @Override
        public boolean isReadOnly() {
            return delegate.isReadOnly();
        }

        @Override
        public String getSeparator() {
            return delegate.getSeparator();
        }

        @Override
        public Iterable<Path> getRootDirectories() {
            return delegate.getRootDirectories();
        }

        @Override
        public Iterable<FileStore> getFileStores() {
            return delegate.getFileStores();
        }

        @Override
        public Set<String> supportedFileAttributeViews() {
            return delegate.supportedFileAttributeViews();
        }

        @Override
        public Path getPath(String first, String... more) {
            return delegate.getPath(first, more);
        }

        @Override
        public PathMatcher getPathMatcher(String syntaxAndPattern) {
            return delegate.getPathMatcher(syntaxAndPattern);
        }

        @Override
        public UserPrincipalLookupService getUserPrincipalLookupService() {
            return delegate.getUserPrincipalLookupService();
        }

        @Override
        public WatchService newWatchService() throws IOException {
            return delegate.newWatchService();
        }
    }
}
