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

import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.channels.AsynchronousFileChannel;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.AccessDeniedException;
import java.nio.file.AccessMode;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.CopyOption;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileStore;
import java.nio.file.FileSystem;
import java.nio.file.FileSystemAlreadyExistsException;
import java.nio.file.FileSystemException;
import java.nio.file.FileSystemLoopException;
import java.nio.file.FileSystemNotFoundException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.NotDirectoryException;
import java.nio.file.NotLinkException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.ProviderMismatchException;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.FileAttributeView;
import java.nio.file.spi.FileSystemProvider;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ExecutorService;

import org.apache.sshd.common.util.io.IoUtils;
import org.apache.sshd.common.util.io.functors.IOFunction;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * File system provider which provides a rooted file system. The file system only gives access to files under the root
 * directory.
 *
 * @author <a href="mailto:dev@mina.apache.org">Apache MINA SSHD Project</a>
 */
public class RootedFileSystemProvider extends FileSystemProvider {

    private static final int MAX_LINK_DEPTH = 20;

    protected final Logger log;

    private final Map<Path, RootedFileSystem> fileSystems = new HashMap<>();

    public RootedFileSystemProvider() {
        log = LoggerFactory.getLogger(getClass());
    }

    @Override
    public String getScheme() {
        return "root";
    }

    @Override
    public FileSystem newFileSystem(URI uri, Map<String, ?> env) throws IOException {
        return newFileSystem(uri, uriToPath(uri), env);
    }

    @Override
    public FileSystem getFileSystem(URI uri) {
        return getFileSystem(uriToPath(uri));
    }

    @Override
    public FileSystem newFileSystem(Path path, Map<String, ?> env) throws IOException {
        return newFileSystem(path, path, env);
    }

    protected FileSystem newFileSystem(Object src, Path path, Map<String, ?> env) throws IOException {
        Path root = IoUtils.ensureDirectory(path, IoUtils.getLinkOptions(true)).toRealPath();
        RootedFileSystem rootedFs = null;
        synchronized (fileSystems) {
            if (!this.fileSystems.containsKey(root)) {
                rootedFs = new RootedFileSystem(this, path, env);
                this.fileSystems.put(root, rootedFs);
            }
        }

        // do all the throwing outside the synchronized block to minimize its lock time
        if (rootedFs == null) {
            throw new FileSystemAlreadyExistsException("newFileSystem(" + src + ") already mapped " + root);
        }

        if (log.isTraceEnabled()) {
            log.trace("newFileSystem({}): {}", src, rootedFs);
        }

        return rootedFs;
    }

    protected Path uriToPath(URI uri) {
        String scheme = uri.getScheme();
        String expected = getScheme();
        if ((scheme == null) || (!scheme.equalsIgnoreCase(expected))) {
            throw new IllegalArgumentException("URI scheme (" + scheme + ") is not '" + expected + "'");
        }

        String root = uri.getRawSchemeSpecificPart();
        int i = root.indexOf("!/");
        if (i != -1) {
            root = root.substring(0, i);
        }

        try {
            return Paths.get(new URI(root)).toAbsolutePath();
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException(root + ": " + e.getMessage(), e);
        }
    }

    @Override
    public Path getPath(URI uri) {
        String str = uri.getSchemeSpecificPart();
        int i = str.indexOf("!/");
        if (i == -1) {
            throw new IllegalArgumentException("URI: " + uri + " does not contain path info - e.g., root:file://foo/bar!/");
        }

        FileSystem fs = getFileSystem(uri);
        String subPath = str.substring(i + 1);
        Path p = fs.getPath(subPath);
        if (log.isTraceEnabled()) {
            log.trace("getPath({}): {}", uri, p);
        }
        return p;
    }

    @Override
    public InputStream newInputStream(Path path, OpenOption... options) throws IOException {
        return open(path, Arrays.stream(options).allMatch(o -> LinkOption.NOFOLLOW_LINKS != o),
                p -> provider(p).newInputStream(p, options));
    }

    @Override
    public OutputStream newOutputStream(Path path, OpenOption... options) throws IOException {
        return open(path, Arrays.stream(options).allMatch(o -> LinkOption.NOFOLLOW_LINKS != o),
                p -> provider(p).newOutputStream(p, options));
    }

    @Override
    public FileChannel newFileChannel(Path path, Set<? extends OpenOption> options, FileAttribute<?>... attrs)
            throws IOException {
        return open(path, !options.contains(LinkOption.NOFOLLOW_LINKS), p -> provider(p).newFileChannel(p, options, attrs));
    }

    @Override
    public AsynchronousFileChannel newAsynchronousFileChannel(
            Path path, Set<? extends OpenOption> options, ExecutorService executor, FileAttribute<?>... attrs)
            throws IOException {
        return open(path, !options.contains(LinkOption.NOFOLLOW_LINKS),
                p -> provider(p).newAsynchronousFileChannel(p, options, executor, attrs));
    }

    @Override
    public SeekableByteChannel newByteChannel(Path path, Set<? extends OpenOption> options, FileAttribute<?>... attrs)
            throws IOException {
        return open(path, !options.contains(LinkOption.NOFOLLOW_LINKS), p -> provider(p).newByteChannel(p, options, attrs));
    }

    private <T> T open(Path path, boolean followLinks, IOFunction<Path, T> opener) throws IOException {
        try {
            Path r = resolveLocalPath(Helpers.rooted(path), followLinks, false);
            return opener.apply(r);
        } catch (IOException ex) {
            throw translateIoException(ex, path);
        } catch (ChrootException e) {
            throw new NoSuchFileException(path.toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }
    }

    @Override
    public DirectoryStream<Path> newDirectoryStream(Path dir, DirectoryStream.Filter<? super Path> filter) throws IOException {
        Path r;
        try {
            r = unroot(dir);
        } catch (ChrootException e) {
            throw new NoSuchFileException(dir.toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }
        FileSystemProvider p = provider(r);
        try {
            RootedFileSystem rfs = ((RootedPath) dir).getFileSystem();
            return root(rfs, p.newDirectoryStream(r, new RootedDirectoryStream.Filter(filter, rfs)));
        } catch (IOException ex) {
            throw translateIoException(ex, dir);
        }
    }

    protected DirectoryStream<Path> root(RootedFileSystem rfs, DirectoryStream<Path> ds) {
        return new RootedDirectoryStream(rfs, ds);
    }

    @Override
    public void createDirectory(Path dir, FileAttribute<?>... attrs) throws IOException {
        RootedPath d = Helpers.sanitizeTrailing(Helpers.rooted(dir).toAbsolutePath());
        Path r;
        try {
            r = append(unroot(d.getParent()), d.getFileName());
        } catch (ChrootException e) {
            throw new NoSuchFileException(d.toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }
        FileSystemProvider p = provider(r);
        try {
            p.createDirectory(r, attrs);
        } catch (IOException ex) {
            throw translateIoException(ex, dir);
        }
    }

    @Override
    public void createSymbolicLink(Path link, Path target, FileAttribute<?>... attrs) throws IOException {
        RootedPath lnk = Helpers.sanitizeTrailing(Helpers.rooted(link).toAbsolutePath());
        RootedPath dest = Helpers.rooted(target);
        if (lnk.getFileSystem() != dest.getFileSystem()) {
            throw new ProviderMismatchException("Paths from different file systems");
        }
        Path l;
        try {
            l = append(unroot(lnk.getParent()), lnk.getFileName());
        } catch (ChrootException e) {
            throw new NoSuchFileException(lnk.getParent().toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }

        Path t;
        try {
            if (dest.isAbsolute()) {
                t = Helpers.unrootPossiblyNonexisting(dest);
            } else {
                t = Helpers.unrootRelative(lnk.getParent(), dest);
            }
        } catch (ChrootException e) {
            throw new NoSuchFileException(dest.toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }

        FileSystemProvider p = provider(l);
        try {
            p.createSymbolicLink(l, t, attrs);

            if (log.isDebugEnabled()) {
                log.debug("createSymbolicLink({} => {}", l, t);
            }
        } catch (IOException ex) {
            throw translateIoException(ex, link);
        }
    }

    @Override
    public void createLink(Path link, Path existing) throws IOException {
        RootedPath lnk = Helpers.sanitizeTrailing(Helpers.rooted(link).toAbsolutePath());
        RootedPath dest = Helpers.rooted(existing).toAbsolutePath();
        if (lnk.getFileSystem() != dest.getFileSystem()) {
            throw new ProviderMismatchException("Paths from different file systems");
        }

        Path l;
        try {
            l = append(unroot(lnk.getParent()), lnk.getFileName());
        } catch (ChrootException e) {
            throw new NoSuchFileException(lnk.getParent().toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }
        Path t;
        try {
            t = unroot(existing, LinkOption.NOFOLLOW_LINKS);
        } catch (ChrootException e) {
            throw new NoSuchFileException(existing.toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }

        try {
            provider(l).createLink(l, t);
            if (log.isDebugEnabled()) {
                log.debug("createLink({} => {}", l, t);
            }
        } catch (IOException ex) {
            throw translateIoException(ex, link);
        }
    }

    @Override
    public void delete(Path path) throws IOException {
        Path r;
        try {
            r = unroot(path, LinkOption.NOFOLLOW_LINKS);
        } catch (ChrootException e) {
            throw new NoSuchFileException(path.toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }
        if (r.equals(((RootedPath) path).getFileSystem().getCanonicalRoot())) {
            throw new AccessDeniedException(path.toString(), null, "deleting the root is not allowed");
        }
        if (log.isTraceEnabled()) {
            log.trace("delete({}): {}", path, r);
        }
        FileSystemProvider p = provider(r);
        try {
            p.delete(r);
        } catch (IOException ex) {
            throw translateIoException(ex, path);
        }
    }

    @Override
    public boolean deleteIfExists(Path path) throws IOException {
        Path r;
        try {
            r = unroot(path, LinkOption.NOFOLLOW_LINKS);
        } catch (ChrootException | InvalidPathException e) {
            // Ignore -- the file just doesn't exist for us, even if the path is invalid or it would be outside of root.
            return false;
        }
        if (r.equals(((RootedPath) path).getFileSystem().getCanonicalRoot())) {
            throw new AccessDeniedException(path.toString(), null, "deleting the root is not allowed");
        }
        if (log.isTraceEnabled()) {
            log.trace("deleteIfExists({}): {}", path, r);
        }
        FileSystemProvider p = provider(r);
        try {
            return p.deleteIfExists(r);
        } catch (IOException ex) {
            throw translateIoException(ex, path);
        }
    }

    @Override
    public Path readSymbolicLink(Path link) throws IOException {
        Path r;
        try {
            r = unroot(link, LinkOption.NOFOLLOW_LINKS);
        } catch (ChrootException e) {
            throw new NoSuchFileException(link.toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }
        Path t;
        FileSystemProvider p = provider(r);
        try {
            t = p.readSymbolicLink(r);
        } catch (IOException ex) {
            throw translateIoException(ex, link);
        }
        try {
            Path target = root((RootedFileSystem) link.getFileSystem(), t);
            if (log.isTraceEnabled()) {
                log.trace("readSymbolicLink({})[{}]: {}[{}]", link, r, target, t);
            }
            return target;
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }
    }

    @Override
    public void copy(Path source, Path target, CopyOption... options) throws IOException {
        // If the source refers to a symbolic link, it depends on the options whether the link or its target is copied.
        // If the target is a symbolic link, it is always overwritten if REPLACE_EXISTING is specified. (NOFOLLOW_LINKS
        // has an effect only on the source.) You can't copy the root.
        RootedPath src = Helpers.rooted(source);
        RootedPath dest = Helpers.rooted(target);
        if (src.getFileSystem() != dest.getFileSystem()) {
            throw new ProviderMismatchException("Paths from different file systems");
        }
        if (src.getNameCount() == 0) {
            throw new AccessDeniedException("Cannot copy the root directory");
        }
        if (dest.getNameCount() == 0) {
            throw new AccessDeniedException("Target path is empty");
        }
        Path s;
        Path t;
        boolean noLinks = Arrays.stream(options).anyMatch(o -> LinkOption.NOFOLLOW_LINKS == o);
        try {
            if (noLinks) {
                s = unroot(src, LinkOption.NOFOLLOW_LINKS);
            } else {
                s = unroot(src);
            }
        } catch (ChrootException e) {
            throw new NoSuchFileException(src.toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }
        dest = dest.toAbsolutePath();
        try {
            t = append(unroot(dest.getParent()), dest.getFileName());
        } catch (ChrootException e) {
            throw new NoSuchFileException(dest.getParent().toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }

        if (log.isTraceEnabled()) {
            log.trace("copy({})[{}]: {}[{}]", source, s, target, t);
        }
        FileSystemProvider p = provider(s);
        try {
            p.copy(s, t, options);
        } catch (IOException ex) {
            throw translateIoException(ex, source);
        }
    }

    @Override
    public void move(Path source, Path target, CopyOption... options) throws IOException {
        // If source refers to a symbolic link the link itself is moved. If the target is a symbolic link, the link is
        // replaced if REPLACE_EXISTING is specified. You can't move the root itself.
        RootedPath src = Helpers.rooted(source);
        RootedPath dest = Helpers.rooted(target);
        if (src.getFileSystem() != dest.getFileSystem()) {
            throw new ProviderMismatchException("Paths from different file systems");
        }
        if (src.getNameCount() == 0) {
            throw new AccessDeniedException("Cannot move the root directory");
        }
        if (dest.getNameCount() == 0) {
            throw new AccessDeniedException("Target path is empty");
        }
        src = src.toAbsolutePath();
        dest = dest.toAbsolutePath();
        Path s;
        Path t;
        try {
            s = append(unroot(src.getParent()), src.getFileName());
        } catch (ChrootException e) {
            throw new NoSuchFileException(src.toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }
        try {
            t = append(unroot(dest.getParent()), dest.getFileName());
        } catch (ChrootException e) {
            throw new NoSuchFileException(dest.getParent().toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }

        if (log.isTraceEnabled()) {
            log.trace("move({})[{}]: {}[{}]", source, s, target, t);
        }
        FileSystemProvider p = provider(s);
        try {
            p.move(s, t, options);
        } catch (IOException ex) {
            throw translateIoException(ex, source);
        }
    }

    private Path append(Path baseParent, RootedPath filename) {
        // Cannot use baseParent.resolve(): if the base file system is a Windows filesystem and the filename would be a
        // valid absolute or directory-relative or drive-relative Windows path, we might end up with a path anywhere.
        // Also, we might run into troubles if filename contained the separator used in the base filesystem.
        RootedFileSystem rootFs = filename.getFileSystem();
        String rootSep = rootFs.getSeparator();
        String baseSep = baseParent.getFileSystem().getSeparator();
        String fn = filename.toString();
        if (!rootSep.equals(baseSep)) {
            Helpers.checkNames(baseSep, fn);
        }
        try {
            if (baseParent.equals(rootFs.getCanonicalRoot())) {
                if (".".equals(fn)) {
                    return baseParent;
                } else if ("..".equals(fn)) {
                    throw new ChrootException(fn);
                }
            }
            return baseParent.getFileSystem().getPath(baseParent.toString(), fn);
        } catch (InvalidPathException e) {
            throw new InvalidPathException(fn, "Not a valid base component");
        } catch (IOException e) {
            log.error("append({}, {}): cannot get root for {}", baseParent, fn, rootFs, e);
            throw new IllegalStateException("Cannot get root");
        }
    }

    @Override
    public boolean isSameFile(Path path, Path path2) throws IOException {
        try {
            return Files.isSameFile(unroot(path), unroot(path2));
        } catch (IOException ex) {
            throw translateIoException(ex, path);
        } catch (ChrootException e) {
            throw new NoSuchFileException(path.toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }
    }

    @Override
    public boolean isHidden(Path path) throws IOException {
        try {
            return Files.isHidden(unroot(path));
        } catch (IOException ex) {
            throw translateIoException(ex, path);
        } catch (ChrootException e) {
            throw new NoSuchFileException(path.toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }
    }

    @Override
    public FileStore getFileStore(Path path) throws IOException {
        try {
            return Files.getFileStore(unroot(path));
        } catch (IOException ex) {
            throw translateIoException(ex, path);
        } catch (ChrootException e) {
            throw new NoSuchFileException(path.toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }
    }

    protected RootedFileSystem getFileSystem(Path path) throws FileSystemNotFoundException {
        Path real = unroot(path);
        Path rootInstance = null;
        RootedFileSystem fsInstance = null;
        synchronized (fileSystems) {
            // Cannot use forEach because the referenced variable are not effectively final
            for (Map.Entry<Path, RootedFileSystem> fse : fileSystems.entrySet()) {
                Path root = fse.getKey();
                RootedFileSystem fs = fse.getValue();
                if (real.equals(root)) {
                    return fs; // we were lucky to have the root
                }

                if (!real.startsWith(root)) {
                    continue;
                }

                // if already have a candidate prefer the longer match since both are prefixes of the real path
                if ((rootInstance == null) || (rootInstance.getNameCount() < root.getNameCount())) {
                    rootInstance = root;
                    fsInstance = fs;
                }
            }
        }

        if (fsInstance == null) {
            throw new FileSystemNotFoundException(path.toString());
        }

        if (log.isTraceEnabled()) {
            log.trace("getFileSystem({}): {}", path, fsInstance);
        }

        return fsInstance;
    }

    @Override
    public void checkAccess(Path path, AccessMode... modes) throws IOException {
        try {
            Path r = unroot(path);
            FileSystemProvider p = provider(r);
            p.checkAccess(r, modes);
        } catch (IOException ex) {
            throw translateIoException(ex, path);
        } catch (ChrootException e) {
            throw new NoSuchFileException(path.toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }
    }

    @Override
    public <V extends FileAttributeView> V getFileAttributeView(Path path, Class<V> type, LinkOption... options) {
        try {
            return Files.getFileAttributeView(unroot(path, options), type, options);
        } catch (ChrootException e) {
            return null;
        }
    }

    @Override
    public <A extends BasicFileAttributes> A readAttributes(Path path, Class<A> type, LinkOption... options)
            throws IOException {
        try {
            Path r = unroot(path, options);
            if (log.isTraceEnabled()) {
                log.trace("readAttributes({})[{}] type={}", path, r, type.getSimpleName());
            }
            FileSystemProvider p = provider(r);
            return p.readAttributes(r, type, options);
        } catch (IOException ex) {
            throw translateIoException(ex, path);
        } catch (ChrootException e) {
            throw new NoSuchFileException(path.toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }
    }

    @Override
    public Map<String, Object> readAttributes(Path path, String attributes, LinkOption... options) throws IOException {
        try {
            Path r = unroot(path, options);
            FileSystemProvider p = provider(r);
            Map<String, Object> attrs = p.readAttributes(r, attributes, options);
            if (log.isTraceEnabled()) {
                log.trace("readAttributes({})[{}] {}: {}", path, r, attributes, attrs);
            }
            return attrs;
        } catch (IOException ex) {
            throw translateIoException(ex, path);
        } catch (ChrootException e) {
            throw new NoSuchFileException(path.toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }
    }

    @Override
    public void setAttribute(Path path, String attribute, Object value, LinkOption... options) throws IOException {
        try {
            Path r = unroot(path, options);
            if (log.isTraceEnabled()) {
                log.trace("setAttribute({})[{}] {}={}", path, r, attribute, value);
            }
            // Shall setting attributes on the root be allowed?
            FileSystemProvider p = provider(r);
            p.setAttribute(r, attribute, value, options);
        } catch (IOException ex) {
            throw translateIoException(ex, path);
        } catch (ChrootException e) {
            throw new NoSuchFileException(path.toString());
        } catch (InvalidPathException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        }
    }

    protected FileSystemProvider provider(Path path) {
        return path.getFileSystem().provider();
    }

    // TODO: return type should be RootedPath
    protected Path root(RootedFileSystem rfs, Path nat) {
        if (rfs.getRootFileSystem() != nat.getFileSystem()) {
            // Don't reveal the base path in the exception message.
            throw new ProviderMismatchException("base path not from base filesystem");
        }
        if (nat.isAbsolute()) {
            // Check root first. It's possible that the canonical root is a prefix of the root (for instance, if root is
            // a symlink pointing up one directory), but the inverse is not possible.
            String[] names = Helpers.stripPrefix(nat, rfs.getRoot());
            if (names == null) {
                try {
                    names = Helpers.stripPrefix(nat, rfs.getCanonicalRoot());
                } catch (IOException e) {
                    log.error("root({},{}) cannot get canonical root", rfs, nat, e);
                    names = null;
                }
            }
            if (names == null) {
                throw new InvalidPathException("", "Not under the root");
            }
            String rootedSep = rfs.getSeparator();
            if (names.length == 0) {
                return rfs.getPath(rootedSep);
            }
            if (!rootedSep.equals(nat.getFileSystem().getSeparator())) {
                Helpers.checkNames(rootedSep, names);
            }
            return rfs.getPath(rootedSep, names);
        }
        // nat is a relative path
        String[] names = Helpers.names(nat);
        String rootedSep = rfs.getSeparator();
        if (!rootedSep.equals(nat.getFileSystem().getSeparator())) {
            Helpers.checkNames(rootedSep, names);
        }
        return rfs.getPath("", names);
    }

    /**
     * @param  path                      The original (rooted) {@link Path}
     * @return                           The actual <U>absolute <B>local</B></U> {@link Path} represented by the rooted
     *                                   one
     * @see                              #resolveLocalPath(RootedPath)
     * @throws IllegalArgumentException  if {@code null} path argument
     * @throws ProviderMismatchException if not a {@link RootedPath}
     */
    protected Path unroot(Path path) {
        return resolveLocalPath(Helpers.rooted(path));
    }

    /**
     * @param  path                      The original (rooted) {@link Path}
     * @param  options                   Whether to follow links
     * @return                           The actual <U>absolute <B>local</B></U> {@link Path} represented by the rooted
     *                                   one
     * @see                              #resolveLocalPath(RootedPath)
     * @throws IllegalArgumentException  if {@code null} path argument
     * @throws ProviderMismatchException if not a {@link RootedPath}
     */
    protected Path unroot(Path path, LinkOption... options) {
        return resolveLocalPath(Helpers.rooted(path), IoUtils.followLinks(options) || path.getNameCount() == 0, true);
    }

    /**
     * @param  path                 The original {@link RootedPath} - never {@code null}
     * @return                      The actual <U>absolute <B>local</B></U> {@link Path} represented by the rooted one
     * @throws InvalidPathException If the resolved path is not a proper sub-path of the rooted file system
     */
    protected Path resolveLocalPath(RootedPath path) {
        return resolveLocalPath(path, true, true);
    }

    /**
     * @param  path                 The original {@link RootedPath} - never {@code null}
     * @param  followLinks          Whether links are to be followed
     * @param  lastMustExist        Whether the last component of the {@code path} is required to exist
     * @return                      The actual <U>absolute <B>local</B></U> {@link Path} represented by the rooted one
     * @throws InvalidPathException If the resolved path is not a proper sub-path of the rooted file system
     */
    protected Path resolveLocalPath(RootedPath path, boolean followLinks, boolean lastMustExist) {
        Objects.requireNonNull(path, "No rooted path to resolve");
        RootedPath toResolve = path.toAbsolutePath();
        RootedFileSystem rfs = path.getFileSystem();
        FileSystem baseFs = rfs.getRootFileSystem();
        String baseSep = baseFs.getSeparator();
        String rootedSep = rfs.getSeparator();
        // RootedFileSystemProviderTest.breakOutOfChroot[1-6] operate on the assumption that .. at the root returns the
        // root. This would be typical Linux behavior, but (a) it's not guaranteed and (b) it's inconsistent with the
        // implementation of BasePath.getParent(). What now? We can simply strip any leading . and .. components.
        // However, we may get back to the root via symlinks anyway, and if those are then followed by .. we might still
        // end up going beyond the root. Symlinks starting with a sequence of .. can go beyond the root in the base file
        // system in any case. We'd catch this at the very latest on access and report a ChrootException, but it would
        // again be inconsistent.
        //
        // For now, and to keep some similarity of unchanged behavior, strip those leading . and .. components. But this
        // design should perhaps be revisited at some point.
        String[] names = Helpers.stripLeadingDots(Helpers.names(toResolve));
        if (!rootedSep.equals(baseSep)) {
            Helpers.checkNames(baseSep, names);
        }
        Path baseRoot;
        try {
            baseRoot = rfs.getCanonicalRoot();
        } catch (IOException | SecurityException e) {
            log.error("resolveLocalPath({}): cannot get root", path, e);
            throw new IllegalStateException("Cannot get root");
        }

        if (names.length == 0) {
            return baseRoot;
        }
        if (names.length == 1) {
            if (".".equals(names[0])) {
                return baseRoot;
            } else if ("..".equals(names[0])) {
                throw new ChrootException(path.toString());
            }
        }
        // getPath does normalize the names and throws if a name contains an invalid character
        Path resolved;
        try {
            resolved = baseFs.getPath(baseRoot.toString(), names);
        } catch (InvalidPathException e) {
            throw new InvalidPathException(path.toString(), "Cannot create base path");
        }
        // Here we can be sure that all names are simple filenames, and they're valid, so they can't be Windows UNC
        // paths or drive-relative paths if the underlying real file system is a Windows file system.
        return baseResolve(resolved, baseRoot, path, names, followLinks, lastMustExist, 0);
    }

    // TODO: resolve the tail recursion into a loop
    @SuppressWarnings("checkstyle:NestedIfDepth") // We have 4, only 3 allowed... get off my back!
    private Path baseResolve(
            Path basePath, Path baseRoot, Path original, String[] names, boolean followLinks,
            boolean lastMustExist, int depth) {
        if (depth > MAX_LINK_DEPTH) {
            InvalidPathException ex = new InvalidPathException(original.toString(), "Link depth > 20, abandoning.");
            ex.initCause(new FileSystemLoopException(original.toString()));
            throw ex;
        }
        boolean inRoot = false;
        Path resolved = basePath;
        try {
            boolean doParent = true;
            String last = names[names.length - 1];
            if (followLinks) {
                try {
                    resolved = resolved.toRealPath();
                    inRoot = resolved.startsWith(baseRoot);
                    doParent = false;
                } catch (NoSuchFileException e) {
                    if (lastMustExist || ".".equals(last) || "..".equals(last)) {
                        throw e;
                    }
                }
            }
            if (doParent) {
                resolved = resolved.getParent().toRealPath();
                inRoot = resolved.startsWith(baseRoot);
                if (inRoot) {
                    if (".".equals(last)) {
                        // Nothing to do, resolved is the result if it is a directory. Otherwise it's an invalid path.
                        if (Files.isDirectory(resolved)) {
                            return resolved;
                        }
                        throw new InvalidPathException(original.toString(), "Parent of . is not a directory");
                    } else if ("..".equals(last)) {
                        if (resolved.equals(baseRoot)) {
                            inRoot = false;
                        } else if (Files.isDirectory(resolved)) {
                            resolved = resolved.getParent();
                            inRoot = resolved.startsWith(baseRoot);
                        } else {
                            throw new InvalidPathException(original.toString(), "Parent of .. is not a directory");
                        }
                    } else {
                        resolved = resolved.resolve(last);
                    }
                    if (inRoot && followLinks && Files.isSymbolicLink(resolved)) {
                        // The above toRealPath() could have failed because the link target didn't exist. If the link
                        // points to a path, but only the last component didn't exist, then we should still resolve it!
                        Path baseLinkPath = Files.readSymbolicLink(resolved);
                        String[] baseNames = Helpers.names(baseLinkPath);
                        if (baseNames.length == 0) {
                            // It links to a root in the base system: assume there is no parent. So if the original
                            // toRealPath() couldn't work with this, it's pointless to try again.
                            inRoot = false;
                        } else {
                            if (!baseLinkPath.isAbsolute()) {
                                // Resolve the link target against the directory containing the link.
                                baseLinkPath = resolved.getParent().resolve(baseLinkPath);
                            }
                            return baseResolve(baseLinkPath, baseRoot, original, baseNames, followLinks, false, depth + 1);
                        }
                    }
                }
            }
        } catch (IOException | SecurityException e) {
            // Intentionally do not propagate; the exception might reveal details about the base filesystem that we
            // don't want to share.
        }
        if (!inRoot) {
            throw new ChrootException(original.toString());
        }
        return resolved;
    }

    private IOException translateIoException(IOException ex, Path rootedPath) {
        // cast is safe as path was unrooted earlier.
        RootedPath rootedPathCasted = (RootedPath) rootedPath;
        Path root = rootedPathCasted.getFileSystem().getRoot();

        if (ex instanceof FileSystemException) {
            String file = fixExceptionFileName(root, rootedPath, ((FileSystemException) ex).getFile());
            String otherFile = fixExceptionFileName(root, rootedPath, ((FileSystemException) ex).getOtherFile());
            String reason = ((FileSystemException) ex).getReason();
            if (NoSuchFileException.class.equals(ex.getClass())) {
                return new NoSuchFileException(file, otherFile, reason);
            } else if (FileSystemLoopException.class.equals(ex.getClass())) {
                return new FileSystemLoopException(file);
            } else if (NotDirectoryException.class.equals(ex.getClass())) {
                return new NotDirectoryException(file);
            } else if (DirectoryNotEmptyException.class.equals(ex.getClass())) {
                return new DirectoryNotEmptyException(file);
            } else if (NotLinkException.class.equals(ex.getClass())) {
                return new NotLinkException(file);
            } else if (AtomicMoveNotSupportedException.class.equals(ex.getClass())) {
                return new AtomicMoveNotSupportedException(file, otherFile, reason);
            } else if (FileAlreadyExistsException.class.equals(ex.getClass())) {
                return new FileAlreadyExistsException(file, otherFile, reason);
            } else if (AccessDeniedException.class.equals(ex.getClass())) {
                return new AccessDeniedException(file, otherFile, reason);
            }
            return new FileSystemException(file, otherFile, reason);
        } else if (ex.getClass().equals(FileNotFoundException.class)) {
            return new FileNotFoundException(ex.getLocalizedMessage().replace(root.toString(), ""));
        }
        // not sure how to translate, so leave as is. Hopefully does not leak data
        return ex;
    }

    private String fixExceptionFileName(Path root, Path rootedPath, String fileName) {
        if (fileName == null) {
            return null;
        }

        Path toFix = root.getFileSystem().getPath(fileName);
        if (toFix.getNameCount() == root.getNameCount()) {
            // return the root
            return rootedPath.getFileSystem().getSeparator();
        }

        StringBuilder ret = new StringBuilder();
        for (int partNum = root.getNameCount(); partNum < toFix.getNameCount(); partNum++) {
            ret.append(rootedPath.getFileSystem().getSeparator());
            ret.append(toFix.getName(partNum++));
        }
        return ret.toString();
    }

    protected static class ChrootException extends IllegalArgumentException {

        private static final long serialVersionUID = 1L;

        ChrootException(String path) {
            super(path);
        }
    }

    static final class Helpers {

        private Helpers() {
            // Not to be instantiated
        }

        public static String[] names(Path p) {
            String[] result = new String[p.getNameCount()];
            for (int i = 0; i < result.length; i++) {
                result[i] = p.getName(i).toString();
            }
            return result;
        }

        public static void checkNames(String separator, String... names) {
            if (Arrays.stream(names).anyMatch(n -> n.contains(separator))) {
                throw new InvalidPathException(names.toString(), "Components must not contain " + separator);
            }
        }

        public static RootedPath rooted(Path path) {
            if (path instanceof RootedPath) {
                return (RootedPath) path;
            }
            Objects.requireNonNull(path, "Expected a non-null RootedPath");
            throw new ProviderMismatchException("rooted(" + path + ") is not a RootedPath but a " + path.getClass().getName());
        }

        public static RootedPath sanitizeTrailing(RootedPath path) throws FileSystemException {
            // Remove trailing . or ..
            while (path.getNameCount() > 0) {
                String last = path.getFileName().toString();
                if (last.equals(".")) {
                    // Well, it could be /foo/bar/non_existing/.
                    path = path.getParent();
                } else if (last.equals("..")) {
                    // /foo/bar/non_existing/.. would be /foo/bar and exist anyway.
                    // /foo/bar/non_existing/still_non_existing/.. would be /foo/bar/non_existing, but we simply forbid
                    // this.
                    throw new AccessDeniedException(path.toString(), null, "File name must contain trailing ..");
                } else {
                    break;
                }
            }
            if (path.getNameCount() == 0) {
                throw new FileAlreadyExistsException(path.toString());
            }
            return path;
        }

        public static String[] stripLeadingDots(String[] names) {
            for (int i = 0; i < names.length; i++) {
                if (".".equals(names[i]) || "..".equals(names[i])) {
                    continue;
                }
                return Arrays.copyOfRange(names, i, names.length);
            }
            return new String[0];
        }

        public static String[] stripPrefix(Path path, Path prefix) {
            if (!path.startsWith(prefix)) {
                return null;
            }
            int n = path.getNameCount();
            int m = prefix.getNameCount();
            String[] result = new String[n - m];
            for (int i = m; i < n; i++) {
                result[i - m] = path.getName(i).toString();
            }
            return result;
        }

        public static Path unrootPossiblyNonexisting(RootedPath path) {
            RootedFileSystem rootFs = path.getFileSystem();
            FileSystem baseFs = rootFs.getRootFileSystem();
            String baseSep = baseFs.getSeparator();
            String rootSep = rootFs.getSeparator();
            String names[] = names(path);
            if (!(rootSep.equals(baseSep))) {
                Helpers.checkNames(baseSep, names);
            }
            Path baseRoot = rootFs.getRoot();
            Path fullPath;
            try {
                fullPath = baseFs.getPath(baseRoot.toString(), names);
            } catch (InvalidPathException e) {
                throw new InvalidPathException(path.toString(), "Components not valid for base filesystem");
            }
            return fullPath;
        }

        public static Path unrootRelative(RootedPath directory, RootedPath path) {
            RootedFileSystem rootFs = path.getFileSystem();
            Path baseRoot = rootFs.getRoot();
            Path fullPath = unrootPossiblyNonexisting(path);
            // Now we are sure that all components are valid for the base. So if we now create a base path from them, it
            // will be a relative path.
            String[] relative = stripPrefix(fullPath, baseRoot);
            if (relative == null || relative.length == 0) {
                throw new InvalidPathException(path.toString(), "Relative symlink path ended up empty in base filesystem");
            }
            // Note that the result may well go outside of root when the link is accessed. We have no way to prevent
            // this here; the link target needs not exist yet, and the link may get moved around, which may make it
            // point elsewhere.
            //
            // We do check on access via unroot: if the final canonical path is outside of the root, we do throw a
            // ChrootException. Note that *temporarily* leaving the root if an intermediary path component is such a
            // symlink that exits the root tree, but then comes back under the root via further path components, is
            // tolerated. We also have no real way to prevent that.
            FileSystem baseFs = rootFs.getRootFileSystem();
            return baseFs.getPath("", relative);
        }

    }
}
