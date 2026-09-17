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

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.List;

import org.apache.sshd.common.file.util.BasePath;
import org.apache.sshd.common.util.io.IoUtils;

/**
 * @author <a href="mailto:dev@mina.apache.org">Apache MINA SSHD Project</a>
 */
public class RootedPath extends BasePath<RootedPath, RootedFileSystem> {

    // TODO: this constructor should not be public. The factory method is RootedFileSystem.getPath().
    // Creating a path this way should not be allowed for client code!
    public RootedPath(RootedFileSystem fileSystem, String root, List<String> names) {
        super(fileSystem, root, names);
    }

    @Override
    public File toFile() {
        // This a kind of escape hatch. We cannot guard anything once the path has been converted to a File, if that
        // File object is based on the underlying platform file system.
        //
        // This conversion is usually allowed whether the file exists or not. Apache MINA SSHD uses this only to
        // get or set POSIX-like file permissions on a Windows system, but if the path actually would leave the rooted
        // filesystem, then it might report some permissions that is shouldn't report, or set them on a file it
        // shouldn't. So restrict this to cases where the file exists or at least all components but the last exist, and
        // fail otherwise.
        //
        // The alternative would be to throw an UnsupportedOperationException, but that breaks getting or setting
        // permissions through SFTP if the SFTP server runs on Windows.
        RootedPath absolute = toAbsolutePath();
        RootedFileSystem fs = getFileSystem();
        try {
            Path basePath = fs.provider().resolveLocalPath(absolute, true, false);
            return basePath.toFile();
        } catch (RootedFileSystemProvider.ChrootException e) {
            throw new InvalidPathException(toString(), "toFile() : parent of file must exist");
        }
    }

    @Override
    public RootedPath toRealPath(LinkOption... options) throws IOException {
        RootedFileSystem fs = getFileSystem();
        RootedFileSystemProvider provider = fs.provider();
        RootedPath absolute = toAbsolutePath();
        boolean followLinks = IoUtils.followLinks(options);
        if (followLinks) {
            try {
                Path basePath = provider.resolveLocalPath(absolute, true, true);
                return RootedFileSystemProvider.Helpers.rooted(provider.root(fs, basePath));
            } catch (RootedFileSystemProvider.ChrootException e) {
                throw new NoSuchFileException(toString());
            }
        }
        // Not following links. This is actually just a glorified version of normalize() that removes ".." only if the
        // preceding item is not a symlink.
        RootedPath root = fs.getPath(fs.getSeparator());
        RootedPath result = root;
        String[] names = RootedFileSystemProvider.Helpers.stripLeadingDots(RootedFileSystemProvider.Helpers.names(absolute));
        for (int i = 0; i < names.length; i++) {
            String item = names[i];
            if (item == null || item.isEmpty() || ".".equals(item)) {
                continue;
            }
            if ("..".equals(item) && !"..".equals(result.getFileName().toString())) {
                // If we kept a .. already, it means there is a symlink in front, and thus we cannot remove this ..
                // either.
                //
                // Check if the last element is a symlink. If so, keep, otherwise remove.
                BasicFileAttributes attributes = Files.readAttributes(result, BasicFileAttributes.class,
                        LinkOption.NOFOLLOW_LINKS);
                if (!attributes.isSymbolicLink()) {
                    result = result.getParent();
                    if (result == null) {
                        result = root;
                    }
                    continue;
                }
            }
            result = result.resolve(item);
        }
        // File must exist; the javadoc specifies to throw an IOE if the file does not exist
        if (Files.readAttributes(result, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS) == null) {
            throw new NoSuchFileException(toString());
        }
        return result;
    }
}
