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
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.channels.Channel;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystem;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Random;
import java.util.Set;

import org.apache.sshd.common.util.GenericUtils;
import org.apache.sshd.common.util.OsUtils;
import org.apache.sshd.util.test.CommonTestSupportUtils;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.MethodOrderer.MethodName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

/**
 * Tests the RootedFileSystemProvider implementation of {@link java.nio.file.spi.FileSystemProvider} checking that
 * permissions for generic FS commands are not permitted outside of the root directory.
 * <p>
 * Individual tests are form pairs (e.g. testX, testXInvalid) where testXInvalid is expected to test a parent path of
 * {@link RootedFileSystem#getRoot()}
 *
 * @author <a href="mailto:dev@mina.apache.org">Apache MINA SSHD Project</a>
 */
@TestMethodOrder(MethodName.class)
@Tag("NoIoTestCase")
public class RootedFileSystemProviderTest extends AssertableFile {
    private static final String SKIP_ON_WINDOWS = "Test fails due to windows normalizing paths before opening them, " +
                                                  "allowing one to open a file like \"C:\\directory_doesnt_exist\\..\\myfile.txt\" whereas this is blocked in unix";
    private static final String DOESNT_EXIST = "../doesnt_exist/../";

    private final RootedFileSystem fileSystem;
    private final Path rootSandbox;
    private final FileHelper fileHelper;

    public RootedFileSystemProviderTest() throws Exception {
        super();
        fileHelper = new FileHelper();
        Path targetFolder = Objects.requireNonNull(
                CommonTestSupportUtils.detectTargetFolder(RootedFileSystemProviderTest.class),
                "Failed to detect target folder");
        rootSandbox = fileHelper.createTestSandbox(targetFolder.resolve(TEMP_SUBFOLDER_NAME));
        fileSystem = (RootedFileSystem) new RootedFileSystemProvider().newFileSystem(rootSandbox, Collections.emptyMap());
    }

    @Test
    void root() {
        Path root = fileSystem.getRoot();
        assertTrue(exists(root), "Exists? " + root);
        assertTrue(isDir(root), "Dir? " + root);
        assertTrue(isReadable(root), "Readable? " + root);
        assertTrue(isRootedAt(rootSandbox, root), root + " rooted at " + rootSandbox + " ?");
    }

    /* mkdir */
    @Test
    void mkdir() throws IOException {
        Path created = fileHelper.createDirectory(fileSystem.getPath(getCurrentTestName()));
        try {
            assertTrue(exists(created) && isDir(created) && isReadable(created));
        } finally {
            Files.delete(created);
        }
    }

    @Test
    void mkdirInvalid() {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);

        String parent = DOESNT_EXIST + getCurrentTestName();
        assertThrows(NoSuchFileException.class,
                () -> fileHelper.createDirectory(fileSystem.getPath(parent)),
                String.format("Unexpected success in creating directory %s", parent));
    }

    @Test
    void mkdirWithSlashDot() throws Exception {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);

        String parent = getCurrentTestName() + "/.";
        try {
            assertThrows(NoSuchFileException.class, () -> fileHelper.createDirectory(fileSystem.getPath(parent)));
        } finally {
            Files.deleteIfExists(fileSystem.getPath(getCurrentTestName()));
        }
    }

    /* rmdir */
    @Test
    void rmdir() throws IOException {
        Path created = fileHelper.createDirectory(fileSystem.getPath(getCurrentTestName()));
        Path deleted = fileHelper.deleteDirectory(created);
        notExists(deleted);
    }

    @Test
    void rmdirInvalid() throws IOException {
        assertThrows(NoSuchFileException.class,
                () -> fileHelper.deleteDirectory(fileSystem.getPath(DOESNT_EXIST + getCurrentTestName())));
    }

    @Test
    void rmdirSlashDot() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        Path created = fileHelper.createDirectory(fileSystem.getPath(getCurrentTestName()));
        try {
            Path toDelete = fileSystem.getPath(getCurrentTestName() + "/.");
            assertTrue(toDelete.toString().endsWith("/."));
            assertThrows(FileSystemException.class, () -> fileHelper.deleteDirectory(toDelete));
        } finally {
            Files.deleteIfExists(created);
        }
    }

    /* chdir */
    @Test
    void chdir() throws IOException {
        Path created = fileHelper.createDirectory(fileSystem.getPath(getCurrentTestName()));
        Path createdFile = fileHelper.createFile(created.resolve(getCurrentTestName()));
        try {
            boolean hasFile = false;
            try (DirectoryStream<Path> ds = fileHelper.readDirectory(created)) {
                for (Path p : ds) {
                    hasFile |= fileHelper.isSameFile(createdFile,
                            fileSystem.getPath(created.getFileName() + "/" + p.getFileName()));
                }
            }
            assertTrue(hasFile, createdFile + " found in ch directory");
        } finally {
            Files.delete(createdFile);
            Files.delete(created);
        }
    }

    @Test
    void filterdir() throws IOException {
        Path created = fileHelper.createDirectory(fileSystem.getPath(getCurrentTestName())).toAbsolutePath();
        Path createdFile = fileHelper.createFile(created.resolve(getCurrentTestName()));
        try {
            boolean hasFile = false;
            // We created one single file in the directory, so there should be only one Path returned from the stream.
            int count = 0;
            try (DirectoryStream<Path> ds = fileHelper.readDirectory(created, p -> {
                assertTrue(p.startsWith(created), "Unexpected path prefix for " + p + " : " + created);
                assertSame(p.getFileSystem(), created.getFileSystem(), "Unexpected file system");
                return true;
            })) {
                for (Path p : ds) {
                    boolean isFile = fileHelper.isSameFile(createdFile,
                            fileSystem.getPath(created.getFileName() + "/" + p.getFileName()));
                    if (isFile) {
                        assertEquals('/' + created.getFileName().toString() + '/' + createdFile.getFileName().toString(),
                                p.toString());
                    }
                    hasFile |= isFile;
                    count++;
                }
            }
            assertEquals(1, count, "Unexpected number of directory entries");
            assertTrue(hasFile, createdFile + " found in ch directory");
        } finally {
            Files.delete(createdFile);
            Files.delete(created);
        }
    }

    /* write */
    @Test
    void writeFile() throws IOException {
        Path created = fileHelper.createFile(fileSystem.getPath(getCurrentTestName()));
        try {
            assertTrue(exists(created) && isReadable(created));
        } finally {
            Files.deleteIfExists(created);
        }
    }

    @Test
    void writeFileInvalid() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);

        String written = DOESNT_EXIST + getCurrentTestName();
        Path toWrite = fileSystem.getPath(written);
        try {
            assertThrows(NoSuchFileException.class, () -> fileHelper.createFile(toWrite),
                    String.format("Unexpected success in writing file %s", written));
        } finally {
            Files.deleteIfExists(toWrite);
        }
    }

    /* read */
    @Test
    void readFile() throws IOException {
        Path created = fileHelper.createFile(fileSystem.getPath(getCurrentTestName()));
        try {
            isNonEmpty(fileHelper.readFile(created));
        } finally {
            Files.delete(created);
        }
    }

    @Test
    void readFileInvalid() throws IOException {
        Path read = fileSystem.getPath(DOESNT_EXIST + getCurrentTestName());
        assertThrows(NoSuchFileException.class, () -> fileHelper.readFile(read),
                String.format("Unexpected success in reading file %s", read.toString()));
    }

    /* rm */
    @Test
    void deleteFile() throws IOException {
        Path created = fileHelper.createFile(fileSystem.getPath(getCurrentTestName()));
        Path deleted = fileHelper.deleteFile(created);
        notExists(deleted);
    }

    @Test
    void deleteFileInvalid() throws IOException {
        assertThrows(NoSuchFileException.class, () -> {
            Path deleted = fileHelper.deleteFile(fileSystem.getPath(DOESNT_EXIST + getCurrentTestName()));
            fail(String.format("Unexpected success in deleting file %s", deleted.toString()));
        });
    }

    /* cp */
    @Test
    void copyFile() throws IOException {
        Path created = fileHelper.createFile(fileSystem.getPath(getCurrentTestName()));
        Path destination = fileSystem.getPath(getCurrentTestName() + "dest");
        try {
            fileHelper.copyFile(created, destination);
            assertTrue(exists(destination) && isReadable(destination));
        } finally {
            Files.delete(destination);
            Files.delete(created);
        }
    }

    @Test
    void copyFileInvalid() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);

        Path created = fileHelper.createFile(fileSystem.getPath(getCurrentTestName()));
        String copy = DOESNT_EXIST + getCurrentTestName();
        Path copyTo = fileSystem.getPath(copy);
        try {
            assertThrows(NoSuchFileException.class, () -> fileHelper.copyFile(created, copyTo),
                    String.format("Unexpected success in copying file to %s", copy));
        } finally {
            Files.deleteIfExists(created);
            Files.deleteIfExists(copyTo);
        }
    }

    /* mv */
    @Test
    void moveFile() throws IOException {
        Path created = fileHelper.createFile(fileSystem.getPath(getCurrentTestName()));
        Path destination = fileSystem.getPath(getCurrentTestName() + "dest");
        try {
            fileHelper.moveFile(created, destination);
            assertTrue(notExists(created) && exists(destination) && isReadable(destination));
        } finally {
            Files.deleteIfExists(created);
            Files.deleteIfExists(destination);
        }
    }

    @Test
    void moveFileInvalid() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);

        Path created = fileHelper.createFile(fileSystem.getPath(getCurrentTestName()));
        try {
            String moved = DOESNT_EXIST + getCurrentTestName();
            assertThrows(NoSuchFileException.class, () -> fileHelper.moveFile(created, fileSystem.getPath(moved)),
                    String.format("Unexpected success in moving file to %s", moved));
        } finally {
            Files.deleteIfExists(created);
        }
    }

    /* link */
    @Test
    void createLink() throws IOException {
        Path existing = fileHelper.createFile(fileSystem.getPath(getCurrentTestName()));
        Path link = fileSystem.getPath(getCurrentTestName() + "link");
        try {
            fileHelper.createLink(link, existing);
            assertTrue(exists(link) && isReadable(link));
        } finally {
            Files.delete(link);
            Files.delete(existing);
        }
    }

    @Test
    void createDeepNonexistingSymLink() throws IOException {
        Path link = fileSystem.getPath(getCurrentTestName() + "link");
        Path file = fileSystem.getPath(getCurrentTestName(), "first", "second", "File.txt");
        Path top = fileHelper.createDirectory(fileSystem.getPath(getCurrentTestName()));
        Path first = top.resolve("first");
        Path second = first.resolve("second");
        try {
            fileSystem.provider().createSymbolicLink(link, file);
            assertTrue(Files.exists(link, LinkOption.NOFOLLOW_LINKS));
            assertFalse(Files.exists(link));
            fileHelper.createDirectory(first);
            fileHelper.createDirectory(second);
            fileHelper.createFile(file);
            assertTrue(exists(link) && isReadable(link));
        } finally {
            Files.deleteIfExists(link);
            Files.deleteIfExists(file);
            Files.deleteIfExists(second);
            Files.deleteIfExists(first);
            Files.deleteIfExists(top);
        }
    }

    @Test
    void invalidWindowsPathDriveRelative() throws IOException {
        Assumptions.assumeTrue(OsUtils.isWin32(), "Test makes only sense on Windows");
        String topName = getCurrentTestName();
        Path top = fileHelper.createDirectory(fileSystem.getPath(topName).toAbsolutePath());
        try {
            Path file = top.resolve("C:foo");
            assertEquals(2, file.getNameCount());
            assertEquals(getCurrentTestName(), file.getName(0).toString());
            assertEquals("C:foo", file.getName(1).toString());
            IOException e = assertThrows(IOException.class, () -> fileHelper.createFile(file));
            assertTrue(e.getCause() instanceof InvalidPathException);
        } finally {
            Files.deleteIfExists(top);
        }
    }

    @Test
    void invalidWindowsPathAbsolute() throws IOException {
        Assumptions.assumeTrue(OsUtils.isWin32(), "Test makes only sense on Windows");
        String topName = getCurrentTestName();
        Path top = fileHelper.createDirectory(fileSystem.getPath(topName).toAbsolutePath());
        try {
            Path file = top.resolve("C:\\foo.txt");
            assertEquals(3, file.getNameCount());
            assertEquals(getCurrentTestName(), file.getName(0).toString());
            assertEquals("C:", file.getName(1).toString());
            assertEquals("foo.txt", file.getName(2).toString());
            IOException e = assertThrows(IOException.class, () -> fileHelper.createFile(file));
            assertTrue(e.getCause() instanceof InvalidPathException);
        } finally {
            Files.deleteIfExists(top);
        }
    }

    @Test
    void invalidWindowsPathDirectoryRelative() throws IOException {
        Assumptions.assumeTrue(OsUtils.isWin32(), "Test makes only sense on Windows");
        String topName = getCurrentTestName();
        Path top = fileHelper.createDirectory(fileSystem.getPath(topName).toAbsolutePath());
        try {
            // This will be taken as an absolute path by the RootedFileSystem, and directory /bar doesn't exist.
            Path file = top.resolve("\\bar\\foo.txt");
            assertEquals(2, file.getNameCount());
            assertEquals("bar", file.getName(0).toString());
            assertEquals("foo.txt", file.getName(1).toString());
            IOException e = assertThrows(IOException.class, () -> fileHelper.createFile(file));
            assertTrue(e.getMessage().contains("/bar/"));
        } finally {
            Files.deleteIfExists(top);
        }
    }

    @Test
    void toRealPath() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        String topName = getCurrentTestName();
        Path top = fileHelper.createDirectory(fileSystem.getPath(topName).toAbsolutePath());
        Path a = fileHelper.createDirectory(top.resolve("a"));
        Path b = a.resolve("b");
        Path c = fileHelper.createDirectory(a.resolve("c"));
        Path d = fileHelper.createDirectory(c.resolve("d"));
        Path file = fileHelper.createFile(d.resolve("file"));
        Path link = d.resolve("link");
        fileSystem.provider().createSymbolicLink(b, fileSystem.getPath("c/d"));
        fileSystem.provider().createSymbolicLink(link, fileSystem.getPath("file"));
        Path aFile = fileHelper.createFile(a.resolve("aFile"));
        try {
            Path testing = top.resolve("a/b/link");
            assertEquals('/' + topName + "/a/c/d/file", testing.toRealPath().toString());
            assertEquals('/' + topName + "/a/b/link", testing.toRealPath(LinkOption.NOFOLLOW_LINKS).toString());
            testing = top.resolve("a/b/../../aFile");
            // Windows will resolve the .. before access, so toRealPath will point to a nonexisting /aFile
            assertEquals('/' + topName + "/a/aFile", testing.toRealPath().toString());
            assertEquals('/' + topName + "/a/b/../../aFile", testing.toRealPath(LinkOption.NOFOLLOW_LINKS).toString());
        } finally {
            Files.deleteIfExists(aFile);
            Files.deleteIfExists(link);
            Files.deleteIfExists(file);
            Files.deleteIfExists(b);
            Files.deleteIfExists(d);
            Files.deleteIfExists(c);
            Files.deleteIfExists(a);
            Files.deleteIfExists(top);
        }
    }

    @Test
    void toRealPathWindows() throws IOException {
        Assumptions.assumeTrue(OsUtils.isWin32(), "Test makes sense only on Windows");
        // The Windows file system is case insensitive, and toRealPath() is supposed to return the
        // true canonicalized casing. And, yes, this reveals a detail about the underlying filesystem,
        // but a client can detect that anyway. Just write through one capitalization, then check if
        // you get the same file through some other capitalization.
        String topName = getCurrentTestName();
        Path top = fileHelper.createDirectory(fileSystem.getPath(topName).toAbsolutePath());
        try {
            Path upperCase = fileSystem.getPath(topName.toUpperCase()).toAbsolutePath();
            assertEquals('/' + topName.toUpperCase(), upperCase.toString());
            assertNotEquals(top, upperCase);
            assertEquals(top, upperCase.toRealPath());
            assertEquals('/' + topName, upperCase.toRealPath().toString());
        } finally {
            Files.deleteIfExists(top);
        }
    }

    @Test
    void jailbreakLink() throws IOException {
        testJailbreakLink("../");
    }

    @Test
    void jailbreakLink2() throws IOException {
        testJailbreakLink("../test/");
    }

    @Test
    void jailbreakLink3() throws IOException {
        testJailbreakLink("/..");
    }

    @Test
    void jailbreakLink4() throws IOException {
        testJailbreakLink("/./..");
    }

    @Test
    void jailbreakLink5() throws IOException {
        testJailbreakLink("/./../");
    }

    @Test
    void jailbreakLink6() throws IOException {
        testJailbreakLink("./../");
    }

    @Test
    void jailbreakLink7() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        String fileName = "/testdir/testdir2/../../..";
        // If the directories do exist as directories, then do throw an exception
        Path testdir = fileSystem.getPath("/testdir");
        Path testdir2 = testdir.resolve("testdir2");
        try {
            Files.createDirectory(testdir);
            Files.createDirectory(testdir2);
            testJailbreakLink(fileName);
        } finally {
            Files.delete(testdir2);
            Files.delete(testdir);
        }
    }

    @Test
    void jailbreakLinkCopy() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        String fileName = "../..";
        Path target = fileSystem.getPath(fileName);
        assertFalse(target.isAbsolute());
        Path testdir = fileSystem.getPath("/testdir");
        Path testdir2 = testdir.resolve("testdir2");
        Path linkName = testdir2.resolve("link");
        Path newName = testdir.resolve("newLink");
        try {
            Files.createDirectory(testdir);
            Files.createDirectory(testdir2);
            fileSystem.provider().createSymbolicLink(linkName, target); // This points to / and should succeed!
            boolean ok = false;
            try {
                fileSystem.provider().copy(linkName, newName, LinkOption.NOFOLLOW_LINKS);
            } catch (IOException e) {
                ok = true;
            }
            if (!ok) {
                assertTrue(Files.exists(newName, LinkOption.NOFOLLOW_LINKS));
                assertFalse(Files.exists(newName));
            }
        } finally {
            Files.deleteIfExists(linkName);
            Files.deleteIfExists(newName);
            Files.delete(testdir2);
            Files.delete(testdir);
        }
    }

    @Test
    void jailbreakLink8() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        String fileName = "/testdir/testdir2/../../..";
        // This should _not_ throw an exception if the directories do not exist. "testdir" or "testdir2" might later be
        // created as a link that point to some deeper directory such that the three ".." do not go beyond root.
        Path target = fileSystem.getPath(fileName);
        Path linkPath = fileSystem.getPath("/testLink");
        try {
            fileSystem.provider().createSymbolicLink(linkPath, target);
            assertFalse(Files.exists(linkPath));
            assertTrue(Files.exists(linkPath, LinkOption.NOFOLLOW_LINKS));
        } finally {
            Files.deleteIfExists(linkPath);
        }
    }

    @Test
    void jailbreakLink9() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        String fileName = "/testdir/testdir2/../../..";
        // If the directories exist as directories later, then throw an exception on access.
        Path target = fileSystem.getPath(fileName);
        Path linkPath = fileSystem.getPath("/testLink");
        Path testdir = fileSystem.getPath("/testdir");
        Path testdir2 = testdir.resolve("testdir2");
        try {
            fileSystem.provider().createSymbolicLink(linkPath, target);
            assertFalse(Files.exists(linkPath));
            assertTrue(Files.exists(linkPath, LinkOption.NOFOLLOW_LINKS));
            Files.createDirectory(testdir);
            Files.createDirectory(testdir2);
            assertFalse(Files.exists(linkPath));
            assertThrows(NoSuchFileException.class, () -> {
                try (DirectoryStream<Path> stream = Files.newDirectoryStream(linkPath)) {
                    // Nothing.
                }
            });
        } finally {
            Files.deleteIfExists(linkPath);
            Files.deleteIfExists(testdir2);
            Files.deleteIfExists(testdir);
        }
    }

    @Test
    void linkNoJailbreak() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        // Again Windows behaves differently than Linux: because it normalizes before access,
        // the link path points above the root and thus doesn't exist, whereas Linux first
        // follows the testdir2 link down to b and then up three directories, which is below
        // the root and thus exists.
        String fileName = "/testdir/testdir2/../../..";
        // If the directories are created later but resolve to a deeper place, then do _not_ throw an exception on
        // access.
        Path target = fileSystem.getPath(fileName);
        Path linkPath = fileSystem.getPath("/testLink");
        Path testdir = fileSystem.getPath("/testdir");
        Path testdir2 = testdir.resolve("testdir2");
        Path a = testdir.resolve("a");
        Path b = a.resolve("b");
        try {
            fileSystem.provider().createSymbolicLink(linkPath, target);
            assertFalse(Files.exists(linkPath));
            assertTrue(Files.exists(linkPath, LinkOption.NOFOLLOW_LINKS));
            Files.createDirectory(testdir);
            Files.createDirectory(a);
            Files.createDirectory(b);
            fileSystem.provider().createSymbolicLink(testdir2, b);
            assertTrue(Files.isDirectory(linkPath));
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(linkPath)) {
                stream.forEach(p -> System.err.println(p.toString()));
            }
        } finally {
            Files.deleteIfExists(linkPath);
            Files.deleteIfExists(testdir2);
            Files.deleteIfExists(b);
            Files.deleteIfExists(a);
            Files.deleteIfExists(testdir);
        }
    }

    @Test
    void noJailbreak() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        String fileName = "/testdir/testdir2/../..";
        // If the directories do exist as directories, then do not throw an exception
        Path testdir = fileSystem.getPath("/testdir");
        Path testdir2 = testdir.resolve("testdir2");
        Path linkPath = fileSystem.getPath("/testLink");
        try {
            Files.createDirectory(testdir);
            Files.createDirectory(testdir2);
            fileSystem.provider().createSymbolicLink(linkPath, fileSystem.getPath(fileName));
            assertTrue(Files.isDirectory(linkPath));
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(linkPath)) {
                stream.forEach(p -> System.err.println(p.toString()));
            }
        } finally {
            Files.delete(testdir2);
            Files.delete(testdir);
            Files.deleteIfExists(linkPath);
        }
    }

    @Test
    void jailbreakWithLink() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        // Windows will normalize the fileName when we try to navigate through the link. (If we have
        // the necessary OS permission at all.) So the link points on Windows to the root of the
        // filesystem, which _does_ exist. On Linux, the link points to the parent of our root and
        // thus doesn't exist.
        String fileName = "/testdir/testdir2/../..";
        // If the path exists and would go beyond the root, throw an exception
        Path testdir = fileSystem.getPath("/testdir");
        Path testdir2 = testdir.resolve("testdir2");
        Path linkPath = fileSystem.getPath("/testLink");
        try {
            Files.createDirectory(testdir);
            fileSystem.provider().createSymbolicLink(testdir2, testdir);
            try {
                fileSystem.provider().createSymbolicLink(linkPath, fileSystem.getPath(fileName));
                assertFalse(Files.exists(linkPath));
            } catch (IOException e) {
                // It's OK
            }
        } finally {
            Files.deleteIfExists(testdir2);
            Files.delete(testdir);
            Files.deleteIfExists(linkPath);
        }
    }

    private void testJailbreakLink(String jailbrokenTarget) throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        Path target = fileSystem.getPath(jailbrokenTarget);
        Path linkPath = fileSystem.getPath("/testLink");
        // Creating a link that would point outside of root is allowed. We do catch potential accesses *through* such a
        // link when they occur.
        try {
            fileSystem.provider().createSymbolicLink(linkPath, target);
            assertTrue(Files.exists(linkPath, LinkOption.NOFOLLOW_LINKS));
            assertFalse(Files.exists(linkPath));
        } finally {
            Files.deleteIfExists(linkPath);
        }
    }

    @Test
    void createLinkInvalid() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);

        Path existing = fileHelper.createFile(fileSystem.getPath(getCurrentTestName()));
        String link = DOESNT_EXIST + getCurrentTestName() + "link";
        Path linkPath = fileSystem.getPath(link);
        try {
            assertThrows(NoSuchFileException.class, () -> fileHelper.createLink(linkPath, existing),
                    String.format("Unexpected success in linking file %s", link));
        } finally {
            Files.delete(existing);
            Files.deleteIfExists(linkPath);
        }
    }

    @Test
    void newByteChannelProviderMismatchException() throws IOException {
        RootedFileSystemProvider provider = new RootedFileSystemProvider();
        Path tempFolder = getTempTargetFolder();
        Path file = Files.createTempFile(tempFolder, getCurrentTestName(), ".txt");
        try (FileSystem fs = provider.newFileSystem(tempFolder, Collections.emptyMap());
             Channel channel = provider.newByteChannel(fs.getPath(file.getFileName().toString()), Collections.emptySet())) {
            assertTrue(channel.isOpen(), "Channel not open");
        } finally {
            Files.delete(file);
        }
    }

    @Test
    void indirectSymlink() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        Path dir = fileSystem.getPath("/dir");
        Path link1 = fileSystem.getPath("/link");
        Path link2 = fileSystem.getPath("/link2");
        Path file = fileSystem.getPath("/dir/file");
        try {
            fileHelper.createDirectory(dir);
            fileSystem.provider().createSymbolicLink(link1, fileSystem.getPath("link2"));
            fileSystem.provider().createSymbolicLink(link2, fileSystem.getPath("/dir", "file"));
            // Now create the file link1: should create /dir/file.
            Files.write(link1, "Content".getBytes(StandardCharsets.US_ASCII));
            byte[] content = Files.readAllBytes(file);
            assertEquals("Content", new String(content, StandardCharsets.US_ASCII));
        } finally {
            Files.deleteIfExists(file);
            Files.deleteIfExists(link2);
            Files.deleteIfExists(link1);
            Files.deleteIfExists(dir);
        }
    }

    @Test
    void indirectDeepSymlink() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        Path dir = fileSystem.getPath("/dir");
        Path link1 = fileSystem.getPath("/link");
        Path link2 = fileSystem.getPath("/link2");
        Path link3 = fileSystem.getPath("/link3");
        Path file = fileSystem.getPath("/dir/file");
        try {
            fileHelper.createDirectory(dir);
            fileSystem.provider().createSymbolicLink(link1, fileSystem.getPath("link2"));
            fileSystem.provider().createSymbolicLink(link2, link3);
            fileSystem.provider().createSymbolicLink(link3, fileSystem.getPath("/dir", "file"));
            // Now create the file link1: should create /dir/file.
            Files.write(link1, "Content".getBytes(StandardCharsets.US_ASCII));
            byte[] content = Files.readAllBytes(file);
            assertEquals("Content", new String(content, StandardCharsets.US_ASCII));
        } finally {
            Files.deleteIfExists(file);
            Files.deleteIfExists(link3);
            Files.deleteIfExists(link2);
            Files.deleteIfExists(link1);
            Files.deleteIfExists(dir);
        }
    }

    @Test
    void indirectBrokenSymlink() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        Path link1 = fileSystem.getPath("/link");
        Path link2 = fileSystem.getPath("/link2");
        try {
            fileSystem.provider().createSymbolicLink(link1, fileSystem.getPath("link2"));
            fileSystem.provider().createSymbolicLink(link2, fileSystem.getPath("/dir", "file"));
            assertThrows(NoSuchFileException.class, () -> Files.write(link1, "Content".getBytes(StandardCharsets.US_ASCII)));
        } finally {
            Files.deleteIfExists(fileSystem.getPath("/dir", "file"));
            Files.deleteIfExists(fileSystem.getPath("/dir"));
            Files.deleteIfExists(fileSystem.getPath("/file"));
            Files.deleteIfExists(link2);
            Files.deleteIfExists(link1);
        }
    }

    @Test
    void writeThroughSymlink() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        Path link = fileSystem.getPath("/link");
        Path file = fileSystem.getPath("/file");
        try {
            fileSystem.provider().createSymbolicLink(link, file);
            Files.write(link, "Content".getBytes(StandardCharsets.US_ASCII));
            byte[] content = Files.readAllBytes(file);
            assertEquals("Content", new String(content, StandardCharsets.US_ASCII));
        } finally {
            Files.deleteIfExists(file);
            Files.deleteIfExists(link);
        }
    }

    @Test
    void indirectSymlinkToDirectory() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        Path dir = fileSystem.getPath("/dir");
        Path link1 = fileSystem.getPath("/link");
        Path link2 = fileSystem.getPath("/link2");
        Path file = fileSystem.getPath("/dir/file");
        try {
            fileHelper.createDirectory(dir);
            fileSystem.provider().createSymbolicLink(link1, fileSystem.getPath("link2"));
            fileSystem.provider().createSymbolicLink(link2, fileSystem.getPath("/dir"));
            Files.write(link1.resolve("file"), "Content".getBytes(StandardCharsets.US_ASCII));
            byte[] content = Files.readAllBytes(file);
            assertEquals("Content", new String(content, StandardCharsets.US_ASCII));
        } finally {
            Files.deleteIfExists(file);
            Files.deleteIfExists(dir);
            Files.deleteIfExists(link2);
            Files.deleteIfExists(link1);
        }
    }

    @Test
    void indirectSymlinkToDirectoryFail() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        Path dir = fileSystem.getPath("/dir");
        Path link1 = fileSystem.getPath("/link");
        Path link2 = fileSystem.getPath("/link2");
        try {
            fileHelper.createDirectory(dir);
            fileSystem.provider().createSymbolicLink(link1, fileSystem.getPath("link2"));
            fileSystem.provider().createSymbolicLink(link2, fileSystem.getPath("/dir"));
            assertThrows(IOException.class, () -> Files.write(link1, "Content".getBytes(StandardCharsets.US_ASCII)));
        } finally {
            Files.deleteIfExists(fileSystem.getPath("/dir"));
            Files.deleteIfExists(link2);
            Files.deleteIfExists(link1);
        }
    }

    @Test
    void resolveRoot() throws IOException {
        Path root = GenericUtils.head(fileSystem.getRootDirectories());
        Path dir = root.resolve("tsd");
        fileHelper.createDirectory(dir);
        Path f1 = fileHelper.createFile(dir.resolve("test.txt"));
        try {
            Path f2;
            try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir)) {
                f2 = ds.iterator().next();
            }
            assertTrue(f2 instanceof RootedPath, "Unrooted path found");
            assertEquals(f1, f2);
        } finally {
            fileHelper.deleteFile(f1);
            fileHelper.deleteDirectory(dir);
        }
    }

    @Test
    void breakOutOfChroot1() throws IOException {
        String fileName = "../" + getCurrentTestName();
        testBreakOutOfChroot(fileName, fileName);
    }

    @Test
    void breakOutOfChroot2() throws IOException {
        String fileName = "./../" + getCurrentTestName();
        testBreakOutOfChroot(fileName, fileName);
    }

    @Test
    void breakOutOfChroot3() throws IOException {
        String fileName = "/../" + getCurrentTestName();
        testBreakOutOfChroot(fileName, fileName);
    }

    @Test
    void breakOutOfChroot4() throws IOException {
        String fileName = "/.././" + getCurrentTestName();
        testBreakOutOfChroot(fileName, fileName);
    }

    @Test
    void breakOutOfChroot5() throws IOException {
        String fileName = "/./../" + getCurrentTestName();
        testBreakOutOfChroot(fileName, fileName);
    }

    @Test
    void breakOutOfChroot6() throws IOException {
        String fileName = "//../" + getCurrentTestName();
        testBreakOutOfChroot(fileName, "/../" + getCurrentTestName());
    }

    /**
     * Tests to make sure that the attempted break out of the {@code chroot} does not work with the specified filename
     *
     * @param  fileName    the filename to attempt to break out of the {@code chroot} with
     * @param  expected    the expected attempt result
     * @throws IOException on test failure
     */
    private void testBreakOutOfChroot(String fileName, String expected) throws IOException {
        RootedPath breakoutAttempt = fileSystem.getPath(fileName);

        // make sure that our rooted fs behaves like a proper unix fs
        assertEquals(expected, breakoutAttempt.toString());

        Path expectedDir = fileSystem.getRoot().resolve(getCurrentTestName());
        Path newDir = fileHelper.createDirectory(breakoutAttempt);
        try {
            assertTrue(Files.isDirectory(expectedDir));

            String baseName = breakoutAttempt.getName(breakoutAttempt.getNameCount() - 1).toString();
            assertTrue(fileHelper.isSameFile(newDir, fileSystem.getPath(baseName)));

            // make sure we didn't create it one directory out of the jail
            assertFalse(Files.exists(fileSystem.getRoot().resolve("../" + breakoutAttempt.getFileName().toString())));

            // make sure various methods of referencing the file work.
            assertTrue(fileHelper.isSameFile(newDir, fileSystem.getPath("/" + baseName)));
            assertTrue(fileHelper.isSameFile(newDir, fileSystem.getPath("/../../" + baseName)));
            assertTrue(fileHelper.isSameFile(newDir, fileSystem.getPath("./../" + baseName)));
        } finally {
            // cleanup the directory.
            fileHelper.deleteDirectory(newDir);
        }

        assertFalse(Files.isDirectory(expectedDir));
        assertFalse(Files.isDirectory(newDir));
    }

    @Test
    void validSymlink1() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        String fileName = "/testdir/../";
        testValidSymlink(fileName, true);
    }

    @Test
    void validSymlink2() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        String fileName = "/testdir/testdir2/../";
        testValidSymlink(fileName, true);
    }

    @Test
    void validSymlink3() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        String fileName = "/testdir/../testdir3/";
        testValidSymlink(fileName, true);
    }

    @Test
    void validSymlink4() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        String fileName = "testdir/../testdir3/../";
        testValidSymlink(fileName, true);
    }

    @Test
    void validSymlink5() throws IOException {
        Assumptions.assumeFalse(OsUtils.isWin32(), SKIP_ON_WINDOWS);
        String fileName = "testdir/../testdir3/../testfile";
        testValidSymlink(fileName, false);
    }

    private void testValidSymlink(String symlink, boolean targetIsDirectory) throws IOException {
        Path target = fileSystem.getPath(symlink);
        Path linkPath = fileSystem.getPath("/testLink");
        final List<Path> toDelete = new ArrayList<>();
        try {
            Files.deleteIfExists(linkPath);

            fileSystem.provider().createSymbolicLink(linkPath, target);

            // ensure that nothing processed the symlink.
            assertEquals(Paths.get(symlink).toString(),
                    fileSystem.provider().readSymbolicLink(linkPath).toString());
            assertFalse(Files.exists(target));
            assertEquals(Files.exists(linkPath), Files.exists(target));

            // If we don't follow the link, we simply check that the link exists, which it does as we created it.
            assertTrue(Files.exists(linkPath, LinkOption.NOFOLLOW_LINKS));

            createParentDirs(targetIsDirectory ? target : target.getParent(), toDelete);

            if (!targetIsDirectory) {
                Files.createFile(target);
                toDelete.add(target);
            }

            assertTrue(Files.exists(linkPath));
        } finally {
            Files.deleteIfExists(linkPath);
            for (int i = toDelete.size() - 1; i >= 0; i--) {
                Path path = toDelete.get(i);
                try {
                    Files.delete(path);
                } catch (IOException ex) {
                    // ignore as we might try to delete "/dir/.." which will fail as it contains dir..
                }
            }
        }
    }

    private static void createParentDirs(Path target, List<Path> toDelete) throws IOException {
        if (target.getParent() != null) {
            createParentDirs(target.getParent(), toDelete);
        }

        if (!Files.isDirectory(target)) {
            Files.createDirectories(target);
            toDelete.add(target);
        }
    }

    @Test
    void fileNamedSlashOnUnixBasedOS() throws IOException {
        // skip ths test on Win32
        if (!"\\".equals(File.separator)) {
            Path slashFile = fileSystem.getPath("\\");
            Path created = fileHelper.createFile(slashFile);
            try {
                assertTrue(Files.isRegularFile(created));
            } finally {
                fileHelper.deleteFile(created);
            }
        }
    }

    @Test
    void streams() throws IOException {
        byte[] data = "This is test data".getBytes(StandardCharsets.UTF_8);
        RootedPath testPath = fileSystem.getPath("testfile.txt");
        try {
            try (OutputStream is = Files.newOutputStream(testPath)) {
                is.write(data);
            }
            byte[] read = new byte[data.length];
            try (InputStream is = Files.newInputStream(testPath)) {
                is.read(read);
            }
            assertArrayEquals(data, read);
        } finally {
            Files.deleteIfExists(testPath);
        }
    }

    /* Private helper */

    /**
     * Wrapper around the FileSystemProvider to test generic FS related commands. All created temp directories and files
     * used for testing must be deleted in the test which creates them
     */
    @SuppressWarnings("synthetic-access")
    private final class FileHelper {
        private FileHelper() {
            super();
        }

        /**
         * Create a randomized test sandbox on each test execution
         *
         * @param  tempDir     location to create the sandbox
         * @return             the created sandbox Path
         * @throws IOException on failure to create
         */
        public Path createTestSandbox(Path tempDir) throws IOException {
            Path path = tempDir.resolve(RootedFileSystemProviderTest.class.getSimpleName());
            Path created = Files.createDirectories(path);
            return created;
        }

        public Path createFile(Path source) throws InvalidPathException, IOException {
            Set<OpenOption> options = new HashSet<>();
            options.add(StandardOpenOption.CREATE);
            options.add(StandardOpenOption.WRITE);
            try (FileChannel fc = fileSystem.provider().newFileChannel(source, options)) {
                byte[] randomBytes = new byte[1000];
                new Random().nextBytes(randomBytes);
                fc.write(ByteBuffer.wrap(randomBytes));
                return source;
            }
        }

        public Path createLink(Path link, Path existing) throws IOException {
            fileSystem.provider().createLink(link, existing);
            return link;
        }

        public Path createDirectory(Path dir) throws InvalidPathException, IOException {
            fileSystem.provider().createDirectory(dir);
            return dir;
        }

        public Path deleteDirectory(Path dir) throws InvalidPathException, IOException {
            return deleteFile(dir);
        }

        public Path deleteFile(Path source) throws InvalidPathException, IOException {
            fileSystem.provider().delete(source);
            return source;
        }

        public byte[] readFile(Path source) throws IOException {
            try (FileChannel fc = fileSystem.provider().newFileChannel(source,
                    Collections.singleton(StandardOpenOption.READ))) {
                byte[] readBytes = new byte[(int) Files.size(source)];
                fc.read(ByteBuffer.wrap(readBytes));
                return readBytes;
            }
        }

        public Path copyFile(Path source, Path destination) throws InvalidPathException, IOException {
            fileSystem.provider().copy(source, destination, StandardCopyOption.COPY_ATTRIBUTES);
            return destination;
        }

        public Path moveFile(Path source, Path destination) throws InvalidPathException, IOException {
            fileSystem.provider().move(source, destination, StandardCopyOption.ATOMIC_MOVE);
            return destination;
        }

        public DirectoryStream<Path> readDirectory(Path dir) throws InvalidPathException, IOException {
            DirectoryStream<Path> dirStream = fileSystem.provider().newDirectoryStream(dir, entry -> true);
            return dirStream;
        }

        public DirectoryStream<Path> readDirectory(Path dir, DirectoryStream.Filter<Path> filter)
                throws InvalidPathException, IOException {
            DirectoryStream<Path> dirStream = fileSystem.provider().newDirectoryStream(dir, filter);
            return dirStream;
        }

        public boolean isSameFile(Path source, Path destination) throws IOException {
            return fileSystem.provider().isSameFile(source, destination);
        }
    }
}
