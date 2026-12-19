/*******************************************************************************
 * Copyright (c) 2016 Sebastian Stenzel and others.
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the accompanying LICENSE.txt.
 *
 * Contributors:
 *     Sebastian Stenzel - initial API and implementation
 *******************************************************************************/
package org.cryptomator.cryptofs;

import org.awaitility.Awaitility;
import org.cryptomator.cryptolib.api.Masterkey;
import org.cryptomator.cryptolib.api.MasterkeyLoader;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;

import java.net.URI;
import java.nio.channels.FileChannel;
import java.nio.file.AccessDeniedException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.concurrent.TimeUnit;

import static org.cryptomator.cryptofs.CryptoFileSystemProperties.cryptoFileSystemProperties;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class MoveSymlinkReplaceExistingTest {

	@Test
	public void replaceExistingSymlinkWithSymlink(@TempDir Path tmpDir) throws Exception {
		Path vault = tmpDir.resolve("vault");
		Files.createDirectories(vault);
		MasterkeyLoader keyLoader = Mockito.mock(MasterkeyLoader.class);
		Mockito.when(keyLoader.loadKey(Mockito.any())).thenAnswer(ignored -> new Masterkey(new byte[64]));
		var properties = cryptoFileSystemProperties().withMasterkeyFilename("masterkey.cryptomator").withKeyLoader(keyLoader).build();
		CryptoFileSystemProvider.initialize(vault, properties, URI.create("test:key"));

		try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, properties)) {
			Path source = fs.getPath("/source");
			Path target = fs.getPath("/target");
			Path sourceTarget = fs.getPath("/linkedBySource.txt");
			Path targetTarget = fs.getPath("/linkedByTarget.txt");
			Files.createSymbolicLink(source, sourceTarget);
			Files.createSymbolicLink(target, targetTarget);

			assertDoesNotThrow(() -> Files.move(source, target, StandardCopyOption.REPLACE_EXISTING));

			assertTrue(Files.isSymbolicLink(target));
			assertEquals(sourceTarget, Files.readSymbolicLink(target));
			assertTrue(Files.notExists(source, LinkOption.NOFOLLOW_LINKS));
		}
	}

	@Test
	public void rejectAtomicReplacementOfExistingSymlink(@TempDir Path tmpDir) throws Exception {
		Path vault = tmpDir.resolve("vault");
		Files.createDirectories(vault);
		MasterkeyLoader keyLoader = Mockito.mock(MasterkeyLoader.class);
		Mockito.when(keyLoader.loadKey(Mockito.any())).thenAnswer(ignored -> new Masterkey(new byte[64]));
		var properties = cryptoFileSystemProperties().withMasterkeyFilename("masterkey.cryptomator").withKeyLoader(keyLoader).build();
		CryptoFileSystemProvider.initialize(vault, properties, URI.create("test:key"));

		try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, properties)) {
			Path source = fs.getPath("/source");
			Path target = fs.getPath("/target");
			Path sourceTarget = fs.getPath("/linkedBySource.txt");
			Path targetTarget = fs.getPath("/linkedByTarget.txt");
			Files.createSymbolicLink(source, sourceTarget);
			Files.createSymbolicLink(target, targetTarget);

			assertThrows(AtomicMoveNotSupportedException.class, () -> Files.move(source, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE));

			assertTrue(Files.isSymbolicLink(source));
			assertEquals(sourceTarget, Files.readSymbolicLink(source));
			assertTrue(Files.isSymbolicLink(target));
			assertEquals(targetTarget, Files.readSymbolicLink(target));
		}
	}


	@Test
	public void restoreStagedTargetWhenSourceNodeIsNotWritable(@TempDir Path tmpDir) throws Exception {
		Assumptions.assumeTrue(Files.getFileStore(tmpDir).supportsFileAttributeView("posix"));
		Path vault = tmpDir.resolve("vault");
		Files.createDirectories(vault);
		MasterkeyLoader keyLoader = Mockito.mock(MasterkeyLoader.class);
		Mockito.when(keyLoader.loadKey(Mockito.any())).thenAnswer(ignored -> new Masterkey(new byte[64]));
		var properties = cryptoFileSystemProperties().withMasterkeyFilename("masterkey.cryptomator").withKeyLoader(keyLoader).build();
		CryptoFileSystemProvider.initialize(vault, properties, URI.create("test:key"));

		try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, properties)) {
			Path source = fs.getPath("/source");
			Path target = fs.getPath("/target");
			Path sourceTarget = fs.getPath("/linkedBySource.txt");
			Path targetTarget = fs.getPath("/linkedByTarget.txt");
			Files.createSymbolicLink(source, sourceTarget);
			Path sourceRawDir;
			try (var paths = Files.walk(vault)) {
				sourceRawDir = paths.filter(p -> p.getFileName().toString().equals("symlink.c9r")).findFirst().orElseThrow().getParent();
			}
			Files.createSymbolicLink(target, targetTarget);
			Files.setPosixFilePermissions(sourceRawDir, PosixFilePermissions.fromString("r-xr-xr-x"));
			try {
				Assumptions.assumeFalse(Files.isWritable(sourceRawDir), "Cannot enforce read-only source permissions");
				assertThrows(AccessDeniedException.class, () -> Files.move(source, target, StandardCopyOption.REPLACE_EXISTING));
			} finally {
				try (var paths = Files.walk(vault)) {
					paths.filter(Files::isDirectory).forEach(p -> {
						try {
							Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwxr-xr-x"));
						} catch (java.io.IOException ignored) {
						}
					});
				}
			}

			assertTrue(Files.isSymbolicLink(source));
			assertEquals(sourceTarget, Files.readSymbolicLink(source));
			assertTrue(Files.isSymbolicLink(target));
			assertEquals(targetTarget, Files.readSymbolicLink(target));
		}
	}

	@Test
	public void rejectUnsupportedReplacementOptionBeforeDeletingTarget(@TempDir Path tmpDir) throws Exception {
		Path vault = tmpDir.resolve("vault");
		Files.createDirectories(vault);
		MasterkeyLoader keyLoader = Mockito.mock(MasterkeyLoader.class);
		Mockito.when(keyLoader.loadKey(Mockito.any())).thenAnswer(ignored -> new Masterkey(new byte[64]));
		var properties = cryptoFileSystemProperties().withMasterkeyFilename("masterkey.cryptomator").withKeyLoader(keyLoader).build();
		CryptoFileSystemProvider.initialize(vault, properties, URI.create("test:key"));

		try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, properties)) {
			Path source = fs.getPath("/source");
			Path target = fs.getPath("/target");
			Path sourceTarget = fs.getPath("/linkedBySource.txt");
			Path targetTarget = fs.getPath("/linkedByTarget.txt");
			Files.createSymbolicLink(source, sourceTarget);
			Files.createSymbolicLink(target, targetTarget);

			assertThrows(UnsupportedOperationException.class, () -> Files.move(source, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.COPY_ATTRIBUTES));

			assertTrue(Files.isSymbolicLink(source));
			assertEquals(sourceTarget, Files.readSymbolicLink(source));
			assertTrue(Files.isSymbolicLink(target));
			assertEquals(targetTarget, Files.readSymbolicLink(target));
		}
	}

	@Test
	public void rejectReplacementWhenSourceParentIsNotWritable(@TempDir Path tmpDir) throws Exception {
		Assumptions.assumeTrue(Files.getFileStore(tmpDir).supportsFileAttributeView("posix"));
		Path vault = tmpDir.resolve("vault");
		Files.createDirectories(vault);
		MasterkeyLoader keyLoader = Mockito.mock(MasterkeyLoader.class);
		Mockito.when(keyLoader.loadKey(Mockito.any())).thenAnswer(ignored -> new Masterkey(new byte[64]));
		var properties = cryptoFileSystemProperties().withMasterkeyFilename("masterkey.cryptomator").withKeyLoader(keyLoader).build();
		CryptoFileSystemProvider.initialize(vault, properties, URI.create("test:key"));

		try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, properties)) {
			Path source = fs.getPath("/source");
			Path target = fs.getPath("/target");
			Path sourceTarget = fs.getPath("/linkedBySource.txt");
			Path targetTarget = fs.getPath("/linkedByTarget.txt");
			Files.createSymbolicLink(source, sourceTarget);
			Path sourceRawDir;
			try (var paths = Files.walk(vault)) {
				sourceRawDir = paths.filter(p -> p.getFileName().toString().equals("symlink.c9r")).findFirst().orElseThrow().getParent();
			}
			Path sourceRawParent = sourceRawDir.getParent();
			Files.createSymbolicLink(target, targetTarget);
			Files.setPosixFilePermissions(sourceRawParent, PosixFilePermissions.fromString("r-xr-xr-x"));
			try {
				Assumptions.assumeFalse(Files.isWritable(sourceRawParent), "Cannot enforce read-only source parent permissions");
				assertThrows(AccessDeniedException.class, () -> Files.move(source, target, StandardCopyOption.REPLACE_EXISTING));
			} finally {
				Files.setPosixFilePermissions(sourceRawParent, PosixFilePermissions.fromString("rwxr-xr-x"));
			}

			assertTrue(Files.isSymbolicLink(source));
			assertEquals(sourceTarget, Files.readSymbolicLink(source));
			assertTrue(Files.isSymbolicLink(target));
			assertEquals(targetTarget, Files.readSymbolicLink(target));
		}
	}

	@Test
	public void rejectReplacementWhenDestinationParentIsNotWritable(@TempDir Path tmpDir) throws Exception {
		Assumptions.assumeTrue(Files.getFileStore(tmpDir).supportsFileAttributeView("posix"));
		Path vault = tmpDir.resolve("vault");
		Files.createDirectories(vault);
		MasterkeyLoader keyLoader = Mockito.mock(MasterkeyLoader.class);
		Mockito.when(keyLoader.loadKey(Mockito.any())).thenAnswer(ignored -> new Masterkey(new byte[64]));
		var properties = cryptoFileSystemProperties().withMasterkeyFilename("masterkey.cryptomator").withKeyLoader(keyLoader).build();
		CryptoFileSystemProvider.initialize(vault, properties, URI.create("test:key"));

		try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, properties)) {
			Path sourceDir = fs.getPath("/sourceDir");
			Path targetDir = fs.getPath("/targetDir");
			Files.createDirectories(sourceDir);
			Files.createDirectories(targetDir);
			Path source = sourceDir.resolve("source");
			Path target = targetDir.resolve("target");
			Path sourceTarget = fs.getPath("/linkedBySource.txt");
			Path targetTarget = fs.getPath("/linkedByTarget.txt");
			Files.createSymbolicLink(target, targetTarget);
			Path targetRawDir;
			try (var paths = Files.walk(vault)) {
				targetRawDir = paths.filter(p -> p.getFileName().toString().equals("symlink.c9r")).findFirst().orElseThrow().getParent();
			}
			Files.createSymbolicLink(source, sourceTarget);
			Path targetRawParent = targetRawDir.getParent();
			Files.setPosixFilePermissions(targetRawParent, PosixFilePermissions.fromString("r-xr-xr-x"));
			try {
				Assumptions.assumeFalse(Files.isWritable(targetRawParent), "Cannot enforce read-only destination parent permissions");
				assertThrows(AccessDeniedException.class, () -> Files.move(source, target, StandardCopyOption.REPLACE_EXISTING));
			} finally {
				Files.setPosixFilePermissions(targetRawParent, PosixFilePermissions.fromString("rwxr-xr-x"));
			}

			assertTrue(Files.isSymbolicLink(source));
			assertEquals(sourceTarget, Files.readSymbolicLink(source));
			assertTrue(Files.isSymbolicLink(target));
			assertEquals(targetTarget, Files.readSymbolicLink(target));
		}
	}

	@Test
	public void acceptNoFollowLinksOptionForMissingTarget(@TempDir Path tmpDir) throws Exception {
		Path vault = tmpDir.resolve("vault");
		Files.createDirectories(vault);
		MasterkeyLoader keyLoader = Mockito.mock(MasterkeyLoader.class);
		Mockito.when(keyLoader.loadKey(Mockito.any())).thenAnswer(ignored -> new Masterkey(new byte[64]));
		var properties = cryptoFileSystemProperties().withMasterkeyFilename("masterkey.cryptomator").withKeyLoader(keyLoader).build();
		CryptoFileSystemProvider.initialize(vault, properties, URI.create("test:key"));

		try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, properties)) {
			Path source = fs.getPath("/source");
			Path target = fs.getPath("/target");
			Path sourceTarget = fs.getPath("/linkedBySource.txt");
			Files.createSymbolicLink(source, sourceTarget);

			assertDoesNotThrow(() -> Files.move(source, target, StandardCopyOption.REPLACE_EXISTING, LinkOption.NOFOLLOW_LINKS));

			assertTrue(Files.isSymbolicLink(target));
			assertEquals(sourceTarget, Files.readSymbolicLink(target));
			assertTrue(Files.notExists(source, LinkOption.NOFOLLOW_LINKS));
		}
	}

	@Test
	public void acceptNoFollowLinksOptionWhenReplacingExistingTarget(@TempDir Path tmpDir) throws Exception {
		Path vault = tmpDir.resolve("vault");
		Files.createDirectories(vault);
		MasterkeyLoader keyLoader = Mockito.mock(MasterkeyLoader.class);
		Mockito.when(keyLoader.loadKey(Mockito.any())).thenAnswer(ignored -> new Masterkey(new byte[64]));
		var properties = cryptoFileSystemProperties().withMasterkeyFilename("masterkey.cryptomator").withKeyLoader(keyLoader).build();
		CryptoFileSystemProvider.initialize(vault, properties, URI.create("test:key"));

		try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, properties)) {
			Path source = fs.getPath("/source");
			Path target = fs.getPath("/target");
			Path sourceTarget = fs.getPath("/linkedBySource.txt");
			Path targetTarget = fs.getPath("/linkedByTarget.txt");
			Files.createSymbolicLink(source, sourceTarget);
			Files.createSymbolicLink(target, targetTarget);

			assertDoesNotThrow(() -> Files.move(source, target, StandardCopyOption.REPLACE_EXISTING, LinkOption.NOFOLLOW_LINKS));

			assertTrue(Files.isSymbolicLink(target));
			assertEquals(sourceTarget, Files.readSymbolicLink(target));
			assertTrue(Files.notExists(source, LinkOption.NOFOLLOW_LINKS));
		}
	}


	@Test
	public void replaceExistingSymlinkWithNearLimitCiphertextName(@TempDir Path tmpDir) throws Exception {
		Path vault = tmpDir.resolve("vault");
		Files.createDirectories(vault);
		MasterkeyLoader keyLoader = Mockito.mock(MasterkeyLoader.class);
		Mockito.when(keyLoader.loadKey(Mockito.any())).thenAnswer(ignored -> new Masterkey(new byte[64]));
		var properties = cryptoFileSystemProperties().withMasterkeyFilename("masterkey.cryptomator").withKeyLoader(keyLoader).build();
		CryptoFileSystemProvider.initialize(vault, properties, URI.create("test:key"));

		try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, properties)) {
			Path source = fs.getPath("/source");
			Path sourceTarget = fs.getPath("/linkedBySource.txt");
			Files.createSymbolicLink(source, sourceTarget);
			Path sourceRawDir = findSymlinkEntryDir(vault, null);

			Path target = null;
			Path targetRawDir = null;
			for (int len = 100; len <= 220; len++) {
				Path candidate = fs.getPath("/" + "t".repeat(len));
				Files.createSymbolicLink(candidate, fs.getPath("/linkedByTarget.txt"));
				Path candidateRawDir = findSymlinkEntryDir(vault, sourceRawDir);
				int stagedLength = ".replacing-".length() + 36;
				if (candidateRawDir.getFileName().toString().length() + stagedLength > 255) {
					target = candidate;
					targetRawDir = candidateRawDir;
					break;
				}
				Files.delete(candidate);
			}
			Assumptions.assumeTrue(target != null && targetRawDir != null, "No cleartext name produces a near-limit ciphertext component");
			Path finalTarget = target;

			assertDoesNotThrow(() -> Files.move(source, finalTarget, StandardCopyOption.REPLACE_EXISTING));

			assertTrue(Files.isSymbolicLink(finalTarget));
			assertEquals(sourceTarget, Files.readSymbolicLink(finalTarget));
			assertTrue(Files.notExists(source, LinkOption.NOFOLLOW_LINKS));
		}
	}

	@Test
	public void completeNameBookkeepingWhenStagedTargetCleanupFails(@TempDir Path tmpDir) throws Exception {
		Assumptions.assumeTrue(Files.getFileStore(tmpDir).supportsFileAttributeView("posix"));
		Path vault = tmpDir.resolve("vault");
		Files.createDirectories(vault);
		MasterkeyLoader keyLoader = Mockito.mock(MasterkeyLoader.class);
		Mockito.when(keyLoader.loadKey(Mockito.any())).thenAnswer(ignored -> new Masterkey(new byte[64]));
		var properties = cryptoFileSystemProperties().withMasterkeyFilename("masterkey.cryptomator").withKeyLoader(keyLoader).build();
		CryptoFileSystemProvider.initialize(vault, properties, URI.create("test:key"));

		Path stagedBackup = null;
		try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, properties)) {
			Path source = fs.getPath("/" + "s".repeat(180));
			Path target = fs.getPath("/" + "t".repeat(180));
			Path sourceTarget = fs.getPath("/linkedBySource.txt");
			Path targetTarget = fs.getPath("/linkedByTarget.txt");
			Files.createSymbolicLink(source, sourceTarget);
			Path sourceRawDir = findSymlinkEntryDir(vault, null);
			Files.createSymbolicLink(target, targetTarget);
			Path targetRawDir = findSymlinkEntryDir(vault, sourceRawDir);
			Assumptions.assumeTrue(targetRawDir.getFileName().toString().endsWith(".c9s"), "Expected shortened target directory");
			Files.setPosixFilePermissions(targetRawDir, PosixFilePermissions.fromString("-wx-wx-wx"));
			try {
				Assumptions.assumeFalse(Files.isReadable(targetRawDir), "Cannot enforce unreadable destination permissions");
				assertThrows(AccessDeniedException.class, () -> Files.move(source, target, StandardCopyOption.REPLACE_EXISTING));
			} finally {
				for (Path p : Files.list(targetRawDir.getParent()).toList()) {
					if (p.getFileName().toString().startsWith(".replacing-")) {
						stagedBackup = p;
						Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwxr-xr-x"));
					}
				}
				if (Files.exists(targetRawDir)) {
					Files.setPosixFilePermissions(targetRawDir, PosixFilePermissions.fromString("rwxr-xr-x"));
				}
			}
			assertTrue(Files.isSymbolicLink(target));
			assertEquals(sourceTarget, Files.readSymbolicLink(target));
			assertTrue(Files.notExists(source, LinkOption.NOFOLLOW_LINKS));
		} finally {
			if (stagedBackup != null && Files.exists(stagedBackup)) {
				Files.setPosixFilePermissions(stagedBackup, PosixFilePermissions.fromString("rwxr-xr-x"));
				try (var paths = Files.walk(stagedBackup)) {
					paths.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
						try {
							Files.deleteIfExists(p);
						} catch (java.io.IOException ignored) {
						}
					});
				}
			}
		}
	}

	@Test
	public void rejectReplacementWhenDestinationMarkerCannotBeInspected(@TempDir Path tmpDir) throws Exception {
		Assumptions.assumeTrue(Files.getFileStore(tmpDir).supportsFileAttributeView("posix"));
		Path vault = tmpDir.resolve("vault");
		Files.createDirectories(vault);
		MasterkeyLoader keyLoader = Mockito.mock(MasterkeyLoader.class);
		Mockito.when(keyLoader.loadKey(Mockito.any())).thenAnswer(ignored -> new Masterkey(new byte[64]));
		var properties = cryptoFileSystemProperties().withMasterkeyFilename("masterkey.cryptomator").withKeyLoader(keyLoader).build();
		CryptoFileSystemProvider.initialize(vault, properties, URI.create("test:key"));

		try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, properties)) {
			Path source = fs.getPath("/source");
			Path target = fs.getPath("/target");
			Path sourceTarget = fs.getPath("/linkedBySource.txt");
			Files.createSymbolicLink(source, sourceTarget);
			Files.createDirectory(target);
			Path targetRawDir = findDirEntryDir(vault);
			Files.setPosixFilePermissions(targetRawDir, PosixFilePermissions.fromString("rw-rw-rw-"));
			try {
				Assumptions.assumeFalse(Files.isExecutable(targetRawDir), "Cannot enforce non-searchable destination permissions");
				assertThrows(AccessDeniedException.class, () -> Files.move(source, target, StandardCopyOption.REPLACE_EXISTING));
			} finally {
				Files.setPosixFilePermissions(targetRawDir, PosixFilePermissions.fromString("rwxr-xr-x"));
			}

			assertTrue(Files.isSymbolicLink(source));
			assertEquals(sourceTarget, Files.readSymbolicLink(source));
			assertTrue(Files.isDirectory(target));
		}
	}

	@Test
	public void restoreDirectoryWithContentsMarkerStagedAfterRace(@TempDir Path tmpDir) throws Exception {
		Path vault = tmpDir.resolve("vault");
		Files.createDirectories(vault);
		MasterkeyLoader keyLoader = Mockito.mock(MasterkeyLoader.class);
		Mockito.when(keyLoader.loadKey(Mockito.any())).thenAnswer(ignored -> new Masterkey(new byte[64]));
		var properties = cryptoFileSystemProperties().withMasterkeyFilename("masterkey.cryptomator").withKeyLoader(keyLoader).build();
		CryptoFileSystemProvider.initialize(vault, properties, URI.create("test:key"));

		try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, properties)) {
			Path source = fs.getPath("/source");
			Path target = fs.getPath("/target");
			Path sourceTarget = fs.getPath("/linkedBySource.txt");
			Files.createSymbolicLink(source, sourceTarget);
			Files.createDirectory(target);
			Path targetRawDir = findDirEntryDir(vault);
			Files.writeString(targetRawDir.resolve("sentinel.txt"), "keep");
			Files.writeString(targetRawDir.resolve("contents.c9r"), "shortened-file-marker");

			assertThrows(DirectoryNotEmptyException.class, () -> Files.move(source, target, StandardCopyOption.REPLACE_EXISTING));

			assertTrue(Files.isSymbolicLink(source));
			assertEquals(sourceTarget, Files.readSymbolicLink(source));
			assertTrue(Files.isDirectory(targetRawDir));
			assertEquals("keep", Files.readString(targetRawDir.resolve("sentinel.txt")));
			assertTrue(Files.exists(targetRawDir.resolve("dir.c9r")));
		}
	}

	@Test
	public void restoreDirectoryStagedAfterRace(@TempDir Path tmpDir) throws Exception {
		Path vault = tmpDir.resolve("vault");
		Files.createDirectories(vault);
		MasterkeyLoader keyLoader = Mockito.mock(MasterkeyLoader.class);
		Mockito.when(keyLoader.loadKey(Mockito.any())).thenAnswer(ignored -> new Masterkey(new byte[64]));
		var properties = cryptoFileSystemProperties().withMasterkeyFilename("masterkey.cryptomator").withKeyLoader(keyLoader).build();
		CryptoFileSystemProvider.initialize(vault, properties, URI.create("test:key"));

		try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, properties)) {
			Path source = fs.getPath("/source");
			Path target = fs.getPath("/target");
			Path sourceTarget = fs.getPath("/linkedBySource.txt");
			Files.createSymbolicLink(source, sourceTarget);
			Files.createDirectory(target);
			Path targetRawDir = findDirEntryDir(vault);
			Files.writeString(targetRawDir.resolve("sentinel.txt"), "keep");
			// Simulate a directory whose dir.c9r marker was not yet written when the destination was probed.
			Files.delete(targetRawDir.resolve("dir.c9r"));

			assertThrows(DirectoryNotEmptyException.class, () -> Files.move(source, target, StandardCopyOption.REPLACE_EXISTING));

			assertTrue(Files.isSymbolicLink(source));
			assertEquals(sourceTarget, Files.readSymbolicLink(source));
			assertTrue(Files.isDirectory(targetRawDir));
			assertEquals("keep", Files.readString(targetRawDir.resolve("sentinel.txt")));
		}
	}

	@Test
	public void restoreStagedTargetWhenTypeInspectionFails(@TempDir Path tmpDir) throws Exception {
		Path vault = tmpDir.resolve("vault");
		Files.createDirectories(vault);
		MasterkeyLoader keyLoader = Mockito.mock(MasterkeyLoader.class);
		Mockito.when(keyLoader.loadKey(Mockito.any())).thenAnswer(ignored -> new Masterkey(new byte[64]));
		var properties = cryptoFileSystemProperties().withMasterkeyFilename("masterkey.cryptomator").withKeyLoader(keyLoader).build();
		CryptoFileSystemProvider.initialize(vault, properties, URI.create("test:key"));

		try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, properties)) {
			Path source = fs.getPath("/source");
			Path target = fs.getPath("/target");
			Path sourceTarget = fs.getPath("/linkedBySource.txt");
			Path targetTarget = fs.getPath("/linkedByTarget.txt");
			Files.createSymbolicLink(source, sourceTarget);
			Path sourceRawDir = findSymlinkEntryDir(vault, null);
			Files.createSymbolicLink(target, targetTarget);
			Path targetRawDir = findSymlinkEntryDir(vault, sourceRawDir);
			Path targetRawParent = targetRawDir.getParent();

			try (var files = Mockito.mockStatic(Files.class, invocation -> {
				if ("readAttributes".equals(invocation.getMethod().getName())
						&& invocation.getArguments().length >= 2
						&& invocation.getArgument(0) instanceof Path path
						&& path.getFileName() != null
						&& path.getFileName().toString().startsWith(".replacing-")) {
					throw new AccessDeniedException(path.toString());
				}
				return invocation.callRealMethod();
			})) {
				assertThrows(AccessDeniedException.class, () -> Files.move(source, target, StandardCopyOption.REPLACE_EXISTING));
			}

			assertTrue(Files.isSymbolicLink(source));
			assertEquals(sourceTarget, Files.readSymbolicLink(source));
			assertTrue(Files.isSymbolicLink(target));
			assertEquals(targetTarget, Files.readSymbolicLink(target));
			try (var entries = Files.list(targetRawParent)) {
				assertTrue(entries.noneMatch(p -> p.getFileName().toString().startsWith(".replacing-")));
			}
		}
	}


	@Test
	public void acceptProviderRenameWhenSourceParentIsNotWritable(@TempDir Path tmpDir) throws Exception {
		Path vault = tmpDir.resolve("vault");
		Files.createDirectories(vault);
		MasterkeyLoader keyLoader = Mockito.mock(MasterkeyLoader.class);
		Mockito.when(keyLoader.loadKey(Mockito.any())).thenAnswer(ignored -> new Masterkey(new byte[64]));
		var properties = cryptoFileSystemProperties().withMasterkeyFilename("masterkey.cryptomator").withKeyLoader(keyLoader).build();
		CryptoFileSystemProvider.initialize(vault, properties, URI.create("test:key"));

		try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, properties)) {
			Path sourceDir = fs.getPath("/sourceDir");
			Path targetDir = fs.getPath("/targetDir");
			Files.createDirectories(sourceDir);
			Files.createDirectories(targetDir);
			Path source = sourceDir.resolve("source");
			Path target = targetDir.resolve("target");
			Path sourceTarget = fs.getPath("/linkedBySource.txt");
			Path targetTarget = fs.getPath("/linkedByTarget.txt");
			Files.createSymbolicLink(source, sourceTarget);
			Path sourceRawDir = findSymlinkEntryDir(vault, null);
			Path sourceRawParent = sourceRawDir.getParent();
			Files.createSymbolicLink(target, targetTarget);

			try (var files = Mockito.mockStatic(Files.class, invocation -> {
				if ("isWritable".equals(invocation.getMethod().getName())
						&& invocation.getArguments().length == 1
						&& invocation.getArgument(0) instanceof Path path
						&& path.equals(sourceRawParent)) {
					return false;
				}
				return invocation.callRealMethod();
			})) {
				assertDoesNotThrow(() -> Files.move(source, target, StandardCopyOption.REPLACE_EXISTING));
			}

			assertTrue(Files.isSymbolicLink(target));
			assertEquals(sourceTarget, Files.readSymbolicLink(target));
			assertTrue(Files.notExists(source, LinkOption.NOFOLLOW_LINKS));
		}
	}

	@Test
	public void preserveTargetUseTokenWhenStagedReplacementRollsBack(@TempDir Path tmpDir) throws Exception {
		Path vault = tmpDir.resolve("vault");
		Files.createDirectories(vault);
		MasterkeyLoader keyLoader = Mockito.mock(MasterkeyLoader.class);
		Mockito.when(keyLoader.loadKey(Mockito.any())).thenAnswer(ignored -> new Masterkey(new byte[64]));
		var properties = cryptoFileSystemProperties().withMasterkeyFilename("masterkey.cryptomator").withKeyLoader(keyLoader).withOwnerGetter(() -> "test-owner").build();
		CryptoFileSystemProvider.initialize(vault, properties, URI.create("test:key"));

		try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, properties)) {
			Path source = fs.getPath("/source");
			Path sourceTarget = fs.getPath("/linkedBySource.txt");
			Path target = fs.getPath("/" + "t".repeat(180));
			Files.createSymbolicLink(source, sourceTarget);
			Path sourceRawDir = findSymlinkEntryDir(vault, null);
			Path targetRawDir;
			try (FileChannel writer = FileChannel.open(target, StandardOpenOption.CREATE, StandardOpenOption.WRITE)) {
				targetRawDir = findContentsEntryDir(vault, null);
				Path tokenFile = targetRawDir.resolve("contents.c9u");
				Awaitility.await().atMost(10, TimeUnit.SECONDS).until(() -> Files.exists(tokenFile));
				Object token = findUseToken(fs, targetRawDir.resolve("contents.c9r"));
				var refresh = token.getClass().getDeclaredMethod("refresh");
				refresh.setAccessible(true);
				Thread[] refreshThread = new Thread[1];
				try (var files = Mockito.mockStatic(Files.class, invocation -> {
					if ("move".equals(invocation.getMethod().getName())) {
						Object[] args = invocation.getArguments();
						if (args.length >= 2 && args[0] instanceof Path src && args[1] instanceof Path dst) {
							if (src.equals(targetRawDir) && dst.getFileName() != null && dst.getFileName().toString().startsWith(".replacing-")) {
								Object result = invocation.callRealMethod();
								Thread t = new Thread(() -> {
									try {
										refresh.invoke(token);
									} catch (ReflectiveOperationException e) {
										throw new RuntimeException(e);
									}
								});
								t.start();
								refreshThread[0] = t;
								Thread.sleep(250); // old code closes the token while its directory is staged
								return result;
							}
							if (src.equals(sourceRawDir) && dst.equals(targetRawDir)) {
								throw new AccessDeniedException(dst.toString());
							}
						}
					}
					return invocation.callRealMethod();
				})) {
					assertThrows(AccessDeniedException.class, () -> Files.move(source, target, StandardCopyOption.REPLACE_EXISTING));
					assertTrue(refreshThread[0] != null);
					refreshThread[0].join(5000);
					assertFalse(refreshThread[0].isAlive());
				}
			}
			assertTrue(Files.isSymbolicLink(source));
			assertEquals(sourceTarget, Files.readSymbolicLink(source));
			assertTrue(Files.isRegularFile(target));
			assertFalse(Files.exists(targetRawDir.resolve("contents.c9u")));
		}
	}

	private static Object findUseToken(CryptoFileSystem fs, Path ciphertextFilePath) throws Exception {
		var openCryptoFilesField = fs.getClass().getDeclaredField("openCryptoFiles");
		openCryptoFilesField.setAccessible(true);
		Object openCryptoFiles = openCryptoFilesField.get(fs);
		var get = openCryptoFiles.getClass().getMethod("get", Path.class);
		Object openFile = ((java.util.Optional<?>) get.invoke(openCryptoFiles, ciphertextFilePath)).orElseThrow();
		var useTokenField = openFile.getClass().getDeclaredField("useToken");
		useTokenField.setAccessible(true);
		return useTokenField.get(openFile);
	}

	private static Path findContentsEntryDir(Path vault, Path excluded) throws java.io.IOException {
		try (var paths = Files.walk(vault)) {
			return paths.filter(p -> p.getFileName().toString().equals("contents.c9r"))
					.map(Path::getParent)
					.filter(p -> !p.equals(excluded))
					.findFirst()
					.orElseThrow();
		}
	}

	private static Path findDirEntryDir(Path vault) throws java.io.IOException {
		try (var paths = Files.walk(vault)) {
			return paths.filter(p -> p.getFileName().toString().equals("dir.c9r"))
					.map(Path::getParent)
					.findFirst()
					.orElseThrow();
		}
	}

	private static Path findSymlinkEntryDir(Path vault, Path excluded) throws java.io.IOException {
		try (var paths = Files.walk(vault)) {
			return paths.filter(p -> p.getFileName().toString().equals("symlink.c9r"))
					.map(Path::getParent)
					.filter(p -> !p.equals(excluded))
					.findFirst()
					.orElseThrow();
		}
	}

}
