/*******************************************************************************
 * Copyright (c) 2016 Sebastian Stenzel and others.
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the accompanying LICENSE.txt.
 *
 * Contributors:
 *     Sebastian Stenzel - initial API and implementation
 *******************************************************************************/
package org.cryptomator.cryptofs;

import org.cryptomator.cryptolib.api.Masterkey;
import org.cryptomator.cryptolib.api.MasterkeyLoader;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;

import java.net.URI;
import java.nio.file.AccessDeniedException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;

import static org.cryptomator.cryptofs.CryptoFileSystemProperties.cryptoFileSystemProperties;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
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
	public void rejectReplacementWhenSourceIsNotWritable(@TempDir Path tmpDir) throws Exception {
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
				Files.setPosixFilePermissions(sourceRawDir, PosixFilePermissions.fromString("rwxr-xr-x"));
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

}
