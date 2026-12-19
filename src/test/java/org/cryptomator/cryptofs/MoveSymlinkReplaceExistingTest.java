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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;

import java.net.URI;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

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

}
