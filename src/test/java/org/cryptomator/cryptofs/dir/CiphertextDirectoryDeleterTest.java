package org.cryptomator.cryptofs.dir;

import org.cryptomator.cryptofs.CryptoPath;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class CiphertextDirectoryDeleterTest {

	@Test
	public void preserveStagedReplacementDuringNonCiphertextCleanup(@TempDir Path tmpDir) throws IOException {
		DirectoryStreamFactory directoryStreamFactory = mock(DirectoryStreamFactory.class);
		CryptoDirectoryStream directoryStream = mock(CryptoDirectoryStream.class);
		when(directoryStreamFactory.newDirectoryStream(any(), any())).thenReturn(directoryStream);
		when(directoryStream.ciphertextDirectoryListing()).thenReturn(Stream.empty());
		CiphertextDirectoryDeleter deleter = new CiphertextDirectoryDeleter(directoryStreamFactory);

		Path ciphertextDir = tmpDir.resolve("cipherDir");
		Files.createDirectories(ciphertextDir);
		Path stagedBackup = ciphertextDir.resolve(".replacing-1234");
		Files.createDirectories(stagedBackup);
		Files.writeString(stagedBackup.resolve("data"), "old contents");
		Path garbage = ciphertextDir.resolve("garbage.tmp");
		Files.writeString(garbage, "remove me");

		assertThrows(DirectoryNotEmptyException.class,
				() -> deleter.deleteCiphertextDirIncludingNonCiphertextFiles(ciphertextDir, mock(CryptoPath.class)));

		assertTrue(Files.isDirectory(ciphertextDir));
		assertTrue(Files.exists(stagedBackup.resolve("data")));
		assertFalse(Files.exists(garbage));
	}

}
