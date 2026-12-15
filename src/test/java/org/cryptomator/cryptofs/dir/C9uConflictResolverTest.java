package org.cryptomator.cryptofs.dir;

import org.awaitility.Awaitility;
import org.cryptomator.cryptofs.ReadonlyFlag;
import org.cryptomator.cryptofs.common.Constants;
import org.cryptomator.cryptofs.inuse.InUseManager;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

public class C9uConflictResolverTest {

	InUseManager inUseManager;
	ReadonlyFlag readonlyFlag;
	C9uConflictResolver c9uConflictResolver;

	@BeforeEach
	void beforeEach() {
		inUseManager = Mockito.mock(InUseManager.class);
		readonlyFlag = Mockito.mock(ReadonlyFlag.class);
		c9uConflictResolver = new C9uConflictResolver(inUseManager, readonlyFlag);
	}

	@Test
	@DisplayName("If filename is valid base64, don't touch the file")
	void validBase64KeepsExisting(@TempDir Path tmpDir) throws IOException {
		var ciphertextPath = tmpDir.resolve("aaaaBBBBccccDDDDeeeeFFFFggggHH==" + Constants.INUSE_FILE_SUFFIX);
		Files.createFile(ciphertextPath);
		var node = new Node(ciphertextPath);

		var result = c9uConflictResolver.process(node);

		Assertions.assertEquals(0, result.count());
		Assertions.assertTrue(Files.exists(ciphertextPath));
	}

	@Test
	@DisplayName("If filename contains partially valid base64, the file is deleted and inUse status checked")
	void PartiallyBase64Deleted(@TempDir Path tmpDir) throws IOException {
		var ciphertextPath = tmpDir.resolve("aaaaBBBBccccDDDDeeeeFFFFggggHH== (conflicted copy)" + Constants.INUSE_FILE_SUFFIX);
		var dataCiphertextPath = tmpDir.resolve("aaaaBBBBccccDDDDeeeeFFFFggggHH==" + Constants.CRYPTOMATOR_FILE_SUFFIX);
		Files.createFile(ciphertextPath);
		var node = new Node(ciphertextPath);

		var result = c9uConflictResolver.process(node);

		Assertions.assertEquals(0, result.count());
		Awaitility.await().atMost(5, TimeUnit.SECONDS).until(() -> Files.notExists(ciphertextPath));
		verify(inUseManager).checkUseStatus(dataCiphertextPath);
	}

	@Test
	@DisplayName("If the vault is read-only, a renamed in-use-file is not deleted")
	void renamedFileIsKeptInReadonlyMode(@TempDir Path tmpDir) throws IOException {
		var ciphertextPath = tmpDir.resolve("aaaaBBBBccccDDDDeeeeFFFFggggHH== (conflicted copy)" + Constants.INUSE_FILE_SUFFIX);
		Files.createFile(ciphertextPath);
		Mockito.when(readonlyFlag.isSet()).thenReturn(true);
		var node = new Node(ciphertextPath);

		var result = c9uConflictResolver.process(node);

		Assertions.assertEquals(0, result.count());
		Awaitility.await().during(500, TimeUnit.MILLISECONDS).atMost(5, TimeUnit.SECONDS).until(() -> Files.exists(ciphertextPath));
		verify(inUseManager, never()).checkUseStatus(any());
	}
	@Test
	@DisplayName("If filename is mumbojumbo, the file is just deleted")
	void NoBase64Deleted(@TempDir Path tmpDir) throws IOException {
		var ciphertextPath = tmpDir.resolve("äöüaaaaBBBBCCCC (conflicted copy)" + Constants.INUSE_FILE_SUFFIX);
		Files.createFile(ciphertextPath);
		var node = new Node(ciphertextPath);

		var result = c9uConflictResolver.process(node);

		Assertions.assertEquals(0, result.count());
		Awaitility.await().atMost(5, TimeUnit.SECONDS).until(() -> Files.notExists(ciphertextPath));
		verify(inUseManager, never()).checkUseStatus(any());
	}
}
