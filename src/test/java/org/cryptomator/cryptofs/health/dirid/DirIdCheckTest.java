package org.cryptomator.cryptofs.health.dirid;

import com.google.common.jimfs.Configuration;
import com.google.common.jimfs.Jimfs;
import org.cryptomator.cryptofs.VaultConfig;
import org.cryptomator.cryptofs.common.CustomMatchers;
import org.cryptomator.cryptofs.health.api.CheckFailed;
import org.cryptomator.cryptofs.health.api.CommonDetailKeys;
import org.cryptomator.cryptofs.health.api.DiagnosticResult;
import org.cryptomator.cryptolib.api.Cryptor;
import org.cryptomator.cryptolib.api.FileNameCryptor;
import org.cryptomator.cryptolib.api.Masterkey;
import org.hamcrest.CoreMatchers;
import org.hamcrest.MatcherAssert;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystem;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Predicate;

public class DirIdCheckTest {

	private static final String VAULT_STRUCTURE = """
			AA/aaaa/foo=.c9r/dir.c9r = BBbbbb
			AA/aaaa/bar=.c9r/dir.c9r = CCcccc
			AA/aaaa/baz=.c9r/symlink.c9r = linktarget
			BB/bbbb/foo=.c9r/dir.c9r = CCcccc
			BB/bbbb/bar=.c9r/dir.c9r = ffffffffffff-aaaaaaaaaaaa-tttttttttttt
			BB/bbbb/baz=.c9r/dir.c9r = [EMPTY]
			BB/bbbb/foo=.c9r/unrelated/dir.c9r = unrelatedfile
			BB/bbbb/dir.c9r = loose
			CC/cccc/foo=.c9r = file
			""";

	private FileSystem fs;
	private Cryptor cryptor;
	private FileNameCryptor fileNameCryptor;
	private Path dataRoot;

	@BeforeEach
	public void setup() {
		fs = Jimfs.newFileSystem(Configuration.unix());
		cryptor = Mockito.mock(Cryptor.class);
		fileNameCryptor = Mockito.mock(FileNameCryptor.class);
		dataRoot = fs.getPath("/d");
		VAULT_STRUCTURE.lines().forEach(line -> initDirStructure(dataRoot, line));

		Mockito.when(cryptor.fileNameCryptor()).thenReturn(fileNameCryptor);
		Mockito.when(fileNameCryptor.hashDirectoryId(Mockito.any())).then(i -> i.getArgument(0));
	}

	@AfterEach
	public void teardown() throws IOException {
		fs.close();
	}

	@Nested
	@DisplayName("DirVisitor")
	public class Visitor {

		private Consumer<DiagnosticResult> resultsCollector;
		private DirIdCheck.DirVisitor visitor;

		@BeforeEach
		public void setup() {
			resultsCollector = Mockito.mock(Consumer.class);
			visitor = new DirIdCheck.DirVisitor(dataRoot, resultsCollector);
		}

		@Test
		@DisplayName("collects relevant dir.c9r contents")
		public void testVisitorCollectsDirC9rFiles() throws IOException {
			Files.walkFileTree(dataRoot, Set.of(), 4, visitor);

			MatcherAssert.assertThat(visitor.dirIds, Matchers.hasKey("")); // root dir id always present
			MatcherAssert.assertThat(visitor.dirIds, Matchers.hasKey("BBbbbb"));
			MatcherAssert.assertThat(visitor.dirIds, Matchers.hasKey("CCcccc"));
			MatcherAssert.assertThat(visitor.dirIds, CoreMatchers.not(Matchers.hasKey("linktarget")));
			MatcherAssert.assertThat(visitor.dirIds, CoreMatchers.not(Matchers.hasKey("unrelatedfile")));
			MatcherAssert.assertThat(visitor.dirIds, CoreMatchers.not(Matchers.hasKey("file")));
		}

		@Test
		@DisplayName("collects 2nd-level dirs")
		public void testVisitorCollects2ndLvlDirs() throws IOException {
			Files.walkFileTree(dataRoot, Set.of(), 4, visitor);

			MatcherAssert.assertThat(visitor.secondLevelDirs, Matchers.hasItem(fs.getPath("AA/aaaa")));
			MatcherAssert.assertThat(visitor.secondLevelDirs, Matchers.hasItem(fs.getPath("BB/bbbb")));
			MatcherAssert.assertThat(visitor.secondLevelDirs, Matchers.hasItem(fs.getPath("CC/cccc")));
		}

		@Test
		@DisplayName("detects reused dirID: CCcccc")
		public void testVisitorDetectsReusedDirId() throws IOException {
			Files.walkFileTree(dataRoot, Set.of(), 4, visitor);

			Predicate<DirIdCollision> expectedCollision = dirIdCollision -> "CCcccc".equals(dirIdCollision.dirId);

			ArgumentCaptor<DiagnosticResult> resultCaptor = ArgumentCaptor.forClass(DiagnosticResult.class);
			Mockito.verify(resultsCollector, Mockito.atLeastOnce()).accept(resultCaptor.capture());
			MatcherAssert.assertThat(resultCaptor.getAllValues(), Matchers.hasItem(CustomMatchers.matching(DirIdCollision.class, expectedCollision, "Directory ID reused: CCcccc")));
		}

		@Test
		@DisplayName("detects obese dirID in /d/BB/bbbb/bar=.c9r/dir.c9r")
		public void testVisitorDetectsObeseDirId() throws IOException {
			Files.walkFileTree(dataRoot, Set.of(), 4, visitor);

			Predicate<ObeseDirFile> expectedObeseFile = obeseDirFile -> "/d/BB/bbbb/bar=.c9r/dir.c9r".equals(obeseDirFile.dirFile.toString());
			ArgumentCaptor<DiagnosticResult> resultCaptor = ArgumentCaptor.forClass(DiagnosticResult.class);
			Mockito.verify(resultsCollector, Mockito.atLeastOnce()).accept(resultCaptor.capture());
			MatcherAssert.assertThat(resultCaptor.getAllValues(), Matchers.hasItem(CustomMatchers.matching(ObeseDirFile.class, expectedObeseFile, "Obese dir file: /d/BB/bbbb/bar=.c9r/dir.c9r")));
		}

		@Test
		@DisplayName("detects loose dirFile in /d/BB/bbbb/dir.c9r")
		public void testVisitorDetectsLooseDirFile() throws IOException {
			Files.walkFileTree(dataRoot, Set.of(), 4, visitor);

			Predicate<LooseDirFile> expectedLooseFile = looseDirFile -> "/d/BB/bbbb/dir.c9r".equals(looseDirFile.dirFile.toString());
			ArgumentCaptor<DiagnosticResult> resultCaptor = ArgumentCaptor.forClass(DiagnosticResult.class);
			Mockito.verify(resultsCollector, Mockito.atLeastOnce()).accept(resultCaptor.capture());
			MatcherAssert.assertThat(resultCaptor.getAllValues(), Matchers.hasItem(CustomMatchers.matching(LooseDirFile.class, expectedLooseFile, "Obese dir file: /d/BB/bbbb/bar=.c9r/dir.c9r")));
		}

		@Test
		@DisplayName("detects empty dirFile file in /d/BB/bbbb/baz=.c9r/dir.c9r")
		public void testVisitorDetectsEmptyDirFile() throws IOException {
			Files.walkFileTree(dataRoot, Set.of(), 4, visitor);

			Predicate<EmptyDirFile> expectedEmptyFile = emptyDirFile -> "/d/BB/bbbb/baz=.c9r/dir.c9r".equals(emptyDirFile.dirFile.toString());
			ArgumentCaptor<DiagnosticResult> resultCaptor = ArgumentCaptor.forClass(DiagnosticResult.class);
			Mockito.verify(resultsCollector, Mockito.atLeastOnce()).accept(resultCaptor.capture());
			MatcherAssert.assertThat(resultCaptor.getAllValues(), Matchers.hasItem(CustomMatchers.matching(EmptyDirFile.class, expectedEmptyFile, "Empty dir file: /d/BB/bbbb/baz=.c9r/dir.c9r")));
		}

	}

	@Nested
	@DisplayName("check()")
	public class Check {

		private List<DiagnosticResult> runCheck(Path pathToVault) {
			Consumer<DiagnosticResult> collector = Mockito.mock(Consumer.class);
			new DirIdCheck().check(pathToVault, Mockito.mock(VaultConfig.class), Mockito.mock(Masterkey.class), cryptor, collector);
			ArgumentCaptor<DiagnosticResult> resultCaptor = ArgumentCaptor.forClass(DiagnosticResult.class);
			Mockito.verify(collector, Mockito.atLeast(0)).accept(resultCaptor.capture());
			return resultCaptor.getAllValues();
		}

		@Test
		@DisplayName("failing read of dir.c9r produces CheckFailed with cause and encrypted path")
		public void testReadFailureProducesCheckFailedWithCauseAndPath() {
			var dirFile = fs.getPath("/d/AA/aaaa/foo=.c9r/dir.c9r");
			var simulated = new IOException("simulated");
			List<DiagnosticResult> results;
			try (var files = Mockito.mockStatic(Files.class, Mockito.CALLS_REAL_METHODS)) {
				files.when(() -> Files.readAllBytes(dirFile)).thenThrow(simulated);
				results = runCheck(fs.getPath("/"));
			}

			var failed = results.stream().filter(CheckFailed.class::isInstance).map(CheckFailed.class::cast).toList();
			MatcherAssert.assertThat(failed, Matchers.hasSize(1));
			MatcherAssert.assertThat(failed.get(0).getCause().orElseThrow(), Matchers.sameInstance(simulated));
			MatcherAssert.assertThat(failed.get(0).getEncryptedPath().orElseThrow(), CoreMatchers.is(dirFile));
			MatcherAssert.assertThat(failed.get(0).details(), Matchers.hasEntry(CommonDetailKeys.ENCRYPTED_PATH, dirFile.toString()));
			MatcherAssert.assertThat(failed.get(0).toString(), CoreMatchers.is("Check failed: Traversal of data dir failed. See log for details."));
			MatcherAssert.assertThat(results.stream().noneMatch(r -> r instanceof HealthyDir || r instanceof MissingContentDir || r instanceof OrphanContentDir), CoreMatchers.is(true));
		}

		@Test
		@DisplayName("missing data dir produces CheckFailed with NoSuchFileException and data dir path")
		public void testMissingDataDirProducesCheckFailed() {
			var vaultPath = fs.getPath("/missingVault");

			var results = runCheck(vaultPath);

			MatcherAssert.assertThat(results, Matchers.hasSize(1));
			var failed = (CheckFailed) results.get(0);
			MatcherAssert.assertThat(failed.getCause().orElseThrow(), Matchers.instanceOf(NoSuchFileException.class));
			MatcherAssert.assertThat(failed.getEncryptedPath().orElseThrow(), CoreMatchers.is(vaultPath.resolve("d")));
		}

		@Test
		@DisplayName("no CheckFailed if all reads succeed")
		public void testNoCheckFailedWithoutReadFailure() {
			Mockito.when(fileNameCryptor.hashDirectoryId("")).thenReturn("ZZzzzz");
			var results = runCheck(fs.getPath("/"));

			MatcherAssert.assertThat(results, Matchers.not(Matchers.hasItem(Matchers.instanceOf(CheckFailed.class))));
		}

		@Test
		@DisplayName("visitFileFailed rethrows the exception and records the path")
		public void testVisitFileFailedRecordsPath() {
			var resultsCollector = Mockito.mock(Consumer.class);
			var visitor = new DirIdCheck.DirVisitor(dataRoot, resultsCollector);
			var file = dataRoot.resolve("AA");
			var exception = new IOException("simulated");

			var thrown = Assertions.assertThrows(IOException.class, () -> visitor.visitFileFailed(file, exception));

			MatcherAssert.assertThat(thrown, Matchers.sameInstance(exception));
			MatcherAssert.assertThat(visitor.failedPath, CoreMatchers.is(file));
		}
	}

	private static void initDirStructure(Path root, String line) throws UncheckedIOException {
		try {
			if (line.contains(" = ")) {
				var sep = line.indexOf(" = ");
				var file = root.resolve(line.substring(0, sep));
				var contents = line.substring(sep + 3);
				Files.createDirectories(file.getParent());
				if (contents.equals("[EMPTY]")) {
					Files.createFile(file);
				} else {
					Files.writeString(file, contents, StandardCharsets.US_ASCII, StandardOpenOption.CREATE_NEW);

				}
			} else {
				Files.createDirectories(root.resolve(line));
			}
		} catch (IOException e) {
			throw new UncheckedIOException(e);
		}
	}

}