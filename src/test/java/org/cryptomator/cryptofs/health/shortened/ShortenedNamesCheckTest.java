package org.cryptomator.cryptofs.health.shortened;

import com.google.common.jimfs.Configuration;
import com.google.common.jimfs.Jimfs;
import org.cryptomator.cryptofs.VaultConfig;
import org.cryptomator.cryptofs.health.api.CheckFailed;
import org.cryptomator.cryptofs.health.api.CommonDetailKeys;
import org.cryptomator.cryptofs.health.api.DiagnosticResult;
import org.cryptomator.cryptolib.api.Cryptor;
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
import java.nio.ByteBuffer;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystem;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributeView;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;

import static org.cryptomator.cryptofs.health.shortened.ShortenedNamesCheck.DirVisitor.SyntaxResult.VALID;

public class ShortenedNamesCheckTest {

	private FileSystem fs;
	private Path dataRoot;

	@BeforeEach
	public void setup() {
		fs = Jimfs.newFileSystem(Configuration.unix());
		dataRoot = fs.getPath("/d");
	}

	@AfterEach
	public void teardown() throws IOException {
		fs.close();
	}

	@Nested
	@DisplayName("DirVisitor")
	public class Visitor {

		private Consumer<DiagnosticResult> resultsCollector;
		private ShortenedNamesCheck.DirVisitor visitor;

		@BeforeEach
		public void setup() {
			resultsCollector = Mockito.mock(Consumer.class);
			visitor = new ShortenedNamesCheck.DirVisitor(resultsCollector);
		}

		@Test
		@DisplayName("dirs ending with c9s are visited and closer looked at")
		public void testC9sDirsAreVisited() throws IOException {
			Path p = dataRoot.resolve("AA/zzzz/bar=.c9s");
			Files.createDirectories(p);

			var visitorSpy = Mockito.spy(visitor);
			Files.walkFileTree(dataRoot, Set.of(), 3, visitorSpy);

			Mockito.verify(visitorSpy).visitFile(Mockito.eq(p), Mockito.any());
			Mockito.verify(visitorSpy).checkShortenedName(p);
		}

		@Test
		@DisplayName("dir with name.c9s and matching long/short names produces valid result")
		public void testExistingNamesFileAndMatchingNamesProducesValidResult() throws IOException {
			String longName = "veryLongButNotTooLongName";
			Path dir = dataRoot.resolve("AA/zzzz/shortName.c9s");
			Path nameFile = dir.resolve("name.c9s");
			Files.createDirectories(dir);
			Files.writeString(nameFile, longName, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);

			var visitorSpy = Mockito.spy(visitor);
			Mockito.doReturn("shortName.c9s").when(visitorSpy).deflate(longName);
			Mockito.doReturn(VALID).when(visitorSpy).checkSyntax(longName);

			visitorSpy.checkShortenedName(dir);
			ArgumentCaptor<DiagnosticResult> resultCaptor = ArgumentCaptor.forClass(DiagnosticResult.class);
			Mockito.verify(resultsCollector).accept(resultCaptor.capture());
			MatcherAssert.assertThat(resultCaptor.getValue(), Matchers.instanceOf(ValidShortenedFile.class));
		}

		@Test
		@DisplayName("dir with missing name.c9s produces missing result")
		public void testMissingNamesFileProducesMissingResult() throws IOException {
			Path dir = dataRoot.resolve("AA/zzzz/shortName.c9s");
			Files.createDirectories(dir);

			visitor.checkShortenedName(dir);
			ArgumentCaptor<DiagnosticResult> resultCaptor = ArgumentCaptor.forClass(DiagnosticResult.class);
			Mockito.verify(resultsCollector).accept(resultCaptor.capture());
			MatcherAssert.assertThat(resultCaptor.getValue(), Matchers.instanceOf(MissingLongName.class));
		}

		@Test
		@DisplayName("dir with too big name.c9s produces obese result")
		public void testTooBigNamesFileProducesObeseResult() throws IOException {
			Path dir = dataRoot.resolve("AA/zzzz/shortName.c9s");
			Path obeseFile = dir.resolve("name.c9s");
			Files.createDirectories(dir);
			byte[] content = new byte[1024];
			try (var ch = Files.newByteChannel(obeseFile, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
				//truncate is no-op on jimFs RegularFile
				for (int i = 0; i < 11; i++) {
					ch.write(ByteBuffer.wrap(content));
				}
			}

			visitor.checkShortenedName(dir);
			ArgumentCaptor<DiagnosticResult> resultCaptor = ArgumentCaptor.forClass(DiagnosticResult.class);
			Mockito.verify(resultsCollector).accept(resultCaptor.capture());
			MatcherAssert.assertThat(resultCaptor.getValue(), Matchers.instanceOf(ObeseNameFile.class));
		}

		@Test
		@DisplayName("dir with mismatching long and short names produces mismatch result")
		public void testMismatchingNamesProducesMismatchResult() throws IOException {
			String longName = "veryLongButNotTooLongName";
			Path dir = dataRoot.resolve("AA/zzzz/shortName.c9s");
			Path nameFile = dir.resolve("name.c9s");
			Files.createDirectories(dir);
			Files.writeString(nameFile, longName, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);

			var visitorSpy = Mockito.spy(visitor);
			Mockito.doReturn("otherName.c9s").when(visitorSpy).deflate(longName);
			Mockito.doReturn(VALID).when(visitorSpy).checkSyntax(longName);

			visitorSpy.checkShortenedName(dir);
			ArgumentCaptor<DiagnosticResult> resultCaptor = ArgumentCaptor.forClass(DiagnosticResult.class);
			Mockito.verify(resultsCollector).accept(resultCaptor.capture());
			MatcherAssert.assertThat(resultCaptor.getValue(), Matchers.instanceOf(LongShortNamesMismatch.class));
		}

		@Test
		@DisplayName("dir with non base64url content in name.c9s produces illegal encoding result")
		public void testNonBase64URLCharsInNameFileProducesIllegalEncodingResult() throws IOException {
			String longName = "Bug##121\0\0\0";
			Path dir = dataRoot.resolve("AA/zzzz/shortName.c9s");
			Path nameFile = dir.resolve("name.c9s");
			Files.createDirectories(dir);
			Files.writeString(nameFile, longName, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);

			visitor.checkShortenedName(dir);
			ArgumentCaptor<DiagnosticResult> resultCaptor = ArgumentCaptor.forClass(DiagnosticResult.class);
			Mockito.verify(resultsCollector).accept(resultCaptor.capture());
			MatcherAssert.assertThat(resultCaptor.getValue(), Matchers.instanceOf(NotDecodableLongName.class));
		}

		@Test
		@DisplayName("dir with non base64url content in name.c9s produces illegal encoding result")
		public void testNameFileWithTrailingNullBytesProducesIllegalEncodingResult() throws IOException {
			String longName = "VGhpc0lzQVRlc3Q.c9r\0\0\u0002\0"; //" base64url("ThisIsATest") + ".c9r" + "\0\0\0"

			Path dir = dataRoot.resolve("AA/zzzz/shortName.c9s");
			Path nameFile = dir.resolve("name.c9s");
			Files.createDirectories(dir);
			Files.writeString(nameFile, longName, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);

			visitor.checkShortenedName(dir);
			ArgumentCaptor<DiagnosticResult> resultCaptor = ArgumentCaptor.forClass(DiagnosticResult.class);
			Mockito.verify(resultsCollector).accept(resultCaptor.capture());
			MatcherAssert.assertThat(resultCaptor.getValue(), Matchers.instanceOf(TrailingBytesInNameFile.class));
		}

	}

	@Nested
	@DisplayName("check()")
	public class Check {

		private List<DiagnosticResult> runCheck(Path pathToVault) {
			Consumer<DiagnosticResult> collector = Mockito.mock(Consumer.class);
			new ShortenedNamesCheck().check(pathToVault, Mockito.mock(VaultConfig.class), Mockito.mock(Masterkey.class), Mockito.mock(Cryptor.class), collector);
			ArgumentCaptor<DiagnosticResult> resultCaptor = ArgumentCaptor.forClass(DiagnosticResult.class);
			Mockito.verify(collector, Mockito.atLeast(0)).accept(resultCaptor.capture());
			return resultCaptor.getAllValues();
		}

		private void assertCheckFailed(List<DiagnosticResult> results, Throwable expectedCause, Path expectedPath) {
			MatcherAssert.assertThat(results, Matchers.hasSize(1));
			var failed = (CheckFailed) results.get(0);
			MatcherAssert.assertThat(failed.getCause().orElseThrow(), Matchers.sameInstance(expectedCause));
			MatcherAssert.assertThat(failed.getEncryptedPath().orElseThrow(), CoreMatchers.is(expectedPath));
			MatcherAssert.assertThat(failed.details(), Matchers.hasEntry(CommonDetailKeys.ENCRYPTED_PATH, expectedPath.toString()));
			MatcherAssert.assertThat(failed.toString(), CoreMatchers.is("Check failed: Traversal of data dir failed. See log for details."));
		}

		@Test
		@DisplayName("failing read of name.c9s produces CheckFailed with cause and encrypted path")
		public void testReadFailureProducesCheckFailedWithCauseAndPath() throws IOException {
			var dir = dataRoot.resolve("AA/zzzz/shortName.c9s");
			var nameFile = dir.resolve("name.c9s");
			Files.createDirectories(dir);
			Files.writeString(nameFile, "VGhpc0lzQVRlc3Q.c9r");
			var simulated = new IOException("simulated");
			List<DiagnosticResult> results;
			try (var files = Mockito.mockStatic(Files.class, Mockito.CALLS_REAL_METHODS)) {
				files.when(() -> Files.readString(nameFile)).thenThrow(simulated);
				results = runCheck(fs.getPath("/"));
			}

			assertCheckFailed(results, simulated, nameFile);
		}

		@Test
		@DisplayName("failing attribute read of name.c9s produces CheckFailed with cause and encrypted path")
		public void testAttributeFailureProducesCheckFailedWithCauseAndPath() throws IOException {
			var dir = dataRoot.resolve("AA/zzzz/shortName.c9s");
			var nameFile = dir.resolve("name.c9s");
			Files.createDirectories(dir);
			var simulated = new AccessDeniedException("simulated");
			var view = Mockito.mock(BasicFileAttributeView.class);
			Mockito.when(view.readAttributes()).thenThrow(simulated);
			List<DiagnosticResult> results;
			try (var files = Mockito.mockStatic(Files.class, Mockito.CALLS_REAL_METHODS)) {
				files.when(() -> Files.getFileAttributeView(nameFile, BasicFileAttributeView.class, LinkOption.NOFOLLOW_LINKS)).thenReturn(view);
				results = runCheck(fs.getPath("/"));
			}

			assertCheckFailed(results, simulated, nameFile);
		}

		@Test
		@DisplayName("missing name.c9s still produces MissingLongName and no CheckFailed")
		public void testMissingNameFileProducesMissingLongName() throws IOException {
			Files.createDirectories(dataRoot.resolve("AA/zzzz/shortName.c9s"));

			var results = runCheck(fs.getPath("/"));

			MatcherAssert.assertThat(results, Matchers.contains(Matchers.instanceOf(MissingLongName.class)));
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
		@DisplayName("visitFileFailed rethrows the exception and records the path")
		public void testVisitFileFailedRecordsPath() {
			var visitor = new ShortenedNamesCheck.DirVisitor(Mockito.mock(Consumer.class));
			var file = dataRoot.resolve("AA");
			var exception = new IOException("simulated");

			var thrown = Assertions.assertThrows(IOException.class, () -> visitor.visitFileFailed(file, exception));

			MatcherAssert.assertThat(thrown, Matchers.sameInstance(exception));
			MatcherAssert.assertThat(visitor.failedPath, CoreMatchers.is(file));
		}
	}
}
