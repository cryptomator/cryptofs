package org.cryptomator.cryptofs.dir;

import org.cryptomator.cryptofs.CiphertextDirectory;
import org.cryptomator.cryptofs.CryptoPath;
import org.cryptomator.cryptofs.CryptoPathMapper;
import org.cryptomator.cryptofs.common.Constants;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.Mockito;

import java.io.IOException;
import java.nio.file.ClosedFileSystemException;
import java.nio.file.DirectoryStream;
import java.nio.file.DirectoryStream.Filter;
import java.nio.file.FileSystem;
import java.nio.file.Path;
import java.nio.file.spi.FileSystemProvider;
import java.time.Duration;
import java.util.ArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class DirectoryStreamFactoryTest {

	private final FileSystem fileSystem = mock(FileSystem.class, "fs");
	private final FileSystemProvider provider = mock(FileSystemProvider.class, "provider");
	private final CryptoPathMapper cryptoPathMapper = mock(CryptoPathMapper.class);
	private final DirectoryStreamComponent directoryStreamComp = mock(DirectoryStreamComponent.class);
	private final DirectoryStreamComponent.Factory directoryStreamFactory = mock(DirectoryStreamComponent.Factory.class);

	private final DirectoryStreamFactory inTest = new DirectoryStreamFactory(cryptoPathMapper, directoryStreamFactory);

	@SuppressWarnings("unchecked")

	@BeforeEach
	public void setup() throws IOException {
		when(directoryStreamFactory.create(any(),any(),any(),any(),any())).thenReturn(directoryStreamComp);
		when(directoryStreamComp.directoryStream()).then(invocation -> mock(CryptoDirectoryStream.class));
		when(fileSystem.provider()).thenReturn(provider);
	}

	@SuppressWarnings("unchecked")
	@Test
	public void testNewDirectoryStreamCreatesDirectoryStream() throws IOException {
		CryptoPath path = mock(CryptoPath.class);
		Filter<? super Path> filter = mock(Filter.class);
		String dirId = "dirIdAbc";
		Path dirPath = mock(Path.class, "dirAbc");
		when(dirPath.getFileSystem()).thenReturn(fileSystem);
		when(cryptoPathMapper.getCiphertextDir(path)).thenReturn(new CiphertextDirectory(dirId, dirPath));
		DirectoryStream<Path> stream = mock(DirectoryStream.class);
		when(provider.newDirectoryStream(same(dirPath), any())).thenReturn(stream);

		DirectoryStream<Path> directoryStream = inTest.newDirectoryStream(path, filter);

		assertNotNull(directoryStream);
	}

	@SuppressWarnings("unchecked")
	@Test
	public void testCloseClosesAllNonClosedDirectoryStreams() throws IOException {
		Filter<? super Path> filter = mock(Filter.class);
		CryptoPath pathA = mock(CryptoPath.class, "pathA");
		CryptoPath pathB = mock(CryptoPath.class, "pathB");
		Path dirPathA = mock(Path.class, "dirPathA");
		when(dirPathA.getFileSystem()).thenReturn(fileSystem);
		Path dirPathB = mock(Path.class, "dirPathB");
		when(dirPathB.getFileSystem()).thenReturn(fileSystem);
		when(cryptoPathMapper.getCiphertextDir(pathA)).thenReturn(new CiphertextDirectory("dirIdA", dirPathA));
		when(cryptoPathMapper.getCiphertextDir(pathB)).thenReturn(new CiphertextDirectory("dirIdB", dirPathB));
		DirectoryStream<Path> streamA = mock(DirectoryStream.class, "streamA");
		DirectoryStream<Path> streamB = mock(DirectoryStream.class, "streamB");
		when(provider.newDirectoryStream(same(dirPathA), any())).thenReturn(streamA);
		when(provider.newDirectoryStream(same(dirPathB), any())).thenReturn(streamB);

		inTest.newDirectoryStream(pathA, filter);
		inTest.newDirectoryStream(pathB, filter);

		inTest.close();

		verify(streamA).close();
		verify(streamB).close();
	}

	@SuppressWarnings("unchecked")
	@Test
	public void testNewDirectoryStreamAfterClosedThrowsClosedFileSystemException() throws IOException {
		CryptoPath path = mock(CryptoPath.class);
		Filter<? super Path> filter = mock(Filter.class);

		inTest.close();

		Assertions.assertThrows(ClosedFileSystemException.class, () -> {
			inTest.newDirectoryStream(path, filter);
		});
		verify(cryptoPathMapper, Mockito.never()).getCiphertextDir(path);
	}

	@SuppressWarnings("unchecked")
	@Test
	public void testCloseIsNotBlockedByPendingDirectoryResolution() throws Exception {
		CryptoPath path = mock(CryptoPath.class);
		Filter<? super Path> filter = mock(Filter.class);
		var resolutionEntered = new CountDownLatch(1);
		var resolutionMayFinish = new CountDownLatch(1);
		Path dirPath = mock(Path.class, "dirAbc");
		Mockito.doAnswer(_ -> {
			resolutionEntered.countDown();
			resolutionMayFinish.await();
			return new CiphertextDirectory("dirIdAbc", dirPath);
		}).when(cryptoPathMapper).getCiphertextDir(path);

		Assertions.assertTimeoutPreemptively(Duration.ofSeconds(5), () -> {
			try (var executor = Executors.newSingleThreadExecutor()) {
				var streamCreation = executor.submit(() -> inTest.newDirectoryStream(path, filter));
				resolutionEntered.await();

				inTest.close();
				resolutionMayFinish.countDown();

				var e = Assertions.assertThrows(ExecutionException.class, streamCreation::get);
				Assertions.assertInstanceOf(ClosedFileSystemException.class, e.getCause());
			}
		});
	}

	@SuppressWarnings("unchecked")
	@Test
	public void testCloseToleratesDirectoryStreamClosedByAnotherThread() throws Exception {
		CryptoPath path = mock(CryptoPath.class);
		Filter<? super Path> filter = mock(Filter.class);
		Path dirPath = mock(Path.class, "dirAbc");
		when(dirPath.getFileSystem()).thenReturn(fileSystem);
		when(cryptoPathMapper.getCiphertextDir(path)).thenReturn(new CiphertextDirectory("dirIdAbc", dirPath));
		when(provider.newDirectoryStream(same(dirPath), any())).then(_ -> mock(DirectoryStream.class));
		var streams = new ArrayList<CryptoDirectoryStream>();
		var onCloseCallbacks = new ArrayList<Consumer<CryptoDirectoryStream>>();
		when(directoryStreamFactory.create(any(), any(), any(), any(), any())).thenAnswer(invocation -> {
			var stream = mock(CryptoDirectoryStream.class);
			var component = mock(DirectoryStreamComponent.class);
			doReturn(stream).when(component).directoryStream();
			streams.add(stream);
			onCloseCallbacks.add(invocation.getArgument(4));
			return component;
		});
		inTest.newDirectoryStream(path, filter);
		inTest.newDirectoryStream(path, filter);
		// while close() closes the first stream, another thread closes the other stream, which unregisters itself via its onClose callback
		var otherStreamClosed = new AtomicBoolean();
		for (var stream : streams) {
			doAnswer(invocation -> {
				if (otherStreamClosed.compareAndSet(false, true)) {
					int other = invocation.getMock() == streams.get(0) ? 1 : 0;
					var otherThread = new Thread(() -> onCloseCallbacks.get(other).accept(streams.get(other)));
					otherThread.start();
					otherThread.join();
				}
				return null;
			}).when(stream).close();
		}

		Assertions.assertDoesNotThrow(inTest::close);
		Assertions.assertTrue(otherStreamClosed.get());
	}

	@DisplayName("CiphertextDirStream only contains files with names at least 26 chars long and ending with .c9r, .c9s or .c9u")
	@ParameterizedTest
	@MethodSource("provideFilterExamples")
	public void testCiphertextDirStreamFilter(String fileName, boolean expected) {
		Path p = Mockito.mock(Path.class);
		Mockito.when(p.getFileName()).thenReturn(p);
		Mockito.when(p.toString()).thenReturn(fileName);

		boolean actual = inTest.matchesEncryptedContentPattern(p);

		Assertions.assertEquals(expected, actual);
	}

	private static Stream<Arguments> provideFilterExamples() {
		return Stream.of( //
				Arguments.of("b".repeat(Constants.MIN_CIPHER_NAME_LENGTH - 5)+".c9u", false), //
				Arguments.of("b".repeat(Constants.MIN_CIPHER_NAME_LENGTH - 5)+".c9r", false), //
				Arguments.of("b".repeat(Constants.MIN_CIPHER_NAME_LENGTH - 5)+".c9s", false), //
				Arguments.of("a".repeat(Constants.MIN_CIPHER_NAME_LENGTH - 4)+".c9r", true), //
				Arguments.of("a".repeat(Constants.MIN_CIPHER_NAME_LENGTH - 4)+".c9s", true), //
				Arguments.of("a".repeat(Constants.MIN_CIPHER_NAME_LENGTH - 4)+".c9u", true));
	}

}
