package org.cryptomator.cryptofs.fh;

import com.google.common.jimfs.Configuration;
import com.google.common.jimfs.Jimfs;
import org.cryptomator.cryptofs.CryptoPath;
import org.cryptomator.cryptofs.event.FileWriteConflictEvent;
import org.cryptomator.cryptofs.event.FilesystemEvent;
import org.cryptomator.cryptolib.api.Cryptor;
import org.cryptomator.cryptolib.api.CryptorProvider;
import org.cryptomator.cryptolib.api.Masterkey;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileSystem;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Optional;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

import static java.nio.file.StandardOpenOption.READ;
import static java.nio.file.StandardOpenOption.WRITE;
import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.after;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class CiphertextWriteGuardTest {

	private static final FileTime FOREIGN_TIME = FileTime.from(Instant.parse("2031-03-04T05:06:07Z"));
	private static final FileTime VIEW_TIME = FileTime.from(Instant.parse("2029-01-02T03:04:05Z"));
	private static final FileTime HEADER_TIME = FileTime.from(Instant.parse("2028-12-31T01:02:03Z")); // set by the file system for the header write
	private static final FileTime CLOSE_TIME = FileTime.from(Instant.parse("2030-02-03T04:05:06Z"));

	private final Cryptor cryptor = CryptorProvider.forScheme(CryptorProvider.Scheme.SIV_GCM).provide(new Masterkey(new byte[64]), new SecureRandom());
	private final int headerSize = cryptor.fileHeaderCryptor().headerSize();
	private final int ciphertextChunkSize = cryptor.fileContentCryptor().ciphertextChunkSize();
	private final int cleartextChunkSize = cryptor.fileContentCryptor().cleartextChunkSize();
	@SuppressWarnings("unchecked")
	private final Consumer<FilesystemEvent> eventConsumer = mock(Consumer.class);
	private final ChunkIO chunkIO = new ChunkIO();
	private final AtomicLong fileSize = new AtomicLong();
	private final AtomicReference<Instant> lastModified = new AtomicReference<>(Instant.ofEpochMilli(1));

	private FileSystem fileSystem;
	private Path path;
	private AtomicReference<Path> currentPath;
	private FileHeaderHolder headerHolder;
	private FileChannel channel;
	private CiphertextWriteGuard inTest;

	@BeforeEach
	void setup() throws IOException {
		fileSystem = Jimfs.newFileSystem(Configuration.unix());
		path = fileSystem.getPath("/file");
		currentPath = new AtomicReference<>(path);
		headerHolder = new FileHeaderHolder(cryptor, currentPath);
		headerHolder.createNew();
		var header = new byte[headerSize];
		headerHolder.getEncrypted().duplicate().rewind().get(header);
		Files.write(path, header);
		channel = FileChannel.open(path, READ, WRITE);
		writeRaw(chunkPosition(0), filled(1));
		writeRaw(chunkPosition(1), filled(2));
		chunkIO.registerChannel(channel, true);
		fileSize.set(2L * cleartextChunkSize);
		inTest = newGuard();
		inTest.seedSize(channel.size());
		inTest.beforeWrite(channel);
		lastModified.set(Instant.ofEpochMilli(1)); // the time of the edit the admission was for
		inTest.observe(0, ByteBuffer.wrap(filled(1)));
		inTest.observe(1, ByteBuffer.wrap(filled(2)));
	}

	@AfterEach
	void tearDown() throws IOException {
		channel.close();
		fileSystem.close();
	}

	private CiphertextWriteGuard newGuard() {
		return newGuard(new ModificationTimeResolution(Optional.empty()));
	}

	private CiphertextWriteGuard newGuard(ModificationTimeResolution modificationTimeResolution) {
		return newGuard(lastModified, modificationTimeResolution);
	}

	private CiphertextWriteGuard newGuard(AtomicReference<Instant> lastModified, ModificationTimeResolution modificationTimeResolution) {
		return new CiphertextWriteGuard(cryptor, chunkIO, headerHolder, fileSize, lastModified, eventConsumer, currentPath, new AtomicReference<CryptoPath>(), modificationTimeResolution);
	}

	private byte[] filled(int value) {
		var bytes = new byte[ciphertextChunkSize];
		Arrays.fill(bytes, (byte) value);
		return bytes;
	}

	private long chunkPosition(long chunkIndex) {
		return headerSize + chunkIndex * ciphertextChunkSize;
	}

	private void writeRaw(long position, byte[] bytes) throws IOException {
		var buffer = ByteBuffer.wrap(bytes);
		while (buffer.hasRemaining()) {
			channel.write(buffer, position + buffer.position());
		}
	}

	private void save(long chunkIndex, int value) throws IOException {
		var ciphertext = ByteBuffer.wrap(filled(value));
		long position = chunkPosition(chunkIndex);
		inTest.guardedSave(chunkIndex, position, ciphertext, target -> {
			while (ciphertext.hasRemaining()) {
				target.write(ciphertext, position + ciphertext.position());
			}
		});
	}

	private void tornSave(long chunkIndex, int value, int completedBytes) {
		var ciphertext = ByteBuffer.wrap(filled(value));
		long position = chunkPosition(chunkIndex);
		var failure = assertThrows(IOException.class, () -> inTest.guardedSave(chunkIndex, position, ciphertext, target -> {
			target.write(ciphertext.duplicate().limit(completedBytes), position);
			ciphertext.position(completedBytes);
			throw new IOException("torn write");
		}));
		assertEquals("torn write", failure.getMessage());
	}

	private byte[] storedChunk(long chunkIndex) throws IOException {
		var buffer = ByteBuffer.allocate(ciphertextChunkSize);
		channel.read(buffer, chunkPosition(chunkIndex));
		return Arrays.copyOf(buffer.array(), buffer.position());
	}

	@ParameterizedTest(name = "{0} bytes written")
	@ValueSource(ints = {10, 100}) // fewer and more than the compared edge
	@DisplayName("a torn save is no conflict and succeeds on retry")
	void testTornSaveRetries(int completedBytes) throws IOException {
		inTest.markUnsaved(0);
		tornSave(0, 9, completedBytes);

		save(0, 9);

		assertFalse(inTest.isConflicted());
		assertArrayEquals(filled(9), storedChunk(0));
		verify(eventConsumer, never()).accept(any());
	}

	@Test
	@DisplayName("a foreign change after a torn save is refused, with one event")
	void testForeignChangeAfterTornSaveIsRefused() throws IOException {
		inTest.markUnsaved(0);
		tornSave(0, 9, 100);
		writeRaw(chunkPosition(0), new byte[]{42});

		assertThrows(FileSystemException.class, () -> save(0, 9));
		assertThrows(FileSystemException.class, () -> save(1, 9));

		assertTrue(inTest.isConflicted());
		assertEquals(42, storedChunk(0)[0]);
		assertArrayEquals(filled(2), storedChunk(1));
		verify(eventConsumer, timeout(5000)).accept(any(FileWriteConflictEvent.class));
		verify(eventConsumer, after(100)).accept(any());
	}

	@Test
	@DisplayName("a torn save of an evicted chunk extending the file is no conflict for the next save")
	void testTornSaveOfEvictedChunkIsNoConflict() throws IOException {
		inTest.markUnsaved(2);
		tornSave(2, 9, 100);
		inTest.forget(2);

		save(0, 9);

		assertFalse(inTest.isConflicted());
		assertArrayEquals(filled(9), storedChunk(0));
	}

	@Test
	@DisplayName("a header write is refused if the new file already has content")
	void testHeaderWriteOverForeignContent() throws IOException {
		var before = Files.readAllBytes(path);

		assertThrows(FileSystemException.class, () -> inTest.guardedHeaderWrite(channel, () -> writeRaw(0, new byte[headerSize])));

		assertTrue(inTest.isConflicted());
		assertArrayEquals(before, Files.readAllBytes(path));
	}

	@Test
	@DisplayName("a failed header write doesn't clear the file, as another writer may have put content there")
	void testFailedHeaderWriteLeavesContent() throws IOException {
		channel.truncate(0);
		var failure = new IOException("disk full");

		var thrown = assertThrows(IOException.class, () -> inTest.guardedHeaderWrite(channel, () -> {
			writeRaw(0, new byte[10]);
			throw failure;
		}));

		assertSame(failure, thrown);
		assertEquals(10, channel.size());
	}

	@Test
	@DisplayName("a save is refused if the header on disk changed")
	void testChangedHeaderRefusesSave() throws IOException {
		writeRaw(0, new byte[headerSize]);

		assertThrows(FileSystemException.class, () -> save(0, 9));

		assertArrayEquals(filled(1), storedChunk(0));
	}

	@Test
	@DisplayName("a save is refused if the raw size changed")
	void testChangedSizeRefusesSave() throws IOException {
		writeRaw(chunkPosition(2), filled(3));

		assertThrows(FileSystemException.class, () -> save(0, 9));

		assertArrayEquals(filled(1), storedChunk(0));
	}

	@Test
	@DisplayName("a chunk seen as absent is refused once another writer filled it")
	void testFilledAbsentChunkRefusesSave() throws IOException {
		inTest.observe(3, ByteBuffer.allocate(0));
		save(4, 5); // leaves a hole of zeros at chunk 3
		writeRaw(chunkPosition(3), new byte[]{42});

		assertThrows(FileSystemException.class, () -> save(3, 9));

		assertEquals(42, storedChunk(3)[0]);
	}

	@Test
	@DisplayName("the conflict event is delivered on another thread than the one that found the conflict")
	void testConflictEventOnOwnThread() throws IOException {
		var deliveringThread = new AtomicReference<Thread>();
		doAnswer(invocation -> {
			deliveringThread.set(Thread.currentThread());
			return null;
		}).when(eventConsumer).accept(any());
		writeRaw(0, new byte[headerSize]);

		assertThrows(FileSystemException.class, () -> save(0, 9));

		await().atMost(Duration.ofSeconds(5)).until(() -> deliveringThread.get() != null);
		assertNotSame(Thread.currentThread(), deliveringThread.get());
	}

	@Test
	@DisplayName("a truncate is refused if the raw size changed")
	void testChangedSizeRefusesTruncate() throws IOException {
		writeRaw(chunkPosition(2), filled(3));
		long foreignSize = channel.size();

		assertThrows(FileSystemException.class, () -> inTest.guardedTruncate(headerSize, channel));

		assertEquals(foreignSize, channel.size());
	}

	@Test
	@DisplayName("a truncate past the raw end changes nothing, so that a later save isn't refused")
	void testTruncatePastEndKeepsExpectedSize() throws IOException {
		long rawSize = channel.size();

		inTest.guardedTruncate(rawSize + ciphertextChunkSize, channel);

		save(0, 9);
		assertFalse(inTest.isConflicted());
		assertEquals(rawSize, channel.size());
		assertArrayEquals(filled(9), storedChunk(0));
	}

	@Test
	@DisplayName("a gap write after an adopted shrink waits for a save that holds the lock, then is refused")
	void testGapWriteWaitsForSave() throws IOException {
		channel.truncate(chunkPosition(1));
		assertTrue(inTest.beforeWrite(channel)); // adopts the shrink
		var gapWrite = new FutureTask<Void>(() -> {
			inTest.beforeGapWrite();
			return null;
		});
		var refusedDuringSave = new AtomicBoolean();
		var ciphertext = ByteBuffer.wrap(filled(9));
		long position = chunkPosition(0);

		assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
			inTest.guardedSave(0, position, ciphertext, target -> {
				var gapWriting = Thread.ofPlatform().start(gapWrite);
				await().atMost(Duration.ofSeconds(5)).until(() -> gapWriting.getState() == Thread.State.WAITING || gapWrite.isDone());
				refusedDuringSave.set(gapWrite.isDone());
				while (ciphertext.hasRemaining()) {
					target.write(ciphertext, position + ciphertext.position());
				}
			});
			var refusal = assertThrows(ExecutionException.class, () -> gapWrite.get(5, TimeUnit.SECONDS));
			assertInstanceOf(FileSystemException.class, refusal.getCause());
		});

		assertFalse(refusedDuringSave.get());
		assertArrayEquals(filled(9), storedChunk(0));
	}

	@Test
	@DisplayName("with nothing unsaved, a valid new size is adopted")
	void testBeforeWriteAdoptsValidSize() throws IOException {
		writeRaw(chunkPosition(2), filled(3));

		inTest.beforeWrite(channel);

		assertFalse(inTest.isConflicted());
		assertEquals(3L * cleartextChunkSize, fileSize.get());
	}

	@Test
	@DisplayName("with unsaved data, a new size is a conflict")
	void testBeforeWriteWithUnsavedDataRefusesNewSize() throws IOException {
		inTest.markUnsaved(0);
		writeRaw(chunkPosition(2), filled(3));

		assertThrows(FileSystemException.class, () -> inTest.beforeWrite(channel));

		assertEquals(2L * cleartextChunkSize, fileSize.get());
	}

	@Test
	@DisplayName("a completed save clears its unsaved mark, so that a later new size is adopted")
	void testCompletedSaveClearsUnsavedMark() throws IOException {
		inTest.markUnsaved(0);
		save(0, 9);
		writeRaw(chunkPosition(2), filled(3));

		assertTrue(inTest.beforeWrite(channel));

		assertEquals(3L * cleartextChunkSize, fileSize.get());
	}

	@Test
	@DisplayName("a new size that no chunks can add up to is a conflict")
	void testBeforeWriteRefusesInvalidSize() throws IOException {
		writeRaw(chunkPosition(2), new byte[ciphertextChunkSize - cleartextChunkSize]);

		assertThrows(FileSystemException.class, () -> inTest.beforeWrite(channel));
	}

	@Test
	@DisplayName("a save completing while a read samples the raw size causes no false EOF")
	void testSaveDuringReadableSizeGivesNoFalseEof() throws IOException {
		inTest.markUnsaved(2);
		FileChannel reading = mock(FileChannel.class);
		when(reading.size()).thenAnswer(invocation -> {
			long sizeBeforeSave = channel.size();
			save(2, 3);
			return sizeBeforeSave;
		});

		long readable = inTest.readableSize(reading, 3L * cleartextChunkSize);

		assertEquals(3L * cleartextChunkSize, readable);
	}

	@Test
	@DisplayName("a raw size below the last save drops unsaved chunks from the read bound")
	void testShrunkenFileDropsUnsavedFromBound() throws IOException {
		inTest.markUnsaved(1);
		channel.truncate(chunkPosition(1));

		long readable = inTest.readableSize(channel, 2L * cleartextChunkSize);

		assertEquals(cleartextChunkSize, readable);
	}

	@Test
	@DisplayName("once conflicted, unsaved chunks no longer extend the read bound")
	void testConflictDropsUnsavedFromBound() throws IOException {
		inTest.markUnsaved(2);
		writeRaw(0, new byte[headerSize]);
		assertThrows(FileSystemException.class, () -> save(0, 9));

		long readable = inTest.readableSize(channel, 3L * cleartextChunkSize);

		assertEquals(2L * cleartextChunkSize, readable);
	}

	@Test
	@DisplayName("a foreign time change before an own save keeps that save's time from being persisted, but not a later save's")
	void testForeignTimeBeforeSaveBlocksPersisting() throws IOException {
		Files.setLastModifiedTime(path, FOREIGN_TIME);

		save(0, 9);

		assertNull(persistedModifiedTime());
		save(1, 9);
		assertEquals(FileTime.fromMillis(1), persistedModifiedTime());
	}

	@Test
	@DisplayName("a time set through the view clears a foreign time change, so that a later own save's time persists")
	void testViewTimeClearsForeignTimeChange() throws IOException {
		Files.setLastModifiedTime(path, FOREIGN_TIME);
		save(0, 9);

		inTest.persistViewTimes(path, VIEW_TIME, () -> Files.setLastModifiedTime(path, VIEW_TIME));

		assertEquals(VIEW_TIME.toInstant(), lastModified.get());
		lastModified.set(Instant.ofEpochMilli(1)); // the time of the later save's edit
		save(1, 9);
		assertEquals(FileTime.fromMillis(1), persistedModifiedTime());
	}

	@Test
	@DisplayName("a time set through the view on a path the file moved away from is written, but becomes neither its time nor its time baseline")
	void testViewTimeAfterMoveIsNotAdopted() throws IOException {
		save(0, 9);
		var moved = fileSystem.getPath("/moved");
		Files.move(path, moved);
		currentPath.set(moved);
		Files.write(path, new byte[0]); // a replacement at the path the view resolved
		Files.setLastModifiedTime(moved, FOREIGN_TIME);

		inTest.persistViewTimes(path, VIEW_TIME, () -> Files.setLastModifiedTime(path, VIEW_TIME));

		assertEquals(VIEW_TIME, Files.getLastModifiedTime(path));
		assertEquals(Instant.ofEpochMilli(1), lastModified.get());
		assertNull(persistedModifiedTime()); // closing doesn't roll back the moved file's foreign time
	}

	@Test
	@DisplayName("a time set through the view on the file's path stays its own when the file moves during the write")
	void testViewTimeBeforeMoveIsAdopted() throws IOException {
		save(0, 9);
		var moved = fileSystem.getPath("/moved");

		inTest.persistViewTimes(path, VIEW_TIME, () -> {
			Files.setLastModifiedTime(path, VIEW_TIME);
			Files.move(path, moved);
			currentPath.set(moved);
		});

		assertEquals(VIEW_TIME.toInstant(), lastModified.get());
		assertEquals(VIEW_TIME, persistedModifiedTime()); // closing keeps the view time, as it is no foreign change
	}

	@Test
	@DisplayName("a time set through the view on a file detached meanwhile is written, but doesn't become its time")
	void testViewTimeOfDetachedFileIsNotAdopted() throws IOException {
		currentPath.set(null);

		inTest.persistViewTimes(path, VIEW_TIME, () -> Files.setLastModifiedTime(path, VIEW_TIME));

		assertEquals(VIEW_TIME, Files.getLastModifiedTime(path));
		assertEquals(Instant.ofEpochMilli(1), lastModified.get());
	}

	@Test
	@DisplayName("a time set through the view becomes the file's own only once it was written")
	void testFailedViewTimeIsNotAdopted() {
		var failure = assertThrows(IOException.class, () -> inTest.persistViewTimes(path, VIEW_TIME, () -> {
			throw new IOException("fail");
		}));

		assertEquals("fail", failure.getMessage());
		assertEquals(Instant.ofEpochMilli(1), lastModified.get());
	}

	@Test
	@DisplayName("on a file system with a known resolution, a time set through the view becomes the file's own as it was stored")
	void testViewTimeIsAdoptedAsStored() throws IOException {
		inTest = newGuard(ModificationTimeResolutionTest.resolutionOf("FAT32"));
		var set = FileTime.from(VIEW_TIME.toInstant().plusMillis(500));
		var stored = FileTime.from(VIEW_TIME.toInstant().plusSeconds(1)); // Windows rounds up

		inTest.persistViewTimes(path, set, () -> Files.setLastModifiedTime(path, stored));

		assertEquals(stored, inTest.reportedLastModifiedTime(stored));
	}

	@Test
	@DisplayName("on a file system with a known resolution, an unsaved edit after a time set through the view is reported")
	void testEditAfterStoredViewTimeIsReported() throws IOException {
		inTest = newGuard(ModificationTimeResolutionTest.resolutionOf("FAT32"));
		var stored = FileTime.from(VIEW_TIME.toInstant().plusSeconds(1));
		inTest.persistViewTimes(path, VIEW_TIME, () -> Files.setLastModifiedTime(path, stored));

		lastModified.set(Instant.ofEpochMilli(2000)); // the time of the edit

		assertEquals(FileTime.fromMillis(2000), inTest.reportedLastModifiedTime(stored));
	}

	@Test
	@DisplayName("a reader sees the stored time while it gets adopted, also if the same time is set again")
	void testStoredViewTimeIsReportedWhileAdopted() throws IOException {
		var set = FileTime.from(VIEW_TIME.toInstant().plusMillis(500));
		var stored = FileTime.from(VIEW_TIME.toInstant().plusSeconds(1));
		var reported = new ArrayList<FileTime>();
		var observed = spy(lastModified);
		doAnswer(invocation -> {
			reported.add(inTest.reportedLastModifiedTime(stored));
			invocation.callRealMethod();
			reported.add(inTest.reportedLastModifiedTime(stored));
			return null;
		}).when(observed).set(any());
		doAnswer(invocation -> {
			reported.add(inTest.reportedLastModifiedTime(stored));
			return invocation.callRealMethod();
		}).when(observed).compareAndSet(any(), any());
		inTest = newGuard(observed, ModificationTimeResolutionTest.resolutionOf("FAT32"));

		inTest.persistViewTimes(path, set, () -> Files.setLastModifiedTime(path, stored));
		inTest.persistViewTimes(path, set, () -> Files.setLastModifiedTime(path, stored));

		assertEquals(Collections.nCopies(6, stored), reported);
		assertEquals(stored, inTest.reportedLastModifiedTime(stored));
	}

	@ParameterizedTest
	@DisplayName("a reader that loaded the baseline before a time is set through the view doesn't see that time rounded down")
	@ValueSource(strings = {"2029-01-02T03:04:06Z", "2028-05-06T07:08:10Z"}) // the same time as stored now, and another one
	void testStoredViewTimeIsReportedWithOldBaseline(Instant storedBefore) throws IOException {
		var onDiskBefore = FileTime.from(storedBefore);
		var stored = VIEW_TIME.toInstant().plusSeconds(1);
		var observed = spy(lastModified);
		inTest = newGuard(observed, ModificationTimeResolutionTest.resolutionOf("FAT32"));
		inTest.persistViewTimes(path, onDiskBefore, () -> Files.setLastModifiedTime(path, onDiskBefore));
		doAnswer(_ -> {
			var seen = new AtomicReference<Instant>();
			try (var files = mockStatic(Files.class, CALLS_REAL_METHODS)) {
				files.when(() -> Files.getLastModifiedTime(path)).thenAnswer(_ -> {
					seen.set(observed.getPlain()); // as get() is stubbed
					return FileTime.from(stored); // a new object, like real file systems return
				});
				inTest.persistViewTimes(path, VIEW_TIME, () -> {});
			}
			return seen.get();
		}).doCallRealMethod().when(observed).get();

		assertEquals(FileTime.from(stored), inTest.reportedLastModifiedTime(onDiskBefore));
	}

	@Test
	@DisplayName("a time set through the view that the file system replaced while creating the file stays the file's own")
	void testReplacedViewTimeIsKept() throws IOException {
		channel.truncate(0);
		inTest = newGuard(ModificationTimeResolutionTest.resolutionOf("exfat"));
		inTest.persistViewTimes(path, VIEW_TIME, () -> Files.setLastModifiedTime(path, HEADER_TIME));

		inTest.guardedHeaderWrite(channel, () -> {
			writeRaw(0, new byte[headerSize]);
			Files.setLastModifiedTime(path, HEADER_TIME);
		});

		assertEquals(VIEW_TIME, inTest.reportedLastModifiedTime(HEADER_TIME));
		assertEquals(VIEW_TIME, persistedModifiedTime());
	}

	@Test
	@DisplayName("on a file system with a known resolution, a time set through the view that can't be read back is rounded down")
	void testViewTimeIsRoundedIfNotReadBack() throws IOException {
		inTest = newGuard(ModificationTimeResolutionTest.resolutionOf("FAT32"));
		try (var files = mockStatic(Files.class, CALLS_REAL_METHODS)) {
			files.when(() -> Files.getLastModifiedTime(path)).thenThrow(new IOException("fail"));

			inTest.persistViewTimes(path, VIEW_TIME, () -> {});
		}

		assertEquals(VIEW_TIME.toInstant().minusSeconds(1), lastModified.get());
	}

	@Test
	@DisplayName("on a file system without a known resolution, a time set through the view becomes the file's own as it was set")
	void testViewTimeIsAdoptedAsSet() throws IOException {
		var set = FileTime.from(VIEW_TIME.toInstant().plusNanos(123));

		inTest.persistViewTimes(path, set, () -> Files.setLastModifiedTime(path, VIEW_TIME));

		assertEquals(set, inTest.reportedLastModifiedTime(VIEW_TIME));
	}

	@ParameterizedTest
	@DisplayName("an edit while a time set through the view is read back keeps its own time")
	@ValueSource(strings = {"ext4", "FAT32"})
	void testEditDuringViewTimeKeepsItsTime(String fileStoreType) throws IOException {
		inTest = newGuard(ModificationTimeResolutionTest.resolutionOf(fileStoreType));
		var editTime = Instant.ofEpochMilli(2000);
		try (var files = mockStatic(Files.class, CALLS_REAL_METHODS)) {
			files.when(() -> Files.getLastModifiedTime(path)).thenAnswer(_ -> {
				lastModified.set(editTime);
				return VIEW_TIME;
			});

			inTest.persistViewTimes(path, VIEW_TIME, () -> {});
		}

		assertEquals(editTime, lastModified.get());
	}

	@Test
	@DisplayName("persisting the times without a modification time leaves own changes pending")
	void testTimesWithoutModifiedTimeKeepOwnChangesPending() throws IOException {
		save(0, 9);
		var written = new AtomicReference<>(FOREIGN_TIME);

		inTest.persistOwnTimes(false, written::set);

		assertNull(written.get());
		assertEquals(FileTime.fromMillis(1), persistedModifiedTime());
	}

	@Test
	@DisplayName("a conflict that kept the time on disk still keeps an own save's time from being persisted")
	void testConflictKeepingTimeBlocksPersisting() throws IOException {
		save(0, 9);
		var timeAfterSave = Files.getLastModifiedTime(path);
		writeRaw(0, new byte[headerSize]);
		Files.setLastModifiedTime(path, timeAfterSave); // e.g. a sync client keeping the source's time

		assertThrows(FileSystemException.class, () -> save(1, 9));

		assertNull(persistedModifiedTime());
	}

	@Test
	@DisplayName("a failed time write leaves own changes pending, so that a retry still writes the own time")
	void testFailedTimesWriteKeepsOwnChangesPending() throws IOException {
		save(0, 9);

		assertThrows(IOException.class, () -> inTest.persistOwnTimes(true, _ -> {
			throw new IOException("fail");
		}));

		assertEquals(FileTime.fromMillis(1), persistedModifiedTime());
	}

	@Test
	@DisplayName("persisting the times holds the lock across the write, so that no save lands in between")
	void testPersistTimesHoldsLockAcrossWrite() throws IOException, InterruptedException, ExecutionException, TimeoutException {
		var concurrentSave = new FutureTask<Void>(() -> {
			save(1, 9);
			return null;
		});
		var savedDuringWrite = new AtomicBoolean();

		inTest.persistOwnTimes(true, _ -> {
			var saving = Thread.ofPlatform().start(concurrentSave);
			await().atMost(Duration.ofSeconds(5)).until(() -> saving.getState() == Thread.State.WAITING || concurrentSave.isDone());
			savedDuringWrite.set(concurrentSave.isDone());
		});

		concurrentSave.get(5, TimeUnit.SECONDS);
		assertFalse(savedDuringWrite.get());
		assertArrayEquals(filled(9), storedChunk(1));
	}

	@Test
	@DisplayName("a time the file system sets while closing a channel after an own save stays the file's own")
	void testCloseTimeAfterOwnSaveIsOwn() throws IOException {
		save(0, 9);

		inTest.guardedClose(() -> Files.setLastModifiedTime(path, CLOSE_TIME)); // like Windows, which may set the time once a written handle closes

		assertEquals(FileTime.fromMillis(1), persistedModifiedTime());
	}

	@Test
	@DisplayName("a time the file system sets while closing an unwritten new file is set back to the file's own")
	void testCloseTimeOfUnwrittenNewFileIsOwn() throws IOException {
		channel.truncate(0);
		inTest = newGuard();
		inTest.guardedHeaderWrite(channel, () -> {
			writeRaw(0, new byte[headerSize]);
			Files.setLastModifiedTime(path, HEADER_TIME);
		});
		assertEquals(HEADER_TIME, inTest.reportedLastModifiedTime(HEADER_TIME));

		inTest.guardedClose(() -> Files.setLastModifiedTime(path, CLOSE_TIME));

		assertEquals(HEADER_TIME, persistedModifiedTime());
	}

	@Test
	@DisplayName("a time set through the view before the header of a new file is written stays the file's own, also after an admission without a change")
	void testViewTimeBeforeHeaderWriteIsKept() throws IOException {
		channel.truncate(0);
		inTest = newGuard();
		inTest.persistViewTimes(path, VIEW_TIME, () -> Files.setLastModifiedTime(path, VIEW_TIME));

		inTest.guardedHeaderWrite(channel, () -> {
			writeRaw(0, new byte[headerSize]);
			Files.setLastModifiedTime(path, HEADER_TIME);
		});
		inTest.seedSize(headerSize);
		inTest.beforeWrite(channel); // e.g. for TRUNCATE_EXISTING

		assertEquals(VIEW_TIME, inTest.reportedLastModifiedTime(HEADER_TIME));
		assertEquals(VIEW_TIME, persistedModifiedTime());
	}

	@Test
	@DisplayName("a time the file system sets while closing a channel after the own time was persisted is set back to it")
	void testCloseTimeAfterPersistedOwnTimeIsOwn() throws IOException {
		save(0, 9);
		assertEquals(FileTime.fromMillis(1), persistedModifiedTime()); // e.g. force(true) before closing

		inTest.guardedClose(() -> Files.setLastModifiedTime(path, CLOSE_TIME));

		assertEquals(FileTime.fromMillis(1), persistedModifiedTime());
	}

	@Test
	@DisplayName("a close that leaves the time alone leaves nothing to persist once the own time was persisted")
	void testUnchangedCloseTimeAfterPersistedOwnTime() throws IOException {
		save(0, 9);
		assertEquals(FileTime.fromMillis(1), persistedModifiedTime());

		inTest.guardedClose(() -> {});

		assertNull(persistedModifiedTime());
	}

	@Test
	@DisplayName("a foreign time change before closing a channel still keeps an own save's time from being persisted")
	void testForeignTimeBeforeCloseBlocksPersisting() throws IOException {
		save(0, 9);
		Files.setLastModifiedTime(path, FOREIGN_TIME);

		inTest.guardedClose(() -> Files.setLastModifiedTime(path, CLOSE_TIME));

		assertNull(persistedModifiedTime());
	}

	@Test
	@DisplayName("a time the file system sets while closing a channel doesn't restore a save's time that a foreign time change withheld")
	void testCloseTimeAfterWithheldOwnTimeKeepsItWithheld() throws IOException {
		Files.setLastModifiedTime(path, FOREIGN_TIME);
		save(0, 9);
		assertNull(persistedModifiedTime()); // e.g. force(true) before closing

		inTest.guardedClose(() -> Files.setLastModifiedTime(path, CLOSE_TIME));

		assertNull(persistedModifiedTime());
	}

	@Test
	@DisplayName("a time the file system sets while closing a channel after a withheld own time doesn't withhold a later save's time")
	void testCloseTimeAfterWithheldOwnTimeIsNoForeignChange() throws IOException {
		Files.setLastModifiedTime(path, FOREIGN_TIME);
		save(0, 9);
		assertNull(persistedModifiedTime());
		inTest.guardedClose(() -> Files.setLastModifiedTime(path, CLOSE_TIME));

		save(1, 9); // e.g. through another channel of the file

		assertEquals(FileTime.fromMillis(1), persistedModifiedTime());
	}

	@Test
	@DisplayName("a time the file system sets while closing a channel stays the file's own after a persist with nothing pending")
	void testCloseTimeAfterPersistWithNothingPendingIsOwn() throws IOException {
		save(0, 9);
		assertEquals(FileTime.fromMillis(1), persistedModifiedTime());
		assertNull(persistedModifiedTime()); // e.g. another channel's force(true)

		inTest.guardedClose(() -> Files.setLastModifiedTime(path, CLOSE_TIME));

		assertEquals(FileTime.fromMillis(1), persistedModifiedTime());
	}

	@Test
	@DisplayName("a time set through the view after a withheld own time is set back to once the file system sets another while closing a channel")
	void testCloseTimeAfterViewTimeFollowingWithheldOwnTimeIsOwn() throws IOException {
		Files.setLastModifiedTime(path, FOREIGN_TIME);
		save(0, 9);
		assertNull(persistedModifiedTime()); // withholds the save's time, which the view time ends
		inTest.persistViewTimes(path, VIEW_TIME, () -> Files.setLastModifiedTime(path, VIEW_TIME));

		inTest.guardedClose(() -> Files.setLastModifiedTime(path, CLOSE_TIME));

		assertEquals(VIEW_TIME, persistedModifiedTime());
	}

	private FileTime persistedModifiedTime() throws IOException {
		var written = new AtomicReference<FileTime>();
		inTest.persistOwnTimes(true, written::set);
		return written.get();
	}

	@Test
	@DisplayName("an own save may persist its time once")
	void testOwnSaveMayPersistItsTimeOnce() throws IOException {
		save(0, 9);

		assertEquals(FileTime.fromMillis(1), persistedModifiedTime());
		assertNull(persistedModifiedTime());
	}

	@Test
	@DisplayName("the reported modification time is the file's own while the time on disk is the one it last saw")
	void testReportsOwnTimeWhileTimeOnDiskUnchanged() throws IOException {
		var onDisk = Files.getLastModifiedTime(path);

		assertEquals(FileTime.fromMillis(1), inTest.reportedLastModifiedTime(onDisk));
	}

	@Test
	@DisplayName("a reader that loaded the baseline before a save sees the file's own time")
	void testReportsOwnTimeWithBaselineFromBeforeSave() throws IOException {
		Files.setLastModifiedTime(path, VIEW_TIME);
		var observed = spy(lastModified);
		inTest = newGuard(observed, new ModificationTimeResolution(Optional.empty()));
		inTest.seedSize(channel.size());
		inTest.beforeWrite(channel);
		inTest.observe(0, ByteBuffer.wrap(filled(1)));
		observed.set(Instant.ofEpochMilli(1)); // the time of the edit
		doAnswer(invocation -> {
			save(0, 9);
			return invocation.callRealMethod();
		}).doCallRealMethod().when(observed).get();

		assertEquals(FileTime.fromMillis(1), inTest.reportedLastModifiedTime(VIEW_TIME));
	}

	@Test
	@DisplayName("the reported modification time is the one on disk once another process changed it")
	void testReportsForeignTime() throws IOException {
		Files.setLastModifiedTime(path, FOREIGN_TIME);

		assertEquals(FOREIGN_TIME, inTest.reportedLastModifiedTime(FOREIGN_TIME));
	}

	@Test
	@DisplayName("before the file wrote, the reported modification time is the one on disk")
	void testReportsTimeOnDiskBeforeWrite() throws IOException {
		var unwritten = newGuard();
		var onDisk = Files.getLastModifiedTime(path);

		assertEquals(onDisk, unwritten.reportedLastModifiedTime(onDisk));
	}

	@Test
	@DisplayName("an admission that changes nothing reports a time set outside of this file system since the open")
	void testAdmissionWithoutChangeReportsForeignTime() throws IOException {
		var unwritten = newGuard();
		Files.setLastModifiedTime(path, FOREIGN_TIME);

		unwritten.beforeWrite(channel);

		assertEquals(FOREIGN_TIME, unwritten.reportedLastModifiedTime(FOREIGN_TIME));
	}

	@Test
	@DisplayName("an admission after one whose time sample failed keeps the time an edit set in between")
	void testAdmissionAfterFailedSampleKeepsEditTime() throws IOException {
		var unwritten = newGuard();
		currentPath.set(null); // the time can't be read
		unwritten.beforeWrite(channel);
		unwritten.markUnsaved(0);
		lastModified.set(Instant.ofEpochMilli(2)); // the time of the edit the admission was for
		currentPath.set(path);

		unwritten.beforeWrite(channel);

		assertEquals(Instant.ofEpochMilli(2), lastModified.get());
	}

	@Test
	@DisplayName("an admission after one that changed nothing and whose time sample failed takes over the time on disk")
	void testAdmissionAfterFailedSampleWithoutChangeTakesOverTime() throws IOException {
		var unwritten = newGuard();
		currentPath.set(null); // the time can't be read
		unwritten.beforeWrite(channel);
		currentPath.set(path);
		Files.setLastModifiedTime(path, FOREIGN_TIME);

		unwritten.beforeWrite(channel);

		assertEquals(FOREIGN_TIME.toInstant(), lastModified.get());
	}

	@Test
	@DisplayName("a read during a save notices a foreign shrink below the saved size while the save still reads the time on disk")
	void testForeignShrinkWhileSaveReadsTime() throws IOException {
		long sizeBeforeSave = channel.size();
		var readableSize = new AtomicLong(-1);
		inTest.markUnsaved(3); // another chunk not saved yet
		inTest.markUnsaved(2);

		try (var files = mockStatic(Files.class, CALLS_REAL_METHODS)) {
			files.when(() -> Files.getLastModifiedTime(path)).thenAnswer(invocation -> {
				if (channel.size() > sizeBeforeSave) {
					channel.truncate(sizeBeforeSave);
					readableSize.set(inTest.readableSize(channel, 4L * cleartextChunkSize));
				}
				return invocation.callRealMethod();
			});
			save(2, 9);
		}

		assertEquals(2L * cleartextChunkSize, readableSize.get());
	}

	@Test
	@DisplayName("a detached file keeps naming its last path, also after a second detach")
	void testCiphertextPathAfterDetach() {
		var movedPath = fileSystem.getPath("/moved");
		currentPath.set(movedPath);
		inTest.rememberPaths();
		currentPath.set(null);
		inTest.rememberPaths();

		assertEquals(movedPath, inTest.ciphertextPath());
	}

	@Test
	@DisplayName("the conflict event names the last path of a detached file")
	void testConflictEventNamesDetachedPath() throws IOException {
		inTest.rememberPaths();
		currentPath.set(null);
		writeRaw(0, new byte[headerSize]);

		assertThrows(FileSystemException.class, () -> save(0, 9));

		var captor = org.mockito.ArgumentCaptor.forClass(FilesystemEvent.class);
		verify(eventConsumer, timeout(5000)).accept(captor.capture());
		assertEquals(path, assertInstanceOf(FileWriteConflictEvent.class, captor.getValue()).ciphertextPath());
	}
}
