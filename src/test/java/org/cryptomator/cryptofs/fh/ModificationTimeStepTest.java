package org.cryptomator.cryptofs.fh;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.FileStore;
import java.time.Instant;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ModificationTimeStepTest {

	private static final Instant PRECISE = Instant.parse("2026-12-27T13:10:59.157824321Z");

	static ModificationTimeStep stepOf(String fileStoreType) {
		var fileStore = mock(FileStore.class);
		when(fileStore.type()).thenReturn(fileStoreType);
		return new ModificationTimeStep(Optional.of(fileStore));
	}

	@ParameterizedTest
	@DisplayName("times are rounded down to the step of the file system")
	@CsvSource({ //
			"msdos, 2026-12-27T13:10:58Z", // macOS, and FAT without long names on Linux
			"vfat, 2026-12-27T13:10:58Z", // Linux
			"FAT, 2026-12-27T13:10:58Z", // Windows
			"FAT32, 2026-12-27T13:10:58Z", // Windows
			"hfs, 2026-12-27T13:10:59Z", // macOS
			"hfsplus, 2026-12-27T13:10:59Z", // Linux
			"exfat, 2026-12-27T13:10:59.150Z", // macOS and Linux
			"exFAT, 2026-12-27T13:10:59.150Z", // Windows
	})
	void testKnownStep(String type, Instant expected) {
		var inTest = stepOf(type);

		assertTrue(inTest.isKnown());
		assertEquals(expected, inTest.floor(PRECISE));
		assertEquals(expected, inTest.floor(expected));
	}

	@ParameterizedTest
	@DisplayName("times stay precise on a file system without a known step")
	@ValueSource(strings = {"apfs", "ext4", "NTFS", "smbfs", "nfs"})
	void testUnknownStep(String type) {
		var inTest = stepOf(type);

		assertFalse(inTest.isKnown());
		assertEquals(PRECISE, inTest.floor(PRECISE));
	}

	@Test
	@DisplayName("times stay precise if the file store can't be determined")
	void testMissingFileStore() {
		var inTest = new ModificationTimeStep(Optional.empty());

		assertFalse(inTest.isKnown());
		assertEquals(PRECISE, inTest.floor(PRECISE));
	}

	@ParameterizedTest
	@DisplayName("a set time was stored as the time on disk if that is less than one step away or the start of 1980")
	@CsvSource({ //
			"FAT32, 2026-12-27T13:10:59.500Z, 2026-12-27T13:10:58Z", // rounded down
			"FAT32, 2026-12-27T13:10:58.001Z, 2026-12-27T13:11:00Z", // rounded up
			"exfat, 2026-12-27T13:10:59.157Z, 2026-12-27T13:10:59.150Z", //
			"hfs, 2026-12-27T13:10:59.157Z, 2026-12-27T13:10:59Z", //
			"msdos, 1970-01-01T00:00:01Z, 1980-01-01T00:00:00Z", //
			"exfat, 1975-01-01T00:00:01.500Z, 1979-12-31T23:00:00.500Z", // in a time zone east of UTC
	})
	void testStoredTime(String type, Instant set, Instant onDisk) {
		assertEquals(onDisk, stepOf(type).storedTime(set, onDisk));
	}

	@ParameterizedTest
	@DisplayName("a set time that something else replaced on disk is rounded down")
	@CsvSource({ //
			"exfat, 2020-05-05T05:05:06.123Z, 2026-12-27T14:31:28.280Z, 2020-05-05T05:05:06.120Z", //
			"exfat, 2020-05-05T05:05:06.120Z, 2020-05-05T05:05:06.130Z, 2020-05-05T05:05:06.120Z", // the next step
			"FAT32, 2020-05-05T05:05:06Z, 2020-05-05T05:05:04Z, 2020-05-05T05:05:06Z", // the previous step
			"msdos, 1970-01-01T00:00:01Z, 2026-12-27T14:31:28Z, 1970-01-01T00:00:00Z", //
	})
	void testReplacedTime(String type, Instant set, Instant onDisk, Instant expected) {
		assertEquals(expected, stepOf(type).storedTime(set, onDisk));
	}

	@Test
	@DisplayName("the current time is rounded down")
	void testNow() {
		var inTest = stepOf("msdos");
		var before = Instant.now();

		var now = inTest.now();

		assertEquals(inTest.floor(now), now);
		assertFalse(now.isBefore(inTest.floor(before)));
		assertFalse(now.isAfter(Instant.now()));
	}

	@Test
	@DisplayName("times before 1970 are rounded down, too")
	void testTimeBeforeEpoch() {
		assertEquals(Instant.parse("1969-12-31T23:59:56Z"), stepOf("msdos").floor(Instant.parse("1969-12-31T23:59:57.500Z")));
	}

}
