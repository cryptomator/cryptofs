package org.cryptomator.cryptofs.fh;

import jakarta.inject.Inject;
import org.cryptomator.cryptofs.CryptoFileSystemScoped;

import java.nio.file.FileStore;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Optional;

/**
 * The resolution at which the file system of the vault stores modification times.
 * An open file reports its own time at this resolution, so that the time doesn't change once the file is closed and the stored one shows up.
 * <p>
 * On file systems whose resolution is not known here, times are left as they are.
 */
@CryptoFileSystemScoped
public class ModificationTimeResolution {

	// Used if the resolution of the file system is not known: an Instant can't be more precise than this, so rounding to it changes nothing
	private static final Duration RESOLUTION_OF_INSTANT = Duration.ofNanos(1);

	// FAT and exFAT can't store times before 1980-01-01T00:00 local time and store that instead. In UTC, this can be up to a day later, depending on the time zone
	private static final Instant END_OF_EARLIEST_FAT_DATE = Instant.parse("1980-01-02T00:00:00Z");

	private final Duration resolution; // must divide two seconds evenly, see floor()
	private final boolean isFat; // including exFAT

	@Inject
	public ModificationTimeResolution(Optional<FileStore> nativeFileStore) {
		var type = nativeFileStore.map(FileStore::type).orElse("").toLowerCase(Locale.ROOT);
		this.resolution = switch (type) {
			case "msdos", "vfat", "fat", "fat32" -> Duration.ofSeconds(2);
			case "hfs", "hfsplus" -> Duration.ofSeconds(1);
			case "exfat" -> Duration.ofMillis(10);
			default -> RESOLUTION_OF_INSTANT;
		};
		this.isFat = switch (type) {
			case "msdos", "vfat", "fat", "fat32", "exfat" -> true;
			default -> false;
		};
	}

	/**
	 * @return Whether the resolution of the file system is known. If not, times are not rounded
	 */
	boolean isKnown() {
		return !resolution.equals(RESOLUTION_OF_INSTANT);
	}

	/**
	 * @return The current time, rounded down to this resolution
	 */
	public Instant now() {
		return floor(Instant.now());
	}

	/**
	 * Determines which modification time a file has after setting one: the time on disk if it results from the set time, otherwise the set time.
	 *
	 * @param set The time that was set
	 * @param onDisk The time read from the file system afterwards
	 * @return The time on disk, or the set time rounded down if something else replaced it on disk
	 */
	Instant storedTime(Instant set, Instant onDisk) {
		var difference = Duration.between(set, onDisk).abs(); // absolute, as Windows rounds up
		boolean isRounded = difference.compareTo(resolution) < 0;
		boolean isRaisedToEarliestFatDate = isFat && onDisk.isAfter(set) && onDisk.isBefore(END_OF_EARLIEST_FAT_DATE);
		if (isRounded || isRaisedToEarliestFatDate) {
			return onDisk;
		}
		// The time on disk is unrelated to the set one. For example, exFAT on macOS can replace it with the current time while a file is being created
		return floor(set);
	}

	/**
	 * Rounds a time down to this resolution.
	 *
	 * @param time The time to round
	 * @return The latest time not after the given one that the file system can store precisely, or the given time if the resolution is not known
	 */
	Instant floor(Instant time) {
		// All resolutions divide two seconds evenly, so the position within the current two seconds is enough to round.
		// The nanoseconds since 1970 would be simpler, but overflow a long in 2262.
		long nanosIntoTwoSeconds = Math.floorMod(time.getEpochSecond(), 2) * Duration.ofSeconds(1).toNanos() + time.getNano(); // floorMod, as the seconds are negative before 1970
		return time.minusNanos(nanosIntoTwoSeconds % resolution.toNanos());
	}

}
