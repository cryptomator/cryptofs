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

	private static final long NONE = 1;
	private static final Instant AFTER_FIRST_DAY_OF_FAT = Instant.parse("1980-01-02T00:00:00Z"); // FAT and exFAT store times before 1980 as its start in local time, which can be up to a day later in UTC

	private final long nanos; // divides two seconds

	@Inject
	public ModificationTimeResolution(Optional<FileStore> nativeFileStore) {
		var type = nativeFileStore.map(FileStore::type).orElse("").toLowerCase(Locale.ROOT);
		this.nanos = switch (type) {
			case "msdos", "vfat", "fat", "fat32" -> Duration.ofSeconds(2).toNanos();
			case "hfs", "hfsplus" -> Duration.ofSeconds(1).toNanos();
			case "exfat" -> Duration.ofMillis(10).toNanos();
			default -> NONE;
		};
	}

	/**
	 * @return Whether the file system is known to store modification times less precisely than they are set
	 */
	boolean isKnown() {
		return nanos != NONE;
	}

	/**
	 * @return The current time, rounded down to this resolution
	 */
	public Instant now() {
		return floor(Instant.now());
	}

	/**
	 * Determines the time of a file after setting one.
	 * The time on disk counts if the file system can have stored the set one as that, because it differs by less than the resolution or is the start of 1980.
	 * Otherwise something replaced it, like exFAT on macOS, which can set the current time while a file is being created.
	 *
	 * @param onDisk The time read after setting one
	 * @return The time on disk, or the set one rounded down if it was replaced
	 */
	Instant storedTime(Instant set, Instant onDisk) {
		boolean rounded = Duration.between(set, onDisk).abs().compareTo(Duration.ofNanos(nanos)) < 0; // in either direction, as Windows rounds up
		return rounded || onDisk.isBefore(AFTER_FIRST_DAY_OF_FAT) ? onDisk : floor(set);
	}

	Instant floor(Instant time) {
		long nanosIntoTwoSeconds = Math.floorMod(time.getEpochSecond(), 2) * Duration.ofSeconds(1).toNanos() + time.getNano();
		return time.minusNanos(nanosIntoTwoSeconds % nanos);
	}

}
