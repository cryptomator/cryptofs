package org.cryptomator.cryptofs.health.api;

import java.nio.file.Path;
import java.util.Map;
import java.util.Optional;

public class CheckFailed implements DiagnosticResult {

	private final String message;
	private final Throwable cause;
	private final Path encryptedPath;

	public CheckFailed(String message) {
		this(message, null, null);
	}

	/**
	 * @param message human-readable summary, see {@link #toString()}
	 * @param cause the exception that made the check fail, may be {@code null}
	 * @param encryptedPath the ciphertext path whose access failed, as resolved from the vault path passed to the check, may be {@code null}
	 * @since 2.14.0
	 */
	public CheckFailed(String message, Throwable cause, Path encryptedPath) {
		this.message = message;
		this.cause = cause;
		this.encryptedPath = encryptedPath;
	}

	@Override
	public Severity getSeverity() {
		return Severity.CRITICAL;
	}

	/**
	 * @return the cause, if known. Its message may contain the ciphertext path (which can include the absolute vault location) and OS error text; for the built-in checks, it contains no cleartext file names.
	 * @since 2.14.0
	 */
	public Optional<Throwable> getCause() {
		return Optional.ofNullable(cause);
	}

	/**
	 * @return the ciphertext path whose access failed, if known
	 * @since 2.14.0
	 */
	public Optional<Path> getEncryptedPath() {
		return Optional.ofNullable(encryptedPath);
	}

	@Override
	public Map<String, String> details() {
		return encryptedPath == null ? Map.of() : Map.of(CommonDetailKeys.ENCRYPTED_PATH, encryptedPath.toString());
	}

	@Override
	public String toString() {
		return String.format("Check failed: %s", message);
	}
}
