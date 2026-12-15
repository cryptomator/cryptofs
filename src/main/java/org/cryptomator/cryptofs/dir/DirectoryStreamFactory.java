package org.cryptomator.cryptofs.dir;

import org.cryptomator.cryptofs.CiphertextDirectory;
import org.cryptomator.cryptofs.CryptoFileSystemScoped;
import org.cryptomator.cryptofs.CryptoPath;
import org.cryptomator.cryptofs.CryptoPathMapper;
import org.cryptomator.cryptofs.common.Constants;

import jakarta.inject.Inject;
import java.io.IOException;
import java.nio.file.ClosedFileSystemException;
import java.nio.file.DirectoryStream;
import java.nio.file.DirectoryStream.Filter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

@CryptoFileSystemScoped
public class DirectoryStreamFactory {

	private static final Set<String> FILE_EXTENSIONS = Set.of(Constants.CRYPTOMATOR_FILE_SUFFIX, Constants.DEFLATED_FILE_SUFFIX, Constants.INUSE_FILE_SUFFIX);

	private final CryptoPathMapper cryptoPathMapper;
	private final DirectoryStreamComponent.Factory directoryStreamComponentFactory;
	private final Map<CryptoDirectoryStream, DirectoryStream<Path>> streams = new ConcurrentHashMap<>(); // streams remove themselves on close, without holding the monitor of this factory

	private volatile boolean closed = false;

	@Inject
	public DirectoryStreamFactory(CryptoPathMapper cryptoPathMapper, DirectoryStreamComponent.Factory directoryStreamComponentFactory) {
		this.cryptoPathMapper = cryptoPathMapper;
		this.directoryStreamComponentFactory = directoryStreamComponentFactory;
	}

	public CryptoDirectoryStream newDirectoryStream(CryptoPath cleartextDir, Filter<? super Path> filter) throws IOException {
		if (closed) {
			throw new ClosedFileSystemException();
		}
		// resolved outside the monitor, so that a slow or stuck resolution does not block other directory streams or close()
		CiphertextDirectory ciphertextDir = cryptoPathMapper.getCiphertextDir(cleartextDir);
		//TODO: is synchronized still needed? One reason was, that a dagger builder was used (replaced by thread safe factory)
		synchronized (this) {
			if (closed) {
				throw new ClosedFileSystemException();
			}
			DirectoryStream<Path> ciphertextDirStream = Files.newDirectoryStream(ciphertextDir.path(), this::matchesEncryptedContentPattern);
			var cleartextDirStream = directoryStreamComponentFactory.create(cleartextDir, ciphertextDir.dirId(), ciphertextDirStream, filter, streams::remove).directoryStream();
			streams.put(cleartextDirStream, ciphertextDirStream);
			return cleartextDirStream;
		}
	}

	//visible for testing
	boolean matchesEncryptedContentPattern(Path path) {
		var tmp = path.getFileName().toString();
		return tmp.length() >= Constants.MIN_CIPHER_NAME_LENGTH //
				&& FILE_EXTENSIONS.stream().anyMatch(tmp::endsWith);
	}

	public synchronized void close() throws IOException {
		closed = true;
		IOException exception = new IOException("Close failed");
		var iter = streams.entrySet().iterator();
		while (iter.hasNext()) {
			var entry = iter.next();
			iter.remove();
			try {
				entry.getKey().close();
			} catch (IOException e) {
				exception.addSuppressed(e);
			}
			try {
				entry.getValue().close();
			} catch (IOException e) {
				exception.addSuppressed(e);
			}
		}
		if (exception.getSuppressed().length > 0) {
			throw exception;
		}
	}

}
