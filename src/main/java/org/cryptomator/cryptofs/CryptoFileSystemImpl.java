/*******************************************************************************
 * Copyright (c) 2016 Sebastian Stenzel and others.
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the accompanying LICENSE.txt.
 *
 * Contributors:
 *     Sebastian Stenzel - initial API and implementation
 *******************************************************************************/
package org.cryptomator.cryptofs;

import jakarta.inject.Inject;
import org.cryptomator.cryptofs.attr.AttributeByNameProvider;
import org.cryptomator.cryptofs.attr.AttributeProvider;
import org.cryptomator.cryptofs.attr.AttributeViewProvider;
import org.cryptomator.cryptofs.attr.AttributeViewType;
import org.cryptomator.cryptofs.common.ArrayUtils;
import org.cryptomator.cryptofs.common.CiphertextFileType;
import org.cryptomator.cryptofs.common.Constants;
import org.cryptomator.cryptofs.common.DeletingFileVisitor;
import org.cryptomator.cryptofs.common.FinallyUtil;
import org.cryptomator.cryptofs.dir.CiphertextDirectoryDeleter;
import org.cryptomator.cryptofs.dir.DirectoryStreamFactory;
import org.cryptomator.cryptofs.dir.DirectoryStreamFilters;
import org.cryptomator.cryptofs.event.FileIsInUseEvent;
import org.cryptomator.cryptofs.event.FilesystemEvent;
import org.cryptomator.cryptofs.fh.OpenCryptoFiles;
import org.cryptomator.cryptofs.inuse.FileAlreadyInUseException;
import org.cryptomator.cryptofs.inuse.InUseManager;
import org.cryptomator.cryptofs.inuse.UseInfo;
import org.cryptomator.cryptolib.api.Cryptor;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.AccessDeniedException;
import java.nio.file.AccessMode;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.ClosedFileSystemException;
import java.nio.file.CopyOption;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.DirectoryStream;
import java.nio.file.DirectoryStream.Filter;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileStore;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.NotDirectoryException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.WatchService;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.DosFileAttributeView;
import java.nio.file.attribute.DosFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.FileAttributeView;
import java.nio.file.attribute.FileOwnerAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.UserPrincipalLookupService;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.stream.Collectors;

import static java.lang.String.format;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.cryptomator.cryptofs.common.Constants.SEPARATOR;

@CryptoFileSystemScoped
class CryptoFileSystemImpl extends CryptoFileSystem {

	private final CryptoFileSystemProvider provider;
	private final CryptoFileSystems cryptoFileSystems;
	private final Path pathToVault;
	private final Cryptor cryptor;
	private final CryptoFileStore fileStore;
	private final CryptoFileSystemStats stats;
	private final CryptoPathMapper cryptoPathMapper;
	private final CryptoPathFactory cryptoPathFactory;
	private final PathMatcherFactory pathMatcherFactory;
	private final DirectoryStreamFactory directoryStreamFactory;
	private final DirectoryIdProvider dirIdProvider;
	private final DirectoryIdBackup dirIdBackup;
	private final AttributeProvider fileAttributeProvider;
	private final AttributeByNameProvider fileAttributeByNameProvider;
	private final AttributeViewProvider fileAttributeViewProvider;
	private final OpenCryptoFiles openCryptoFiles;
	private final Symlinks symlinks;
	private final FinallyUtil finallyUtil;
	private final CiphertextDirectoryDeleter ciphertextDirDeleter;
	private final ReadonlyFlag readonlyFlag;
	private final CryptoFileSystemProperties fileSystemProperties;
	private final InUseManager inUseManager;
	private final CryptoPath rootPath;
	private final CryptoPath emptyPath;
	private final FileNameDecryptor fileNameDecryptor;
	private final Consumer<FilesystemEvent> eventConsumer;

	private volatile boolean open = true;

	@Inject
	public CryptoFileSystemImpl(CryptoFileSystemProvider provider, CryptoFileSystems cryptoFileSystems, @PathToVault Path pathToVault, Cryptor cryptor, //
								CryptoFileStore fileStore, CryptoFileSystemStats stats, CryptoPathMapper cryptoPathMapper, CryptoPathFactory cryptoPathFactory, //
								PathMatcherFactory pathMatcherFactory, DirectoryStreamFactory directoryStreamFactory, DirectoryIdProvider dirIdProvider, DirectoryIdBackup dirIdBackup, //
								AttributeProvider fileAttributeProvider, AttributeByNameProvider fileAttributeByNameProvider, AttributeViewProvider fileAttributeViewProvider, //
								OpenCryptoFiles openCryptoFiles, Symlinks symlinks, FinallyUtil finallyUtil, CiphertextDirectoryDeleter ciphertextDirDeleter, ReadonlyFlag readonlyFlag, //
								CryptoFileSystemProperties fileSystemProperties, InUseManager inUseManager, FileNameDecryptor fileNameDecryptor, Consumer<FilesystemEvent> eventConsumer) {
		this.provider = provider;
		this.cryptoFileSystems = cryptoFileSystems;
		this.pathToVault = pathToVault;
		this.cryptor = cryptor;
		this.fileStore = fileStore;
		this.stats = stats;
		this.cryptoPathMapper = cryptoPathMapper;
		this.cryptoPathFactory = cryptoPathFactory;
		this.pathMatcherFactory = pathMatcherFactory;
		this.directoryStreamFactory = directoryStreamFactory;
		this.dirIdProvider = dirIdProvider;
		this.dirIdBackup = dirIdBackup;
		this.fileAttributeProvider = fileAttributeProvider;
		this.fileAttributeByNameProvider = fileAttributeByNameProvider;
		this.fileAttributeViewProvider = fileAttributeViewProvider;
		this.openCryptoFiles = openCryptoFiles;
		this.symlinks = symlinks;
		this.finallyUtil = finallyUtil;
		this.ciphertextDirDeleter = ciphertextDirDeleter;
		this.readonlyFlag = readonlyFlag;
		this.fileSystemProperties = fileSystemProperties;

		this.rootPath = cryptoPathFactory.rootFor(this);
		this.emptyPath = cryptoPathFactory.emptyFor(this);
		this.inUseManager = inUseManager;
		this.fileNameDecryptor = fileNameDecryptor;
		this.eventConsumer = eventConsumer;
	}

	@Override
	public Path getPathToVault() {
		return pathToVault;
	}

	@Override
	public Path getCiphertextPath(Path cleartextPath) throws IOException {
		var p = CryptoPath.castAndAssertAbsolute(cleartextPath);
		var nodeType = cryptoPathMapper.getCiphertextFileType(p);
		if (nodeType == CiphertextFileType.DIRECTORY) {
			return cryptoPathMapper.getCiphertextDir(p).path();
		}
		var cipherFile = cryptoPathMapper.getCiphertextFilePath(p);
		if (nodeType == CiphertextFileType.SYMLINK) {
			return cipherFile.getSymlinkFilePath();
		} else {
			return cipherFile.getFilePath();
		}
	}

	@Override
	public String getCleartextName(Path ciphertextNode) throws IOException, UnsupportedOperationException {
		return fileNameDecryptor.decryptFilename(ciphertextNode);
	}

	@Override
	public CryptoFileSystemStats getStats() {
		return stats;
	}

	/* java.nio.file.FileSystem API */

	@Override
	public CryptoFileSystemProvider provider() {
		assertOpen();
		return provider;
	}

	@Override
	public boolean isReadOnly() {
		assertOpen();
		return readonlyFlag.isSet();
	}

	@Override
	public String getSeparator() {
		assertOpen();
		return SEPARATOR;
	}

	@Override
	public Iterable<Path> getRootDirectories() {
		assertOpen();
		return Collections.singleton(getRootPath());
	}

	@Override
	public Iterable<FileStore> getFileStores() {
		assertOpen();
		return Collections.singleton(fileStore);
	}

	@SuppressWarnings("unchecked")
	@Override
	public void close() throws IOException {
		// TODO close watch services when implemented
		if (open) {
			open = false;
			finallyUtil.guaranteeInvocationOf( //
					() -> cryptoFileSystems.remove(this), //
					openCryptoFiles::close, //
					directoryStreamFactory::close, //
					inUseManager::close, //
					cryptor::destroy //
			);
		}
	}

	@Override
	public boolean isOpen() {
		return open;
	}

	@Override
	public Set<String> supportedFileAttributeViews() {
		assertOpen();
		return fileStore.supportedFileAttributeViewTypes().stream().map(AttributeViewType::getViewName).collect(Collectors.toSet());
	}

	@Override
	public CryptoPath getPath(String first, String... more) {
		assertOpen();
		return cryptoPathFactory.getPath(this, first, more);
	}

	@Override
	public PathMatcher getPathMatcher(String syntaxAndPattern) {
		assertOpen();
		return pathMatcherFactory.pathMatcherFrom(syntaxAndPattern);
	}

	@Override
	public UserPrincipalLookupService getUserPrincipalLookupService() {
		assertOpen();
		throw new UnsupportedOperationException();
	}

	@Override
	public WatchService newWatchService() throws IOException {
		assertOpen();
		throw new UnsupportedOperationException();
	}

	/* methods delegated to by CryptoFileSystemProvider */

	void setAttribute(CryptoPath cleartextPath, String attribute, Object value, LinkOption... options) throws IOException {
		readonlyFlag.assertWritable();
		fileAttributeByNameProvider.setAttribute(cleartextPath, attribute, value, options);
	}

	Map<String, Object> readAttributes(CryptoPath cleartextPath, String attributes, LinkOption... options) throws IOException {
		stats.incrementAccesses();
		return fileAttributeByNameProvider.readAttributes(cleartextPath, attributes, options);
	}

	<A extends BasicFileAttributes> A readAttributes(CryptoPath cleartextPath, Class<A> type, LinkOption... options) throws IOException {
		stats.incrementAccesses();
		return fileAttributeProvider.readAttributes(cleartextPath, type, options);
	}

	/**
	 * @param cleartextPath the path to the file
	 * @param type the Class object corresponding to the file attribute view
	 * @param options future use
	 * @return a file attribute view of the specified type, or <code>null</code> if the attribute view type is not available
	 * @see AttributeViewProvider#getAttributeView(CryptoPath, Class, LinkOption...)
	 */
	<V extends FileAttributeView> V getFileAttributeView(CryptoPath cleartextPath, Class<V> type, LinkOption... options) {
		if (fileStore.supportsFileAttributeView(type)) {
			return fileAttributeViewProvider.getAttributeView(cleartextPath, type, options);
		} else {
			return null;
		}
	}

	void checkAccess(CryptoPath cleartextPath, AccessMode... modes) throws IOException {
		if (fileStore.supportsFileAttributeView(PosixFileAttributeView.class)) {
			Set<PosixFilePermission> permissions = readAttributes(cleartextPath, PosixFileAttributes.class).permissions();
			boolean accessDenied = Arrays.stream(modes).anyMatch(accessMode -> !hasAccess(permissions, accessMode));
			if (accessDenied) {
				throw new AccessDeniedException(cleartextPath.toString());
			}
		} else if (fileStore.supportsFileAttributeView(DosFileAttributeView.class)) {
			DosFileAttributes attrs = readAttributes(cleartextPath, DosFileAttributes.class);
			if (ArrayUtils.contains(modes, AccessMode.WRITE) && attrs.isReadOnly()) {
				throw new AccessDeniedException(cleartextPath.toString(), null, "read only file");
			}
		} else {
			// read attributes to check for file existence / throws IOException if file does not exist
			readAttributes(cleartextPath, BasicFileAttributes.class);
		}
	}

	private boolean hasAccess(Set<PosixFilePermission> permissions, AccessMode accessMode) {
		return switch (accessMode) {
			case READ -> permissions.contains(PosixFilePermission.OWNER_READ);
			case WRITE -> permissions.contains(PosixFilePermission.OWNER_WRITE);
			case EXECUTE -> permissions.contains(PosixFilePermission.OWNER_EXECUTE);
		};
	}

	boolean isHidden(CryptoPath cleartextPath) throws IOException {
		DosFileAttributeView view = this.getFileAttributeView(cleartextPath, DosFileAttributeView.class);
		if (view != null) {
			return view.readAttributes().isHidden();
		} else {
			return false;
		}
	}

	void createDirectory(CryptoPath cleartextDir, FileAttribute<?>... attrs) throws IOException {
		readonlyFlag.assertWritable();
		assertCleartextNameLengthAllowed(cleartextDir);
		if (rootPath.equals(cleartextDir)) {
			throw new FileAlreadyExistsException(rootPath.toString());
		}

		CryptoPath cleartextParentDir = cleartextDir.getParent();
		if (cleartextParentDir == null) {
			return;
		}
		Path ciphertextParentDir = cryptoPathMapper.getCiphertextDir(cleartextParentDir).path();
		if (!Files.exists(ciphertextParentDir)) {
			throw new NoSuchFileException(cleartextParentDir.toString());
		}
		cryptoPathMapper.assertNonExisting(cleartextDir);
		CiphertextFilePath ciphertextPath = cryptoPathMapper.getCiphertextFilePath(cleartextDir);
		Path ciphertextDirFile = ciphertextPath.getDirFilePath();
		var ciphertextDir = cryptoPathMapper.getCiphertextDir(cleartextDir);
		// atomically check for FileAlreadyExists and create otherwise:
		Files.createDirectory(ciphertextPath.getRawPath());
		try (FileChannel channel = FileChannel.open(ciphertextDirFile, EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE), attrs)) {
			channel.write(UTF_8.encode(ciphertextDir.dirId()));
		}
		// create dir if and only if the dirFile has been created right now (not if it has been created before):
		try {
			Files.createDirectories(ciphertextDir.path());
			dirIdBackup.write(ciphertextDir);
			ciphertextPath.persistLongFileName();
		} catch (IOException e) {
			// make sure there is no orphan dir file:
			Files.delete(ciphertextDirFile);
			cryptoPathMapper.invalidatePathMapping(cleartextDir);
			dirIdProvider.delete(ciphertextDirFile);
			throw e;
		}
	}

	DirectoryStream<Path> newDirectoryStream(CryptoPath cleartextDir, Filter<? super Path> filter) throws IOException {
		return directoryStreamFactory.newDirectoryStream(cleartextDir, filter);
	}

	FileChannel newFileChannel(CryptoPath cleartextPath, Set<? extends OpenOption> optionsSet, FileAttribute<?>... attrs) throws IOException {
		EffectiveOpenOptions options = EffectiveOpenOptions.from(optionsSet, readonlyFlag);
		if (options.writable()) {
			readonlyFlag.assertWritable();
		}
		CiphertextFileType ciphertextFileType;
		try {
			ciphertextFileType = cryptoPathMapper.getCiphertextFileType(cleartextPath);
		} catch (NoSuchFileException e) {
			if (options.create() || options.createNew()) {
				ciphertextFileType = CiphertextFileType.FILE;
			} else {
				throw e;
			}
		}
		return switch (ciphertextFileType) {
			case SYMLINK -> newFileChannelFromSymlink(cleartextPath, options, attrs);
			case FILE -> newFileChannelFromFile(cleartextPath, options, attrs);
			case DIRECTORY -> throw new UnsupportedOperationException("Can not create file channel for " + ciphertextFileType.name());
		};
	}

	private FileChannel newFileChannelFromSymlink(CryptoPath cleartextPath, EffectiveOpenOptions options, FileAttribute<?>... attrs) throws IOException {
		if (options.noFollowLinks()) {
			throw new UnsupportedOperationException("Unsupported OpenOption LinkOption.NOFOLLOW_LINKS. Can not create file channel for symbolic link.");
		} else {
			CryptoPath resolvedPath = symlinks.resolveRecursively(cleartextPath);
			return newFileChannelFromFile(resolvedPath, options, attrs);
		}
	}

	private FileChannel newFileChannelFromFile(CryptoPath cleartextFilePath, EffectiveOpenOptions options, FileAttribute<?>... attrs) throws IOException {
		if (options.create() || options.createNew()) {
			assertCleartextNameLengthAllowed(cleartextFilePath);
		}
		CiphertextFilePath ciphertextPath = cryptoPathMapper.getCiphertextFilePath(cleartextFilePath);
		Path ciphertextFilePath = ciphertextPath.getFilePath();
		FileChannel ch = null;
		try {
			try (var openOp = openCryptoFiles.beginOpen(ciphertextFilePath)) {
				if (options.createNew() && openCryptoFiles.get(ciphertextFilePath).isPresent()) {
					throw new FileAlreadyExistsException(cleartextFilePath.toString());
				}

				//handle shortened files
				if (ciphertextPath.isShortened() && options.createNew()) {
					Files.createDirectory(ciphertextPath.getRawPath()); // might throw FileAlreadyExists
				} else if (ciphertextPath.isShortened()) {
					Files.createDirectories(ciphertextPath.getRawPath()); // suppresses FileAlreadyExists
				}

				ch = openOp.newFileChannel(cleartextFilePath, options, attrs); // might throw FileAlreadyExists
				if (options.writable()) {
					ciphertextPath.persistLongFileName();
					stats.incrementAccessesWritten();
				}
				if (options.readable()) {
					stats.incrementAccessesRead();
				}
				stats.incrementAccesses();
			}
			// truncating and closing a failed channel wait for readers that may wait for the open operation's lock, so both happen after the open operation was closed
			if (options.truncateExisting()) {
				ch.truncate(0);
			}
			return ch;
		} catch (Exception e) {
			if (e instanceof FileAlreadyInUseException) {
				var useInfo = inUseManager.getUseInfo(ciphertextFilePath).orElse(new UseInfo("UNKNOWN", Instant.now()));
				eventConsumer.accept(new FileIsInUseEvent(cleartextFilePath, ciphertextFilePath, useInfo.owner(), useInfo.lastUpdated(), () -> inUseManager.ignoreInUse(ciphertextFilePath)));
			}
			if (ch != null) {
				try {
					ch.close();
				} catch (IOException closeEx) {
					e.addSuppressed(closeEx);
				}
			}
			throw e;
		}
	}

	void delete(CryptoPath cleartextPath) throws IOException {
		readonlyFlag.assertWritable();
		if (rootPath.equals(cleartextPath)) {
			throw new FileSystemException("The filesystem root cannot be deleted.");
		}
		CiphertextFileType ciphertextFileType = cryptoPathMapper.getCiphertextFileType(cleartextPath);
		CiphertextFilePath ciphertextPath = cryptoPathMapper.getCiphertextFilePath(cleartextPath);
		switch (ciphertextFileType) {
			case DIRECTORY -> deleteDirectory(cleartextPath, ciphertextPath);
			case FILE -> deleteFile(cleartextPath, ciphertextPath);
			case SYMLINK -> deleteNode(ciphertextPath);
		}
	}

	private void deleteFile(CryptoPath cleartextPath, CiphertextFilePath ciphertextPath) throws IOException {
		checkUsage(cleartextPath, ciphertextPath);
		deleteNode(ciphertextPath);
	}

	private void deleteNode(CiphertextFilePath ciphertextPath) throws IOException {
		// a node may hold both a file and a symlink, e.g. after a symlink was copied onto a shortened file or a file was moved onto a shortened symlink
		openCryptoFiles.delete(ciphertextPath.getFilePath());
		openCryptoFiles.delete(ciphertextPath.getSymlinkFilePath());
		Files.walkFileTree(ciphertextPath.getRawPath(), DeletingFileVisitor.INSTANCE);
	}

	private void deleteDirectory(CryptoPath cleartextPath, CiphertextFilePath ciphertextPath) throws IOException {
		Path ciphertextDir = cryptoPathMapper.getCiphertextDir(cleartextPath).path();
		Path ciphertextDirFile = ciphertextPath.getDirFilePath();
		try {
			ciphertextDirDeleter.deleteCiphertextDirIncludingNonCiphertextFiles(ciphertextDir, cleartextPath);
			Files.walkFileTree(ciphertextPath.getRawPath(), DeletingFileVisitor.INSTANCE);
			cryptoPathMapper.invalidatePathMapping(cleartextPath);
			dirIdProvider.delete(ciphertextDirFile);
		} catch (NoSuchFileException e) {
			// translate ciphertext path to cleartext path
			throw new NoSuchFileException(cleartextPath.toString());
		} catch (DirectoryNotEmptyException e) {
			// translate ciphertext path to cleartext path
			throw new DirectoryNotEmptyException(cleartextPath.toString());
		}
	}

	void copy(CryptoPath cleartextSource, CryptoPath cleartextTarget, CopyOption... options) throws IOException {
		readonlyFlag.assertWritable();
		assertCleartextNameLengthAllowed(cleartextTarget);
		if (cleartextSource.equals(cleartextTarget)) {
			return;
		}

		if (rootPath.equals(cleartextTarget) && ArrayUtils.contains(options, StandardCopyOption.REPLACE_EXISTING)) {
			throw new FileSystemException("The filesystem root cannot be replaced.");
		}

		CiphertextFileType ciphertextFileType = cryptoPathMapper.getCiphertextFileType(cleartextSource);
		if (!ArrayUtils.contains(options, StandardCopyOption.REPLACE_EXISTING)) {
			cryptoPathMapper.assertNonExisting(cleartextTarget);
		}
		switch (ciphertextFileType) {
			case SYMLINK -> copySymlink(cleartextSource, cleartextTarget, options);
			case FILE -> copyFile(cleartextSource, cleartextTarget, options);
			case DIRECTORY -> copyDirectory(cleartextSource, cleartextTarget, options);
		}
	}

	private void copySymlink(CryptoPath cleartextSource, CryptoPath cleartextTarget, CopyOption[] options) throws IOException {
		if (ArrayUtils.contains(options, LinkOption.NOFOLLOW_LINKS)) {
			CiphertextFilePath ciphertextSourceFile = cryptoPathMapper.getCiphertextFilePath(cleartextSource);
			CiphertextFilePath ciphertextTargetFile = cryptoPathMapper.getCiphertextFilePath(cleartextTarget);
			CopyOption[] resolvedOptions = ArrayUtils.without(options, LinkOption.NOFOLLOW_LINKS).toArray(CopyOption[]::new);
			openCryptoFiles.replace(ciphertextTargetFile.getSymlinkFilePath(), () -> {
				Files.createDirectories(ciphertextTargetFile.getRawPath());
				Files.copy(ciphertextSourceFile.getSymlinkFilePath(), ciphertextTargetFile.getSymlinkFilePath(), resolvedOptions);
			});
			ciphertextTargetFile.persistLongFileName();
		} else {
			CryptoPath resolvedSource = symlinks.resolveRecursively(cleartextSource);
			CryptoPath resolvedTarget = symlinks.resolveRecursively(cleartextTarget);
			CopyOption[] resolvedOptions = ArrayUtils.with(options, LinkOption.NOFOLLOW_LINKS).toArray(CopyOption[]::new);
			copy(resolvedSource, resolvedTarget, resolvedOptions);
		}
	}

	private void copyFile(CryptoPath cleartextSource, CryptoPath cleartextTarget, CopyOption[] options) throws IOException {
		CiphertextFilePath ciphertextSource = cryptoPathMapper.getCiphertextFilePath(cleartextSource);
		CiphertextFilePath ciphertextTarget = cryptoPathMapper.getCiphertextFilePath(cleartextTarget);
		openCryptoFiles.replace(ciphertextTarget.getFilePath(), () -> {
			if (ciphertextTarget.isShortened()) {
				Files.createDirectories(ciphertextTarget.getRawPath());
			}
			Files.copy(ciphertextSource.getFilePath(), ciphertextTarget.getFilePath(), options);
		});
		ciphertextTarget.persistLongFileName();
	}

	private void copyDirectory(CryptoPath cleartextSource, CryptoPath cleartextTarget, CopyOption[] options) throws IOException {
		// non-recursive as per contract:
		CiphertextFilePath ciphertextTarget = cryptoPathMapper.getCiphertextFilePath(cleartextTarget);
		if (Files.notExists(ciphertextTarget.getRawPath())) {
			// create new:
			createDirectory(cleartextTarget);
			ciphertextTarget.persistLongFileName();
		} else if (ArrayUtils.contains(options, StandardCopyOption.REPLACE_EXISTING)) {
			// keep existing (if empty):
			Path ciphertextTargetDir = cryptoPathMapper.getCiphertextDir(cleartextTarget).path();
			try (DirectoryStream<Path> ds = Files.newDirectoryStream(ciphertextTargetDir)) {
				if (ds.iterator().hasNext()) {
					throw new DirectoryNotEmptyException(cleartextTarget.toString());
				}
			}
		} else {
			throw new FileAlreadyExistsException(cleartextTarget.toString(), null, "Ciphertext file already exists: " + ciphertextTarget);
		}
		if (ArrayUtils.contains(options, StandardCopyOption.COPY_ATTRIBUTES)) {
			Path ciphertextSourceDir = cryptoPathMapper.getCiphertextDir(cleartextSource).path();
			Path ciphertextTargetDir = cryptoPathMapper.getCiphertextDir(cleartextTarget).path();
			copyAttributes(ciphertextSourceDir, ciphertextTargetDir);
		}
	}

	private void copyAttributes(Path src, Path dst) throws IOException {
		Set<AttributeViewType> supportedAttributeViewTypes = fileStore.supportedFileAttributeViewTypes();
		if (supportedAttributeViewTypes.contains(AttributeViewType.BASIC)) {
			BasicFileAttributes srcAttrs = Files.readAttributes(src, BasicFileAttributes.class);
			BasicFileAttributeView dstAttrView = Files.getFileAttributeView(dst, BasicFileAttributeView.class);
			dstAttrView.setTimes(srcAttrs.lastModifiedTime(), srcAttrs.lastAccessTime(), srcAttrs.creationTime());
		}
		if (supportedAttributeViewTypes.contains(AttributeViewType.OWNER)) {
			FileOwnerAttributeView srcAttrView = Files.getFileAttributeView(src, FileOwnerAttributeView.class);
			FileOwnerAttributeView dstAttrView = Files.getFileAttributeView(dst, FileOwnerAttributeView.class);
			dstAttrView.setOwner(srcAttrView.getOwner());
		}
		if (supportedAttributeViewTypes.contains(AttributeViewType.POSIX)) {
			PosixFileAttributes srcAttrs = Files.readAttributes(src, PosixFileAttributes.class);
			PosixFileAttributeView dstAttrView = Files.getFileAttributeView(dst, PosixFileAttributeView.class);
			dstAttrView.setGroup(srcAttrs.group());
			dstAttrView.setPermissions(srcAttrs.permissions());
		}
		if (supportedAttributeViewTypes.contains(AttributeViewType.DOS)) {
			DosFileAttributes srcAttrs = Files.readAttributes(src, DosFileAttributes.class);
			DosFileAttributeView dstAttrView = Files.getFileAttributeView(dst, DosFileAttributeView.class);
			dstAttrView.setArchive(srcAttrs.isArchive());
			dstAttrView.setHidden(srcAttrs.isHidden());
			dstAttrView.setReadOnly(srcAttrs.isReadOnly());
			dstAttrView.setSystem(srcAttrs.isSystem());
		}
		// TODO: copy user attributes
	}

	void move(CryptoPath cleartextSource, CryptoPath cleartextTarget, CopyOption... options) throws IOException {
		readonlyFlag.assertWritable();
		assertCleartextNameLengthAllowed(cleartextTarget);

		if (rootPath.equals(cleartextSource)) {
			throw new FileSystemException("Filesystem root cannot be moved.");

		}

		if (rootPath.equals(cleartextTarget)) {
			throw new FileAlreadyExistsException(rootPath.toString());
		}

		if (cleartextSource.equals(cleartextTarget)) {
			return;
		}
		CiphertextFileType ciphertextFileType = cryptoPathMapper.getCiphertextFileType(cleartextSource);
		if (!ArrayUtils.contains(options, StandardCopyOption.REPLACE_EXISTING)) {
			cryptoPathMapper.assertNonExisting(cleartextTarget);
		}
		switch (ciphertextFileType) {
			case SYMLINK -> moveSymlink(cleartextSource, cleartextTarget, options);
			case FILE -> moveFile(cleartextSource, cleartextTarget, options);
			case DIRECTORY -> moveDirectory(cleartextSource, cleartextTarget, options);
		}
	}

	private void moveSymlink(CryptoPath cleartextSource, CryptoPath cleartextTarget, CopyOption[] options) throws IOException {
		// according to Files.move() JavaDoc:
		// "the symbolic link itself, not the target of the link, is moved"
		CiphertextFilePath ciphertextSource = cryptoPathMapper.getCiphertextFilePath(cleartextSource);
		CiphertextFilePath ciphertextTarget = cryptoPathMapper.getCiphertextFilePath(cleartextTarget);
		boolean replaceExisting = ArrayUtils.contains(options, StandardCopyOption.REPLACE_EXISTING);
		if (replaceExisting && ArrayUtils.contains(options, StandardCopyOption.ATOMIC_MOVE)) {
			throw new AtomicMoveNotSupportedException(cleartextSource.toString(), cleartextTarget.toString(), "Replacing symlinks during move requires non-atomic status checks.");
		}
		if (replaceExisting) {
			assertSupportedMoveOptions(options);
			checkUsage(cleartextTarget, ciphertextTarget);
		}
		try (OpenCryptoFiles.TwoPhaseMove twoPhaseMove = openCryptoFiles.prepareMove(ciphertextSource.getSymlinkFilePath(), ciphertextTarget.getSymlinkFilePath(), cleartextTarget, replaceExisting, ciphertextTarget.getFilePath())) {
			if (cryptoPathMapper.getCiphertextFileType(cleartextSource) != CiphertextFileType.SYMLINK) {
				throw new FileSystemException(cleartextSource.toString(), cleartextTarget.toString(), "Source is no longer a symbolic link.");
			}
			Path targetRawPath = ciphertextTarget.getRawPath();
			Path stagedTarget = null;
			if (replaceExisting && !existsNoFollow(ciphertextTarget.getDirFilePath())) {
				boolean targetExists = existsNoFollow(targetRawPath);
				if (targetExists) {
					assertSourceMoveAccessible(ciphertextSource.getRawPath());
					assertDestinationMoveAccessible(targetRawPath);
					// Stage the existing target under a short sibling name so a failed move can restore it.
					stagedTarget = targetRawPath.resolveSibling(".replacing-" + UUID.randomUUID());
					Files.move(targetRawPath, stagedTarget);
					if (isCiphertextDirectoryNode(stagedTarget)) {
						// Another thread created a directory after the marker probe: restore it instead of replacing it.
						try {
							restoreStagedTarget(stagedTarget, targetRawPath);
						} catch (IOException restoreException) {
							var directoryException = new DirectoryNotEmptyException(cleartextTarget.toString());
							directoryException.addSuppressed(restoreException);
							throw directoryException;
						}
						throw new DirectoryNotEmptyException(cleartextTarget.toString());
					}
				}
			}
			try {
				Files.move(ciphertextSource.getRawPath(), targetRawPath, options);
			} catch (IOException | RuntimeException e) {
				if (stagedTarget != null) {
					try {
						restoreStagedTarget(stagedTarget, targetRawPath);
					} catch (IOException restoreException) {
						e.addSuppressed(restoreException);
					}
				}
				throw e;
			}
			twoPhaseMove.commit();
			if (ciphertextTarget.isShortened()) {
				ciphertextTarget.persistLongFileName();
			} else {
				Files.deleteIfExists(ciphertextTarget.getInflatedNamePath()); // no longer needed if not shortened
			}
			if (stagedTarget != null) {
				deleteCiphertextPath(stagedTarget);
			}
		}
	}

	private static boolean existsNoFollow(Path path) throws IOException {
		try {
			Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
			return true;
		} catch (NoSuchFileException | NotDirectoryException e) {
			return false;
		}
	}

	private static boolean isCiphertextDirectoryNode(Path path) throws IOException {
		try {
			if (!Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).isDirectory()) {
				return false;
			}
		} catch (NoSuchFileException | NotDirectoryException e) {
			return false;
		}
		// Symlinks are stored in a directory holding symlink.c9r; shortened files hold contents.c9r.
		boolean isSymlink = existsNoFollow(path.resolve(Constants.SYMLINK_FILE_NAME));
		boolean isShortenedFile = existsNoFollow(path.resolve(Constants.CONTENTS_FILE_NAME));
		return !isSymlink && !isShortenedFile;
	}

	private static void restoreStagedTarget(Path stagedTarget, Path targetRawPath) throws IOException {
		if (Files.exists(targetRawPath, LinkOption.NOFOLLOW_LINKS)) {
			// Another operation recreated the destination after we staged it; preserve it and keep the staged backup.
			throw new FileAlreadyExistsException(targetRawPath.toString(), null, "Destination was recreated while replacing it");
		}
		Files.move(stagedTarget, targetRawPath);
	}

	private static void deleteCiphertextPath(Path path) throws IOException {
		if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
			return;
		}
		if (Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
			Files.walkFileTree(path, DeletingFileVisitor.INSTANCE);
		} else {
			Files.deleteIfExists(path);
		}
	}

	private static void assertSupportedMoveOptions(CopyOption[] options) {
		for (CopyOption option : options) {
			if (option == null) {
				throw new NullPointerException("options contains null");
			}
			if (option != StandardCopyOption.REPLACE_EXISTING && option != StandardCopyOption.ATOMIC_MOVE && option != LinkOption.NOFOLLOW_LINKS) {
				throw new UnsupportedOperationException("Unsupported move option: " + option);
			}
		}
	}

	private static void assertSourceMoveAccessible(Path sourceRawPath) throws IOException {
		if (!Files.exists(sourceRawPath, LinkOption.NOFOLLOW_LINKS)) {
			throw new NoSuchFileException(sourceRawPath.toString());
		}
		if (!Files.isWritable(sourceRawPath)) {
			throw new AccessDeniedException(sourceRawPath.toString());
		}
		Path sourceParent = sourceRawPath.getParent();
		if (sourceParent != null && !Files.isWritable(sourceParent)) {
			throw new AccessDeniedException(sourceParent.toString());
		}
	}

	private static void assertDestinationMoveAccessible(Path targetRawPath) throws IOException {
		Path targetParent = targetRawPath.getParent();
		if (targetParent != null && !Files.isWritable(targetParent)) {
			throw new AccessDeniedException(targetParent.toString());
		}
	}

	private void moveFile(CryptoPath cleartextSource, CryptoPath cleartextTarget, CopyOption[] options) throws IOException {
		// While moving a file, it is possible to keep the channels open. In order to make this work
		// we need to re-map the OpenCryptoFile entry.
		CiphertextFilePath ciphertextSource = cryptoPathMapper.getCiphertextFilePath(cleartextSource);
		CiphertextFilePath ciphertextTarget = cryptoPathMapper.getCiphertextFilePath(cleartextTarget);
		boolean replaceExisting = ArrayUtils.contains(options, StandardCopyOption.REPLACE_EXISTING);
		checkUsage(cleartextSource, ciphertextSource);
		checkUsage(cleartextTarget, ciphertextTarget);
		try (OpenCryptoFiles.TwoPhaseMove twoPhaseMove = openCryptoFiles.prepareMove(ciphertextSource.getFilePath(), ciphertextTarget.getFilePath(), cleartextTarget, replaceExisting)) {
			if (ciphertextTarget.isShortened()) {
				Files.createDirectories(ciphertextTarget.getRawPath());
				ciphertextTarget.persistLongFileName();
			}
			Files.move(ciphertextSource.getFilePath(), ciphertextTarget.getFilePath(), options);
			twoPhaseMove.commit();
			if (ciphertextSource.isShortened()) {
				Files.walkFileTree(ciphertextSource.getRawPath(), DeletingFileVisitor.INSTANCE);
			}
		}
	}

	private void moveDirectory(CryptoPath cleartextSource, CryptoPath cleartextTarget, CopyOption[] options) throws IOException {
		// Since we only rename the directory file, all ciphertext paths of subresources stay the same.
		// Hence there is no need to re-map OpenCryptoFile entries.
		CiphertextFilePath ciphertextSource = cryptoPathMapper.getCiphertextFilePath(cleartextSource);
		CiphertextFilePath ciphertextTarget = cryptoPathMapper.getCiphertextFilePath(cleartextTarget);
		if (ArrayUtils.contains(options, StandardCopyOption.REPLACE_EXISTING)) {
			// check if not attempting to move atomically:
			if (ArrayUtils.contains(options, StandardCopyOption.ATOMIC_MOVE)) {
				throw new AtomicMoveNotSupportedException(cleartextSource.toString(), cleartextTarget.toString(), "Replacing directories during move requires non-atomic status checks.");
			}
			// check if dir is empty:
			Path targetCiphertextDirContentDir = cryptoPathMapper.getCiphertextDir(cleartextTarget).path();
			boolean targetCiphertextDirExists = true;
			try (DirectoryStream<Path> ds = Files.newDirectoryStream(targetCiphertextDirContentDir, DirectoryStreamFilters.EXCLUDE_DIR_ID_BACKUP)) {
				if (ds.iterator().hasNext()) {
					throw new DirectoryNotEmptyException(cleartextTarget.toString());
				}
			} catch (NoSuchFileException e) {
				targetCiphertextDirExists = false;
			}
			//delete dir link
			Files.walkFileTree(ciphertextTarget.getRawPath(), DeletingFileVisitor.INSTANCE);
			// cleanup content dir
			if (targetCiphertextDirExists) {
				Files.walkFileTree(targetCiphertextDirContentDir, DeletingFileVisitor.INSTANCE);
			}
		}

		// no exceptions until this point, so MOVE:
		Files.move(ciphertextSource.getRawPath(), ciphertextTarget.getRawPath(), options);
		if (ciphertextTarget.isShortened()) {
			ciphertextTarget.persistLongFileName();
		} else {
			Files.deleteIfExists(ciphertextTarget.getInflatedNamePath()); // no longer needed if not shortened
		}
		dirIdProvider.move(ciphertextSource.getDirFilePath(), ciphertextTarget.getDirFilePath());
		cryptoPathMapper.movePathMapping(cleartextSource, cleartextTarget);
	}

	CryptoFileStore getFileStore() {
		return fileStore;
	}

	void createSymbolicLink(CryptoPath cleartextPath, Path target, FileAttribute<?>... attrs) throws IOException {
		assertOpen();
		readonlyFlag.assertWritable();
		assertCleartextNameLengthAllowed(cleartextPath);
		symlinks.createSymbolicLink(cleartextPath, target, attrs);
	}

	CryptoPath readSymbolicLink(CryptoPath cleartextPath) throws IOException {
		assertOpen();
		return symlinks.readSymbolicLink(cleartextPath);
	}

	/* internal methods */

	CryptoPath getRootPath() {
		return rootPath;
	}

	CryptoPath getEmptyPath() {
		return emptyPath;
	}

	void assertCleartextNameLengthAllowed(CryptoPath cleartextPath) throws FileNameTooLongException {
		String filename = Optional.ofNullable(cleartextPath.getFileName()).map(CryptoPath::toString).orElse(""); //fs root has no explicit name
		if (filename.length() > fileSystemProperties.maxCleartextNameLength()) {
			throw new FileNameTooLongException(cleartextPath.toString(), fileSystemProperties.maxCleartextNameLength());
		}
	}

	void assertOpen() {
		if (!open) {
			throw new ClosedFileSystemException();
		}
	}

	@Override
	public String toString() {
		return format("%sCryptoFileSystem(%s)", open ? "" : "closed ", pathToVault);
	}

	//visible for testing
	void checkUsage(CryptoPath cleartextPath, CiphertextFilePath ciphertextPath) throws FileAlreadyInUseException {
		var path = ciphertextPath.getFilePath();
		if (inUseManager.isInUseByOthers(path)) {
			var useInfo = inUseManager.getUseInfo(path).orElse(new UseInfo("UNKNOWN", Instant.now()));
			eventConsumer.accept(new FileIsInUseEvent(cleartextPath, ciphertextPath.getRawPath(), useInfo.owner(), useInfo.lastUpdated(), () -> inUseManager.ignoreInUse(path)));
			throw new FileAlreadyInUseException(ciphertextPath.getRawPath());
		}
	}

}
