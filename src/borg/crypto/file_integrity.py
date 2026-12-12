import hashlib
import io
import json
from hmac import compare_digest
from collections.abc import Callable
from pathlib import Path

from .low_level import XXH64
from ..helpers import IntegrityError
from ..logger import create_logger

logger = create_logger()


class FileLikeWrapper:
    def __init__(self, fd):
        self.fd = fd

    def __enter__(self):
        self.fd.__enter__()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.fd.__exit__(exc_type, exc_val, exc_tb)

    def tell(self):
        return self.fd.tell()

    def seek(self, offset, whence=io.SEEK_SET):
        return self.fd.seek(offset, whence)

    def write(self, data):
        return self.fd.write(data)

    def read(self, n=None):
        return self.fd.read(n)

    def flush(self):
        self.fd.flush()

    def fileno(self):
        return self.fd.fileno()


class FileHashingWrapper(FileLikeWrapper):
    """
    Wrapper for file-like objects that computes a hash on-the-fly while reading/writing.

    WARNING: Seeks should only be used to query the size of the file, not
    to skip data, because skipped data is not read and not hashed into the digest.

    Similarly, skipping while writing to create sparse files is not supported.

    Data has to be read/written in a symmetric fashion, otherwise different
    digests will be generated.

    Note: When used as a context manager read/write operations outside the enclosed scope
    are illegal.
    """

    ALGORITHM: str = None
    FACTORY: Callable = None

    def __init__(self, backing_fd, write, *, pure_hash: bool = False):
        super().__init__(backing_fd)
        self.writing = write
        self.hash = self.FACTORY()
        self.pure_hash = pure_hash  # if True, we don't hash the length of the file

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is None and not self.pure_hash:
            self.hash_length()
        super().__exit__(exc_type, exc_val, exc_tb)

    def write(self, data):
        """
        Write *data* to backing file and update internal state.
        """
        n = super().write(data)
        self.hash.update(data)
        return n

    def read(self, n=None):
        """
        Read *data* from backing file (*n* has the usual meaning) and update internal state.
        """
        data = super().read(n)
        self.hash.update(data)
        return data

    def hexdigest(self):
        """
        Return current digest bytes as a hex string.

        Note: This can be called multiple times.
        """
        return self.hash.hexdigest()

    def update(self, data: bytes):
        self.hash.update(data)

    def hash_length(self, seek_to_end=False):
        if seek_to_end:
            # Add length of file to the hash to avoid problems if only a prefix is read.
            self.seek(0, io.SEEK_END)
        self.hash.update(str(self.tell()).encode())


class SHA256FileHashingWrapper(FileHashingWrapper):
    ALGORITHM = "SHA256"
    FACTORY = hashlib.sha256


class XXH64FileHashingWrapper(FileHashingWrapper):
    # This only exists to support `borg transfer` from borg 1.x repos, see #9935:
    # borg 1.x wrote XXH64 integrity data for the repo index/hints files, so we need
    # XXH64 to verify those when reading a borg 1.x (legacy) repository. borg 2.x writes
    # SHA256 (see SHA256FileHashingWrapper), so XXH64 is only ever used for reading here.
    ALGORITHM = "XXH64"
    FACTORY = XXH64


class NoOpFileHashingWrapper(FileLikeWrapper):
    """Pass-through wrapper used when reading without integrity digests to avoid hashing overhead."""

    ALGORITHM = None

    def __init__(self, backing_fd, write, *, pure_hash: bool = False):
        super().__init__(backing_fd)

    def hexdigest(self):
        return ""

    def update(self, data: bytes):
        pass

    def hash_length(self, seek_to_end=False):
        pass


SUPPORTED_ALGORITHMS = {
    SHA256FileHashingWrapper.ALGORITHM: SHA256FileHashingWrapper,
    XXH64FileHashingWrapper.ALGORITHM: XXH64FileHashingWrapper,
}


class FileIntegrityError(IntegrityError):
    """File failed integrity check: {}"""

    exit_mcode = 91


class IntegrityCheckedFile(FileLikeWrapper):
    def __init__(self, path, write, filename=None, override_fd=None, integrity_data=None):
        self.path = path
        self.writing = write
        mode = "wb" if write else "rb"
        self.file_fd = override_fd or open(path, mode)
        self.file_opened = override_fd is None
        self.digests = {}

        hash_cls = SHA256FileHashingWrapper

        if not write:
            algorithm_and_digests = self.load_integrity_data(path, integrity_data)
            if algorithm_and_digests:
                algorithm, self.digests = algorithm_and_digests
                hash_cls = SUPPORTED_ALGORITHMS[algorithm]
            else:
                # Short-circuit when reading without digests (e.g., no integrity file or unknown algorithm).
                hash_cls = NoOpFileHashingWrapper

        self.hasher = hash_cls(backing_fd=self.file_fd, write=write)
        super().__init__(self.hasher)
        if self.writing or self.digests:
            self.hash_filename(filename)

    def load_integrity_data(self, path, integrity_data):
        if integrity_data is not None:
            return self.parse_integrity_data(path, integrity_data)

    def hash_filename(self, filename=None):
        # Hash the name of the file, but only the basename, ie. not the path.
        # In Borg the name itself encodes the context (eg. index.N, cache, files),
        # while the path doesn't matter, and moving e.g. a repository or cache directory is supported.
        # Changing the name however imbues a change of context that is not permissible.
        # While Borg does not use anything except ASCII in these file names, it's important to use
        # the same encoding everywhere for portability. Using os.fsencode() would be wrong.
        filename = Path(filename or self.path).name
        self.hasher.update(("%10d" % len(filename)).encode())
        self.hasher.update(filename.encode())

    @classmethod
    def parse_integrity_data(cls, path: str, data: str):
        try:
            integrity_data = json.loads(data)
            # Provisions for agility now, implementation later, but make sure the on-disk joint is oiled.
            algorithm = integrity_data["algorithm"]
            if algorithm not in SUPPORTED_ALGORITHMS:
                logger.warning("Cannot verify integrity of %s: Unknown algorithm %r", path, algorithm)
                return
            digests = integrity_data["digests"]
            # Require at least presence of the final digest
            digests["final"]
            return algorithm, digests
        except (ValueError, TypeError, KeyError) as e:
            logger.warning("Could not parse integrity data for %s: %s", path, e)
            raise FileIntegrityError(path)

    def hash_part(self, partname, is_final=False):
        if not self.writing and not self.digests:
            return
        self.hasher.update(("%10d" % len(partname)).encode())
        self.hasher.update(partname.encode())
        self.hasher.hash_length(seek_to_end=is_final)
        digest = self.hasher.hexdigest()
        if self.writing:
            self.digests[partname] = digest
        elif self.digests and not compare_digest(self.digests.get(partname, ""), digest):
            raise FileIntegrityError(self.path)

    def __exit__(self, exc_type, exc_val, exc_tb):
        exception = exc_type is not None

        try:
            if not exception:
                self.hash_part("final", is_final=True)
            self.hasher.__exit__(exc_type, exc_val, exc_tb)
        finally:
            if self.file_opened:
                self.file_fd.close()
        if exception:
            return
        if self.writing:
            self.store_integrity_data(json.dumps({"algorithm": self.hasher.ALGORITHM, "digests": self.digests}))
        elif self.digests:
            logger.debug("Verified integrity of %s", self.path)

    def store_integrity_data(self, data: str):
        self.integrity_data = data


class DetachedIntegrityCheckedFile(IntegrityCheckedFile):
    def __init__(self, path, write, filename=None, override_fd=None):
        super().__init__(path, write, filename, override_fd)
        path_obj = Path(path)
        filename = filename or path_obj.name
        self.output_integrity_file = self.integrity_file_path(path_obj.parent / filename)

    def load_integrity_data(self, path, integrity_data):
        assert not integrity_data, "Cannot pass explicit integrity_data to DetachedIntegrityCheckedFile"
        return self.read_integrity_file(self.path)

    @staticmethod
    def integrity_file_path(path):
        return Path(str(path) + ".integrity")

    @classmethod
    def read_integrity_file(cls, path):
        try:
            with open(cls.integrity_file_path(path)) as fd:
                return cls.parse_integrity_data(path, fd.read())
        except FileNotFoundError:
            logger.info("No integrity file found for %s", path)
        except OSError as e:
            logger.warning("Could not read integrity file for %s: %s", path, e)
            raise FileIntegrityError(path)

    def store_integrity_data(self, data: str):
        with self.output_integrity_file.open("w") as fd:
            fd.write(data)
