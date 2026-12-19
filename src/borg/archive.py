import base64
import concurrent.futures
import errno
import json
import logging
import os
import posixpath
import stat
import sys
import time
import weakref
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext, suppress
from datetime import timedelta
from functools import partial
from io import BytesIO
from itertools import groupby, zip_longest
from collections.abc import Iterator
from shutil import get_terminal_size

from .platformflags import is_win32
from .logger import create_logger

logger = create_logger()

from . import xattr
from .chunkers import get_chunker, Chunk, release_chunk_data
from .cache import ChunkListEntry, build_chunkindex_from_repo, write_chunkindex_to_repo
from .cache import write_chunkindex_invalid, delete_chunkindex_invalid
from .crypto.key import key_factory
from .constants import *  # NOQA
from .digests import ContentDigester
from .crypto.low_level import IntegrityError as IntegrityErrorBase
from .helpers import BackupError, BackupRaceConditionError, BackupItemExcluded
from .helpers import BackupSymlinkParentError, BackupPathTraversalError, BackupDamagedChunksError
from .helpers import BackupOSError, BackupPermissionError, BackupFileNotFoundError, BackupIOError, BackupTimeoutError
from .helpers import HardLinkManager
from .helpers import archive_hostname, archive_username
from .helpers import ChunkIteratorFileWrapper, open_item
from .helpers import Error, IntegrityError, set_ec, sig_int
from .platform import uid2user, user2uid, gid2group, group2gid, get_birthtime_ns, on_different_mounts
from .helpers import parse_timestamp, archive_ts_now
from .helpers import OutputTimestamp, format_timedelta, format_file_size, file_status, FileSize
from .helpers import ArchiveFormatter
from .helpers import safe_encode, make_path_safe, remove_surrogates, text_to_json, join_cmd, remove_dotdot_prefixes
from .helpers import StableDict
from .helpers import bin_to_hex
from .helpers import safe_ns, pax_time_to_ns
from .helpers import ellipsis_truncate, ProgressIndicatorPercent, log_multi, get_progress_dt
from .helpers import os_open, flags_normal, flags_dir, O_, SpecialFileReader
from .helpers import MAP_DATA, MAP_ZERO, MAP_SAME, input_map_check_size
from .helpers import os_stat
from .helpers import msgpack
from .helpers.lrucache import LRUCache
from .manifest import Manifest, ArchiveInfo
from .patterns import PathPrefixPattern, FnmatchPattern, IECommand
from .item import Item, ArchiveItem, ItemDiff
from .platform import acl_get, acl_set, set_flags, get_flags, set_times, swidth
from .hashindex import ChunkIndex, ChunkIndexEntry
from .repository import Repository, PackReader, ArchiveTracker, PackTracker, remove_missing_pack_entries
from .repoobj import RepoObj, object_validator

# macOS: SF_DATALESS marks dataless placeholder files (e.g. cloud files not materialized locally).
# Reading such files triggers downloading their content. stat.SF_DATALESS is only available
# from Python 3.13 on, thus we fall back to the value from macOS' sys/stat.h.
SF_DATALESS = getattr(stat, "SF_DATALESS", 0x40000000)

has_link = hasattr(os, "link")


# order for rendering store stats, grouped by method, then backend, then cache
_STORE_STATS_ORDER = []
for _method in ("info", "list", "load", "store", "delete", "move"):
    _STORE_STATS_ORDER += [f"{_method}_calls", f"{_method}_time", f"{_method}_volume", f"{_method}_throughput"]
_STORE_STATS_ORDER += [
    "backend_load_calls",
    "backend_load_volume",
    "backend_store_calls",
    "backend_store_volume",
    "backend_delete_calls",
    "cache_disabled",
    "cache_hits",
    "cache_misses",
    "cache_hit_ratio",
    "cache_errors",
    "cache_load_calls",
    "cache_load_volume",
    "cache_store_calls",
    "cache_store_volume",
    "cache_delete_calls",
]
del _method


def format_store_stats(stats):
    """Render a borgstore stats dict as one "Store <name>: <value>" line per entry."""

    def format_value(key, value):
        if key.endswith("_throughput"):
            return f"{format_file_size(value)}/s"
        if key.endswith("_volume"):
            return format_file_size(value)
        if key.endswith("_time"):
            return f"{value:.3f} seconds"
        if key.endswith("_ratio"):
            return f"{value * 100:.1f}%"
        return str(value)

    ordered = [key for key in _STORE_STATS_ORDER if key in stats]
    ordered += [key for key in stats if key not in _STORE_STATS_ORDER]
    return "\n".join(f"Store {key.replace('_', ' ')}: {format_value(key, stats[key])}" for key in ordered)


class Statistics:
    def __init__(self, output_json=False):
        self.output_json = output_json
        # usize: size of the data that was new to the repository (the deduplicated size).
        # None means unknown, see Archive.calc_stats().
        self.osize = self.usize = self.nfiles = 0
        self.last_progress = float("-inf")  # monotonic timestamp when progress was last shown, -inf: never
        self.files_stats = defaultdict(int)
        self.chunking_time = 0.0
        self.hashing_time = 0.0
        self.store_stats = {}

    def update(self, size, unique):
        self.osize += size
        if unique:
            self.usize += size

    def __add__(self, other):
        if not isinstance(other, Statistics):
            raise TypeError("can only add Statistics objects")
        stats = Statistics(self.output_json)
        stats.osize = self.osize + other.osize
        stats.usize = self.usize + other.usize
        stats.nfiles = self.nfiles + other.nfiles
        stats.chunking_time = self.chunking_time + other.chunking_time
        stats.hashing_time = self.hashing_time + other.hashing_time
        st1, st2 = self.files_stats, other.files_stats
        stats.files_stats = defaultdict(int, {key: (st1[key] + st2[key]) for key in st1.keys() | st2.keys()})

        return stats

    def __str__(self):
        hashing_time = format_timedelta(timedelta(seconds=self.hashing_time))
        chunking_time = format_timedelta(timedelta(seconds=self.chunking_time))
        result = """\
Number of files: {stats.nfiles}
Original size: {stats.osize_fmt}
Deduplicated size: {stats.usize_fmt}
Time spent in hashing: {hashing_time}
Time spent in chunking: {chunking_time}
Added files: {added_files}
Unchanged files: {unchanged_files}
Modified files: {modified_files}
Error files: {error_files}
Files changed while reading: {files_changed_while_reading}
""".format(
            stats=self,
            hashing_time=hashing_time,
            chunking_time=chunking_time,
            added_files=self.files_stats["A"],
            unchanged_files=self.files_stats["U"],
            modified_files=self.files_stats["M"],
            error_files=self.files_stats["E"],
            files_changed_while_reading=self.files_stats["C"],
        )
        if self.store_stats:
            result += format_store_stats(self.store_stats) + "\n"
        return result

    def __repr__(self):
        return "<{cls} object at {hash:#x} ({self.osize}, {self.usize})>".format(
            cls=type(self).__name__, hash=id(self), self=self
        )

    def as_dict(self):
        d = {"original_size": FileSize(self.osize)}
        if self.usize is not None:  # unknown for an existing archive, see Archive.calc_stats()
            d["deduplicated_size"] = FileSize(self.usize)
        d |= {
            "nfiles": self.nfiles,
            "hashing_time": self.hashing_time,
            "chunking_time": self.chunking_time,
            "files_stats": self.files_stats,
            "store_stats": self.store_stats,
        }
        return d

    def as_raw_dict(self):
        return {"size": self.osize, "nfiles": self.nfiles}

    @classmethod
    def from_raw_dict(cls, **kw):
        self = cls()
        self.osize = kw["size"]
        self.nfiles = kw["nfiles"]
        return self

    @property
    def osize_fmt(self):
        return format_file_size(self.osize)

    @property
    def usize_fmt(self):
        return format_file_size(self.usize)

    def show_progress(self, item=None, final=False, stream=None):
        now = time.monotonic()
        if final or now - self.last_progress > get_progress_dt():
            stream = stream or sys.stderr
            self.last_progress = now
            if self.output_json:
                if not final:
                    data = self.as_dict()
                    if item:
                        data |= text_to_json("path", item.path)
                else:
                    data = {}
                data |= {"time": time.time(), "type": "archive_progress", "finished": final}
                msg = json.dumps(data)
                end = "\n"
            elif not stream.isatty():
                # Non-TTY output: use normal linefeeds and do not truncate the path.
                if not final:
                    # no width limit here, so always show the sizes precisely, see #3559.
                    osize_fmt = format_file_size(self.osize, fine=True)
                    usize_fmt = format_file_size(self.usize, fine=True)
                    msg = f"{osize_fmt} O {usize_fmt} U {self.nfiles} N "
                    msg += remove_surrogates(item.path) if item else ""
                else:
                    msg = ""
                end = "\n"
            else:
                columns, lines = get_terminal_size()
                if not final:
                    # more decimals eat into the space left for the path, so only show them
                    # if the terminal is clearly wider than the classic 80 columns, see #3559.
                    fine = columns >= 110
                    osize_fmt = format_file_size(self.osize, fine=fine)
                    usize_fmt = format_file_size(self.usize, fine=fine)
                    msg = f"{osize_fmt} O {usize_fmt} U {self.nfiles} N "
                    path = remove_surrogates(item.path) if item else ""
                    space = columns - swidth(msg)
                    if space < 12:
                        msg = ""
                        space = columns - swidth(msg)
                    if space >= 8:
                        msg += ellipsis_truncate(path, space)
                else:
                    msg = " " * columns
                end = "\r"
            print(msg, end=end, file=stream, flush=True)


def is_special(mode):
    # file types that get special treatment in --read-special mode
    return stat.S_ISBLK(mode) or stat.S_ISCHR(mode) or stat.S_ISFIFO(mode)


class BackupIO:
    op = ""

    def __call__(self, op=""):
        self.op = op
        return self

    def __enter__(self):
        pass

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type and issubclass(exc_type, OSError):
            E_MAP = {
                errno.EPERM: BackupPermissionError,
                errno.EISDIR: BackupPermissionError,
                errno.EACCES: BackupPermissionError,
                errno.EBUSY: BackupPermissionError,
                errno.ENOENT: BackupFileNotFoundError,
                errno.EIO: BackupIOError,
                errno.ETIMEDOUT: BackupTimeoutError,
            }
            e_cls = E_MAP.get(exc_val.errno, BackupOSError)
            raise e_cls(self.op, exc_val) from exc_val


backup_io = BackupIO()


def backup_io_iter(iterator):
    backup_io.op = "read"
    while True:
        with backup_io:
            try:
                item = next(iterator)
            except StopIteration:
                return
        yield item


class StatOrigAtime:
    """
    An os.stat_result look-alike: all attributes come from *st*, only the
    access time comes from *st_orig*.

    Rationale: borg needs to open() a fs item before it can fstat() it. If the
    platform does not support O_NOATIME (or we are not allowed to use it), that
    open() might have already updated the atime - we do not want to archive such
    an atime, but the one the item had before borg touched it.
    """

    __slots__ = ("_st", "st_atime", "st_atime_ns")

    def __init__(self, st, st_orig):
        self._st = st
        self.st_atime = st_orig.st_atime
        self.st_atime_ns = st_orig.st_atime_ns

    def __getattr__(self, name):
        return getattr(self._st, name)


def stat_update_check(st_old, st_curr):
    """
    this checks for some race conditions between the first filename-based stat()
    we did before dispatching to the (hopefully correct) file type backup handler
    and the (hopefully) fd-based fstat() we did in the handler.

    if there is a problematic difference (e.g. file type changed), we rather
    skip the file than being tricked into a security problem.

    such races should only happen if:
    - we are backing up a live filesystem (no snapshot, not inactive)
    - if files change due to normal fs activity at an unfortunate time
    - if somebody is doing an attack against us
    """
    # assuming that a file type change implicates a different inode change AND that inode numbers
    # are not duplicate in a short timeframe, this check is redundant and solved by the ino check:
    if stat.S_IFMT(st_old.st_mode) != stat.S_IFMT(st_curr.st_mode):
        # in this case, we dispatched to wrong handler - abort
        raise BackupRaceConditionError("file type changed (race condition), skipping file")
    if st_old.st_ino != st_curr.st_ino:
        # in this case, the hard-links-related code in create_helper has the wrong inode - abort!
        raise BackupRaceConditionError("file inode changed (race condition), skipping file")
    if st_old.st_atime_ns != st_curr.st_atime_ns:
        # the atime was updated in between the 2 stat calls - most likely by us, because we
        # had to open the item and O_NOATIME was not available / not usable, see #6194.
        # in the (rare) case that somebody else accessed the item at just that moment, we
        # lose that atime update, but that is much less of an issue than archiving our own.
        return StatOrigAtime(st_curr, st_old)
    # looks ok, we are still dealing with the same thing - return current stat:
    return st_curr


def is_automount(st_old, st_curr, parent_fd, fd):
    """
    Check whether opening the directory triggered an automount, see #6652.

    stat() does not trigger an automount (e.g. autofs, systemd automount units or the ZFS
    snapshot directories in .zfs/snapshot), but opening the directory does. st_old is then the
    stat of the automount point and st_curr (the fstat() of fd) is the stat of the root directory
    of the filesystem that got mounted there, so they look like a different inode.

    We only accept this if both are directories and if fd (the opened directory) is on a
    different mount than parent_fd (its parent directory).
    """
    if parent_fd is None or fd is None:
        return False
    if not (stat.S_ISDIR(st_old.st_mode) and stat.S_ISDIR(st_curr.st_mode)):
        return False
    if st_old.st_ino == st_curr.st_ino and st_old.st_dev == st_curr.st_dev:
        return False
    return on_different_mounts(parent_fd, fd) is True


@contextmanager
def OsOpen(*, flags, path=None, parent_fd=None, name=None, noatime=False, op="open"):
    with backup_io(op):
        fd = os_open(path=path, parent_fd=parent_fd, name=name, flags=flags, noatime=noatime)
    try:
        yield fd
    finally:
        # On windows fd is None for directories.
        if fd is not None:
            os.close(fd)


_extract_workers: int | None = None  # cached worker count for BORG_EXTRACT_WORKERS


def get_extract_workers() -> int:
    """How many threads to use for concurrent chunk decryption and decompression.

    BORG_EXTRACT_WORKERS overrides the default (cpu count, capped at 4).
    If unset or empty, the default is used. 0 or 1 means single-threaded.

    Evaluated lazily on first use (like get_zstd_mt_workers) so invalid values
    are reported via normal borg error handling instead of at import time.
    """
    global _extract_workers
    if _extract_workers is None:
        value = os.environ.get("BORG_EXTRACT_WORKERS", "").strip()
        cpus = os.cpu_count() or 1
        if not value:
            _extract_workers = min(cpus, 4)
        else:
            try:
                configured = int(value)
            except ValueError:
                raise Error(f"BORG_EXTRACT_WORKERS must be an integer, but is: {value!r}") from None
            if configured < 0:
                raise Error(f"BORG_EXTRACT_WORKERS must not be negative, but is: {configured}")
            _extract_workers = configured
    return _extract_workers


def _shutdown_pool(pool: ThreadPoolExecutor, pid: int) -> None:
    if os.getpid() == pid:
        pool.shutdown(wait=True)


class DownloadPipeline:
    # A content data stream may reference the same chunk many times (e.g. the all-zero
    # chunks of a sparse file, see issue #1678), thus cache the most recently parsed
    # chunks, so repeated chunks do not get decrypted, authenticated and decompressed
    # again. Chunks can be up to MAX_DATA_SIZE bytes, thus keep the cache small.
    PARSED_CACHE_SIZE = 4

    def __init__(self, repository, repo_objs):
        self.repository = repository
        self.repo_objs = repo_objs
        # parsed_cache is only accessed on the main thread (never from worker threads).
        self.parsed_cache = LRUCache(capacity=self.PARSED_CACHE_SIZE)  # (id, ro_type) -> data
        self._pool: ThreadPoolExecutor | None = None
        self._pool_workers = 0
        self._pool_pid = 0
        self._pool_finalizer = None

    def _get_pool(self, workers: int) -> ThreadPoolExecutor:
        if self._pool is not None:
            if os.getpid() != self._pool_pid:
                # do not shut down a pool inherited across fork
                self._pool = None
                self._pool_workers = 0
                self._pool_pid = 0
                self._pool_finalizer = None
            elif self._pool_workers == workers:
                return self._pool
            else:
                self.close()
        pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="borg-extract")
        self._pool = pool
        self._pool_workers = workers
        self._pool_pid = os.getpid()
        self._pool_finalizer = weakref.finalize(self, _shutdown_pool, pool, self._pool_pid)
        return pool

    def close(self) -> None:
        if self._pool_finalizer is not None:
            self._pool_finalizer()
        self._pool = None
        self._pool_workers = 0
        self._pool_pid = 0
        self._pool_finalizer = None

    def unpack_many(self, ids, *, filter=None):
        """
        Return iterator of items.

        *ids* is a chunk ID list of an item content data stream.
        *filter* is an optional callable to decide whether an item will be yielded, default: yield all items.
        """
        unpacker = msgpack.Unpacker(use_list=False)
        for data in self.fetch_many(ids, ro_type=ROBJ_ARCHIVE_STREAM, replacement_chunk=False):
            if data is None:
                continue  # archive stream chunk missing
            unpacker.feed(data)
            for _item in unpacker:
                item = Item(internal_dict=_item)
                if filter is None or filter(item):
                    if "chunks" in item:
                        item.chunks = [ChunkListEntry(*e) for e in item.chunks]
                    if "chunks_healthy" in item:  # legacy
                        item.chunks_healthy = [ChunkListEntry(*e) for e in item.chunks_healthy]
                    yield item

    def fetch_many(self, chunks, ro_type=None, replacement_chunk=True, replace_corrupted=False, damaged=None):
        """
        Yield the plaintext data of *chunks* (ChunkListEntry objects or bare chunk ids), in order.

        A chunk that is missing from the repository or that is corrupted (does not authenticate,
        decrypt or decompress) can not be returned as it was. If *replacement_chunk* is set and
        the chunk size is known (ChunkListEntry), a missing chunk is replaced by an all-zero chunk
        of the correct size and an error is logged; otherwise it yields None. A corrupted chunk
        is replaced the same way if additionally *replace_corrupted* is set (extract and mount
        do that, so a damaged file still comes out with the right size); otherwise it raises
        IntegrityError, so commands that create new archives or repositories from the data
        (recreate, transfer) abort instead of storing all-zero data as if it were the content.
        If *damaged* is a list, the ids of the replaced chunks are appended to it, so the caller
        can report the affected file.
        """
        assert ro_type is not None

        def replacement(id, size, problem):
            # all-zero chunk of the correct size, so the content stream keeps its offsets.
            logger.error(f"repository object {bin_to_hex(id)} {problem}, returning {size} zero bytes.")
            if damaged is not None:
                damaged.append(id)
            data = zeros[:size]
            assert len(data) == size, f"replacement chunk size {size} exceeds {len(zeros)}"
            return data

        ids = []
        sizes = []
        if all(isinstance(chunk, ChunkListEntry) for chunk in chunks):
            for chunk in chunks:
                ids.append(chunk.id)
                sizes.append(chunk.size)
        elif all(isinstance(chunk, bytes) for chunk in chunks):
            ids = list(chunks)
            sizes = [None] * len(ids)
        else:
            raise TypeError(f"unsupported or mixed element types: {chunks}")
        # All-zero chunks can be served directly from the zeros constant, without repository access.
        zero_flags = zero_chunk_flags(ids, sizes, self.repo_objs.key.id_hash)
        fetch_ids = [id for id, zero in zip(ids, zero_flags) if not zero]
        if ro_type == ROBJ_ARCHIVE_STREAM:
            # item metadata chunks are small and spread over packs that mostly hold file content chunks,
            # so read just their byte ranges instead of loading whole packs.
            fetched = self.repository.gather_many(fetch_ids, raise_missing=False)
        else:
            fetched = self.repository.get_many(fetch_ids, raise_missing=False)
        workers = get_extract_workers()
        use_pool = workers > 1 and len(fetch_ids) > 1 and getattr(self.repo_objs.key, "decrypt_thread_safe", False)
        if not use_pool:
            for id, size, zero in zip(ids, sizes, zero_flags):
                if zero:
                    yield zeros[:size]
                    continue
                cdata = next(fetched)
                if cdata is None:
                    if replacement_chunk and size is not None:
                        data = replacement(id, size, "missing")
                    else:
                        logger.error(f"repository object {bin_to_hex(id)} missing, returning None.")
                        data = None
                else:
                    try:
                        data = self.parsed_cache[(id, ro_type)]
                    except KeyError:
                        try:
                            _, data = self.repo_objs.parse(id, cdata, ro_type=ro_type)
                        except IntegrityErrorBase as err:
                            if not (replacement_chunk and replace_corrupted and size is not None):
                                raise
                            data = replacement(id, size, f"corrupted ({err})")
                        else:
                            self.parsed_cache[(id, ro_type)] = data
                assert data is None or size is None or len(data) == size
                yield data
            return

        pool = self._get_pool(workers)
        max_in_flight = 2 * workers
        pending = deque()  # (kind, id, size, value)
        in_flight = {}  # (id, ro_type) -> Future (main thread only)
        items_iter = iter(zip(ids, sizes, zero_flags))
        exhausted = False
        try:
            while True:
                while not exhausted and len(pending) < max_in_flight:
                    try:
                        id, size, zero = next(items_iter)
                    except StopIteration:
                        exhausted = True
                        break
                    if zero:
                        pending.append(("ready", id, size, zeros[:size]))
                        continue
                    cdata = next(fetched)
                    if cdata is None:
                        pending.append(("missing", id, size, None))
                        continue
                    cache_key = (id, ro_type)
                    try:
                        cached = self.parsed_cache[cache_key]
                    except KeyError:
                        fut = in_flight.get(cache_key)
                        if fut is None:
                            fut = pool.submit(self.repo_objs.parse, id, cdata, ro_type=ro_type)
                            in_flight[cache_key] = fut
                        pending.append(("future", id, size, fut))
                    else:
                        pending.append(("ready", id, size, cached))
                if not pending:
                    break
                kind, id, size, value = pending.popleft()
                if kind == "ready":
                    data = value
                elif kind == "missing":
                    if replacement_chunk and size is not None:
                        data = replacement(id, size, "missing")
                    else:
                        logger.error(f"repository object {bin_to_hex(id)} missing, returning None.")
                        data = None
                else:
                    cache_key = (id, ro_type)
                    if in_flight.get(cache_key) is value:
                        del in_flight[cache_key]
                    try:
                        _, data = value.result()
                    except IntegrityErrorBase as err:
                        if not (replacement_chunk and replace_corrupted and size is not None):
                            raise
                        data = replacement(id, size, f"corrupted ({err})")
                    else:
                        self.parsed_cache[cache_key] = data
                assert data is None or size is None or len(data) == size
                yield data
        finally:
            if pending:
                running = []
                for kind, _, _, value in pending:
                    if kind == "future" and not value.cancel():
                        running.append(value)
                if running:
                    concurrent.futures.wait(running)


class ChunkBuffer:
    BUFFER_SIZE = 8 * 1024 * 1024

    def __init__(self, key, chunker_params=ITEMS_CHUNKER_PARAMS):
        self.buffer = BytesIO()
        self.packer = msgpack.Packer()
        self.chunks = []
        self.key = key
        self.chunker = get_chunker(*chunker_params, key=self.key, sparse=False)
        self.saved_chunks_len = None

    def add(self, item):
        self.buffer.write(self.packer.pack(item.as_dict()))
        if self.is_full():
            self.flush()

    def write_chunk(self, chunk):
        raise NotImplementedError

    def flush(self, flush=False):
        if self.buffer.tell() == 0:
            return
        self.buffer.seek(0)
        # The chunker returns a memoryview to its internal buffer,
        # thus a copy is needed before resuming the chunker iterator.
        # the metadata stream may produce all-zero chunks, so deal
        # with CH_ALLOC (and CH_HOLE, for completeness) here.
        chunks = []
        for chunk in self.chunker.chunkify(self.buffer):
            alloc = chunk.meta["allocation"]
            if alloc == CH_DATA:
                data = bytes(chunk.data)
                release_chunk_data(chunk.data)
            elif alloc in (CH_ALLOC, CH_HOLE):
                data = zeros[: chunk.meta["size"]]
            else:
                raise ValueError("chunk allocation has unsupported value of %r" % alloc)
            chunks.append(data)
        self.buffer.seek(0)
        self.buffer.truncate(0)
        # Leave the last partial chunk in the buffer unless flush is True
        end = None if flush or len(chunks) == 1 else -1
        for chunk in chunks[:end]:
            self.chunks.append(self.write_chunk(chunk))
        if end == -1:
            self.buffer.write(chunks[-1])

    def is_full(self):
        return self.buffer.tell() > self.BUFFER_SIZE


class CacheChunkBuffer(ChunkBuffer):
    def __init__(self, cache, key, stats, chunker_params=ITEMS_CHUNKER_PARAMS):
        super().__init__(key, chunker_params)
        self.cache = cache
        self.stats = stats

    def write_chunk(self, chunk):
        id_, _ = self.cache.add_chunk(self.key.id_hash(chunk), {}, chunk, stats=self.stats, ro_type=ROBJ_ARCHIVE_STREAM)
        logger.debug(f"writing item metadata stream chunk {bin_to_hex(id_)}")
        return id_


def get_item_uid_gid(item, *, numeric, uid_forced=None, gid_forced=None, uid_default=0, gid_default=0):
    if uid_forced is not None:
        uid = uid_forced
    else:
        uid = None if numeric else user2uid(item.get("user"))
        uid = item.get("uid") if uid is None else uid
        if uid is None or uid < 0:
            uid = uid_default
    if gid_forced is not None:
        gid = gid_forced
    else:
        gid = None if numeric else group2gid(item.get("group"))
        gid = item.get("gid") if gid is None else gid
        if gid is None or gid < 0:
            gid = gid_default
    return uid, gid


def archive_get_items(metadata, *, repo_objs, repository):
    if "item_ptrs" in metadata:  # looks like a v2+ archive
        assert "items" not in metadata
        items = []
        for id, cdata in zip(metadata.item_ptrs, repository.gather_many(metadata.item_ptrs)):
            _, data = repo_objs.parse(id, cdata, ro_type=ROBJ_ARCHIVE_CHUNKIDS)
            ids = msgpack.unpackb(data)
            items.extend(ids)
        return items

    if "items" in metadata:  # legacy, v1 archive
        assert "item_ptrs" not in metadata
        return metadata.items


def archive_put_items(chunk_ids, *, repo_objs, cache=None, stats=None, add_reference=None):
    """gets a (potentially large) list of archive metadata stream chunk ids and writes them to repo objects"""
    item_ptrs = []
    for i in range(0, len(chunk_ids), IDS_PER_CHUNK):
        data = msgpack.packb(chunk_ids[i : i + IDS_PER_CHUNK])
        id = repo_objs.id_hash(data)
        logger.debug(f"writing item_ptrs chunk {bin_to_hex(id)}")
        if cache is not None and stats is not None:
            cache.add_chunk(id, {}, data, stats=stats, ro_type=ROBJ_ARCHIVE_CHUNKIDS)
        elif add_reference is not None:
            cdata = repo_objs.format(id, {}, data, ro_type=ROBJ_ARCHIVE_CHUNKIDS)
            add_reference(id, len(data), cdata)
        else:
            raise NotImplementedError
        item_ptrs.append(id)
    return item_ptrs


class Archive:
    class AlreadyExists(Error):
        """Archive {} already exists"""

        exit_mcode = 30

    class DoesNotExist(Error):
        """Archive {} does not exist"""

        exit_mcode = 31

    class IncompatibleFilesystemEncodingError(Error):
        """Failed to encode filename "{}" into file system encoding "{}". Consider configuring the LANG environment variable."""

        exit_mcode = 32

    class ExtractionDirNotEmpty(Error):
        """Extraction directory {} is not empty. Use --continue to extract into a non-empty directory: existing files that differ from the archived files will be replaced and the result will be a mix of existing and extracted files."""

        exit_mcode = 33

    def __init__(
        self,
        manifest,
        name,
        *,
        cache=None,
        create=False,
        numeric_ids=False,
        noatime=False,
        noctime=False,
        noflags=False,
        noacls=False,
        noxattrs=False,
        progress=False,
        chunker_params=CHUNKER_PARAMS,
        timestamp=None,
        start=None,
        end=None,
        log_json=False,
        deleted=False,
    ):
        info = None
        if isinstance(name, ArchiveInfo):
            # an archive listed by manifest.archives: if the info carries the archive's metadata, there is
            # no need to look the archive up again and load its metadata. otherwise, look it up by id.
            info = name if name.metadata is not None else None
            name = name.id
        name_is_id = isinstance(name, bytes)
        if not name_is_id:
            assert len(name) <= 255
        self.cwd = os.getcwd()
        # cache of parent directory paths verified (during extraction) to be real
        # directories and not symlinks, so we do not have to lstat them again and again.
        self.safe_dirs = set()
        assert isinstance(manifest, Manifest)
        self.manifest = manifest
        self.key = manifest.repo_objs.key
        self.repo_objs = manifest.repo_objs
        self.repository = manifest.repository
        self.cache = cache
        self.stats = Statistics(output_json=log_json)
        self.show_progress = progress
        self.name = name  # overwritten later with name from archive metadata
        self.name_in_manifest = name  # can differ from .name later (if borg check fixed duplicate archive names)
        self.comment = None
        self.tags = None
        self._item_ids = None  # see the item_ids property
        self.numeric_ids = numeric_ids
        self.noatime = noatime
        self.noctime = noctime
        self.noflags = noflags
        self.noacls = noacls
        self.noxattrs = noxattrs
        self.chunker_params = chunker_params
        self.start = start if start is not None else archive_ts_now()
        self.end = end if end is not None else self.start
        self.timestamp = timestamp if timestamp is not None else self.start
        self.pipeline = DownloadPipeline(self.repository, self.repo_objs)
        self.create = create
        if self.create:
            self.items_buffer = CacheChunkBuffer(self.cache, self.key, self.stats)
            self.tags = set()
        else:
            if info is None:
                if name_is_id:
                    # we also go over the manifest here to avoid soft-deleted archives,
                    # except if we explicitly request one via deleted=True.
                    info = self.manifest.archives.get_by_id(name, deleted=deleted)
                else:
                    info = self.manifest.archives.get(name)
                if info is None:
                    raise self.DoesNotExist(bin_to_hex(name) if name_is_id else name)
            self.load(info.id, metadata=info.metadata)

    def _load_meta(self, id):
        cdata = self.repository.get(id)
        _, data = self.repo_objs.parse(id, cdata, ro_type=ROBJ_ARCHIVE_META)
        archive = self.key.unpack_archive(data)
        metadata = ArchiveItem(internal_dict=archive)
        if metadata.version not in (1, 2):  # legacy: still need to read v1 archives
            raise Exception("Unknown archive metadata version")
        return metadata

    def load(self, id, *, metadata=None):
        # metadata: the archive's ArchiveItem if the caller already has it (see ArchiveInfo.metadata).
        self.id = id
        self.metadata = metadata if metadata is not None else self._load_meta(self.id)
        self.name = self.metadata.name
        self.comment = self.metadata.get("comment", "")
        self.tags = set(self.metadata.get("tags", []))
        self._item_ids = None  # see the item_ids property

    @property
    def item_ids(self):
        """The ids of this archive's item metadata stream chunks.

        Resolved lazily and cached: for a v2 archive, getting them means reading the item_ptrs
        chunks from the repository, so archive metadata consumers that do not iterate over the
        items (e.g. "borg repo-list") must not pay for it.
        """
        if self._item_ids is None:
            self._item_ids = archive_get_items(self.metadata, repo_objs=self.repo_objs, repository=self.repository)
        return self._item_ids

    @property
    def ts(self):
        """Nominal archive timestamp in UTC."""
        ts = self.metadata.time
        return parse_timestamp(ts)

    @property
    def ts_start(self):
        """Timestamp of archive operation start in UTC."""
        # fall back to "time" in case "start" is not found
        ts = self.metadata.get("start") or self.metadata.time
        return parse_timestamp(ts)

    @property
    def ts_end(self):
        """Timestamp of archive operation end in UTC."""
        # fall back to "time" in case "end" or "time_end" are not found
        ts = self.metadata.get("end") or self.metadata.get("time_end") or self.metadata.time
        return parse_timestamp(ts)

    @property
    def fpr(self):
        return bin_to_hex(self.id)

    @property
    def duration(self):
        return format_timedelta(self.end - self.start)

    @property
    def duration_from_meta(self):
        return format_timedelta(self.ts_end - self.ts)

    def info(self):
        if self.create:
            stats = self.stats
            ts = self.timestamp
            start = self.start
            end = self.end
        else:
            stats = self.calc_stats(self.cache)
            ts = self.ts
            start = self.ts_start
            end = self.ts_end
        info = {
            "name": self.name,
            "id": self.fpr,
            "time": OutputTimestamp(ts),
            "start": OutputTimestamp(start),
            "end": OutputTimestamp(end),
            "duration": (end - start).total_seconds(),
            "stats": stats.as_dict(),
        }
        if self.create:
            info["command_line"] = join_cmd(sys.argv)
        else:
            info |= {
                "command_line": self.metadata.command_line,
                "cwd": self.metadata.get("cwd", ""),
                "hostname": self.metadata.hostname,
                "username": self.metadata.username,
                "comment": self.metadata.get("comment", ""),
                "tags": sorted(self.tags),
                "chunker_params": self.metadata.get("chunker_params", ""),
            }
        return info

    def __str__(self):
        return """\
Repository: {location}
Archive name: {0.name}
Archive fingerprint: {0.fpr}
Time (nominal): {time}
Time (start):   {start}
Time (end):     {end}
Duration: {0.duration}
""".format(
            self,
            time=OutputTimestamp(self.timestamp),
            start=OutputTimestamp(self.start),
            end=OutputTimestamp(self.end),
            location=self.repository._location.canonical_path(),
        )

    def __repr__(self):
        return "Archive(%r)" % self.name

    def item_filter(self, item, filter=None):
        return filter(item) if filter else True

    def iter_items(self, filter=None):
        yield from self.pipeline.unpack_many(self.item_ids, filter=lambda item: self.item_filter(item, filter))

    def add_item(self, item, show_progress=True, stats=None):
        if show_progress and self.show_progress:
            if stats is None:
                stats = self.stats
            stats.show_progress(item=item)
        self.items_buffer.add(item)

    def save(self, name=None, comment=None, timestamp=None, stats=None, additional_metadata=None):
        name = name or self.name
        self.items_buffer.flush(flush=True)  # this adds the size of metadata stream chunks to stats.osize
        item_ptrs = archive_put_items(
            self.items_buffer.chunks, repo_objs=self.repo_objs, cache=self.cache, stats=self.stats
        )  # this adds the sizes of the item ptrs chunks to stats.osize
        start = self.start
        end = self.end = archive_ts_now()
        nominal = start if timestamp is None else timestamp
        self.timestamp = nominal
        metadata = {
            "version": 2,
            "name": name,
            "comment": comment or "",
            "tags": list(sorted(self.tags)),
            "item_ptrs": item_ptrs,  # see #1473
            "command_line": join_cmd(sys.argv),
            "cwd": self.cwd,
            "hostname": archive_hostname(),
            "username": archive_username(),
            "time": nominal.isoformat(timespec="microseconds"),
            "start": start.isoformat(timespec="microseconds"),
            "end": end.isoformat(timespec="microseconds"),
            "chunker_params": self.chunker_params,
        }
        # we always want to create archives with the addtl. metadata (nfiles, etc.),
        # because borg info relies on them. so, either use the given stats (from args)
        # or fall back to self.stats if it was not given.
        stats = stats or self.stats
        metadata |= {"size": stats.osize, "nfiles": stats.nfiles}
        metadata |= additional_metadata or {}
        if metadata.get("cwd") is None:
            del metadata["cwd"]
        # flushing here will empty the pack writer buffer,
        # so that the ArchiveItem will create a tiny separate pack,
        # which will perform better for borg repo-list.
        self.repository.flush()
        metadata = ArchiveItem(metadata)
        data = self.key.pack_metadata(metadata.as_dict())
        self.id = self.repo_objs.id_hash(data)
        try:
            self.cache.add_chunk(self.id, {}, data, stats=self.stats, ro_type=ROBJ_ARCHIVE_META)
        except IntegrityError as err:
            err_msg = str(err)
            # hack to avoid changing the RPC protocol by introducing new (more specific) exception class
            if "More than allowed put data" in err_msg:
                raise Error("%s - archive too big (issue #1473)!" % err_msg)
            else:
                raise
        # the index fragment(s) covering this session's chunks must be stored before the archive
        # pointer: the pointer write below is the commit point, and a committed archive must have
        # complete index coverage. A crash before the pointer is written merely leaves an index
        # fragment referencing uncommitted objects, which compact/rebuild prunes (#10239).
        self.cache.write_chunks_index()
        self.manifest.archives.create(name, self.id, metadata.time)
        return metadata

    def calc_stats(self, cache, want_unique=True):
        stats = Statistics()
        # The deduplicated size of an existing archive is unknown: computing it is expensive (see borg analyze),
        # it is only known for the stats collected while creating an archive.
        stats.usize = None
        stats.nfiles = self.metadata.nfiles
        stats.osize = self.metadata.size
        return stats

    def _check_safe_parent(self, archived_path):
        """Refuse *archived_path* if its parent directory chain is not safe for extraction.

        *archived_path* is a path as stored in the archive, relative to self.cwd. As elsewhere in
        borg 2, it is split on "/": archived paths always use "/" as the separator, even on Windows.
        borg create never produces a path containing ".." or a path below a symlinked directory,
        so such a path can only come from a malicious or corrupted archive and could be used to
        access a location outside the extraction directory.

        Raises BackupPathTraversalError if a parent component is "..", or
        BackupSymlinkParentError if an existing parent component is a symlink (or other
        non-directory). Directories verified to be safe are cached in self.safe_dirs, so each
        directory is only lstat'ed once per extraction.
        """
        parent_components = [c for c in archived_path.split("/")[:-1] if c not in ("", ".")]
        # Reject ".." up front: this keeps the lstat walk below from climbing above self.cwd,
        # and makes the early "break" on a not-yet-existing component safe (it can not skip a
        # later "..").
        if ".." in parent_components:
            raise BackupPathTraversalError(archived_path)
        # Every *existing* parent directory component must be a real directory, not a symlink.
        current = self.cwd
        for component in parent_components:
            current = os.path.join(current, component)
            if current in self.safe_dirs:
                continue
            try:
                st = os.lstat(current)
            except FileNotFoundError:
                # parent does not exist yet, it will be created (as a real directory) below an
                # already-verified-safe chain.
                break
            if not stat.S_ISDIR(st.st_mode):
                # os.lstat does not follow symlinks, so a symlinked parent shows up here as a
                # non-directory. Refuse to follow it out of the extraction directory.
                raise BackupSymlinkParentError(archived_path)
            self.safe_dirs.add(current)  # verified real directory, skip re-stat for later items

    @contextmanager
    def extract_helper(self, item, path, hlm, *, dry_run=False):
        hardlink_set = False
        # Hard link?
        if "hlid" in item:
            link_target = hlm.retrieve(id=item.hlid)
            if link_target is not None and has_link:
                if not dry_run:
                    # another hard link to same inode (same hlid) was extracted previously, just link to it.
                    # Security (CVE-2026-62268): follow_symlinks=False makes a hardlinked symlink link the
                    # symlink itself (a faithful restore) rather than the external file it points to -
                    # otherwise a crafted archive (symlink -> /etc/shadow, plus a contentless hardlink
                    # sharing its hlid) could hardlink an arbitrary external file into the extracted tree.
                    # Guard with supports_follow_symlinks so we do not raise NotImplementedError (which
                    # backup_io would not catch) on platforms where os.link ignores follow_symlinks.
                    with backup_io("link"):
                        if os.link in os.supports_follow_symlinks:
                            os.link(link_target, path, follow_symlinks=False)
                        else:
                            os.link(link_target, path)
                hardlink_set = True
        yield hardlink_set
        if not hardlink_set:
            if "hlid" in item and has_link:
                # Update entry with extracted item path, so that following hard links don't extract twice.
                # We have hardlinking support, so we will hard link not extract.
                hlm.remember(id=item.hlid, info=path)
            else:
                # Broken platform with no hardlinking support.
                # In this case, we *want* to extract twice, because there is no other way.
                pass

    def extract_item(
        self,
        item,
        *,
        restore_attrs=True,
        dry_run=False,
        stdout=False,
        sparse=False,
        hlm=None,
        pi=None,
        continue_extraction=False,
    ):
        """
        Extract archive item.

        :param item: the item to extract
        :param restore_attrs: restore file attributes
        :param dry_run: do not write any data
        :param stdout: write extracted data to stdout
        :param sparse: write sparse files (chunk-granularity, independent of the original being sparse)
        :param hlm: maps hlid to link_target for extracting subtrees with hard links correctly
        :param pi: ProgressIndicatorPercent (or similar) for file extraction progress (in bytes)
        :param continue_extraction: continue a previously interrupted extraction of the same archive
        """

        def same_item(item, st):
            """Is the archived item the same as the filesystem item at the same path with stat st?"""
            is_file = stat.S_ISREG(st.st_mode)
            is_dir = stat.S_ISDIR(st.st_mode)
            if not (is_file or is_dir):
                # we only "optimize" for regular files and directories.
                # other file types are less frequent and have no content extraction we could "optimize away".
                return False
            if item.mode != st.st_mode:
                # we want to extract a different type of file than what is present in the filesystem.
                return False
            if is_file and item.size != st.st_size:
                # the size check catches incomplete previous regular file extraction
                return False
            if item.get("mtime") != st.st_mtime_ns:
                # note: mtime is "extracted" late, after xattrs and ACLs, but before flags.
                return False
            # this is good enough for the intended use case:
            # continuing an extraction of same archive that initially started in an empty directory.
            # there is a very small risk that "bsdflags" of one file are wrong:
            # if a previous extraction was interrupted between setting the mtime and setting non-default flags.
            return True

        if dry_run or stdout:
            with self.extract_helper(item, "", hlm, dry_run=dry_run or stdout) as hardlink_set:
                if not hardlink_set:
                    # it does not really set hard links due to dry_run, but behave the same as non-dry_run.
                    if "chunks" in item:
                        item_chunks_size = 0
                        damaged = []  # ids of missing/corrupted chunks that were replaced by zeros
                        for data in self.pipeline.fetch_many(
                            item.chunks, ro_type=ROBJ_FILE_STREAM, replace_corrupted=True, damaged=damaged
                        ):
                            if pi:
                                pi.show(increase=len(data), info=[remove_surrogates(item.path)])
                            if stdout:
                                sys.stdout.buffer.write(data)
                            item_chunks_size += len(data)
                        if stdout:
                            sys.stdout.buffer.flush()
                        if "size" in item:
                            item_size = item.size
                            if item_size != item_chunks_size:
                                raise BackupError(
                                    "Size inconsistency detected: size {}, chunks size {}".format(
                                        item_size, item_chunks_size
                                    )
                                )
                        if damaged:
                            raise BackupDamagedChunksError(len(damaged))
            return

        dest = self.cwd
        path = os.path.join(dest, item.path)
        # Refuse to extract items whose parent directory path is not safe (a symlinked parent or
        # a path containing ".."). Without this check, the "remove existing file" block and the
        # open()/mkdir()/symlink() calls below would follow such a parent path and could delete or
        # overwrite files outside the extraction directory (e.g. /etc/passwd).
        self.safe_dirs.discard(path)  # path is about to be (re)created; never trust a stale entry for it
        self._check_safe_parent(item.path)
        # Attempt to remove existing files, ignore errors on failure
        try:
            st = os.stat(path, follow_symlinks=False)
            if continue_extraction and same_item(item, st):
                # we already have fully extracted this file in a previous run.
                if pi:
                    pi.show(increase=item.get_size(), info=[remove_surrogates(item.path)])
                if "hlid" not in item or not has_link:
                    return  # done!
                # it is part of a group of hard links, keep the group together:
                link_target = hlm.retrieve(id=item.hlid)
                if link_target is None:
                    # first item of the group: the following items of the group get hard linked to it.
                    hlm.remember(id=item.hlid, info=path)
                    return
                if os.path.samestat(st, os.stat(link_target, follow_symlinks=False)):
                    return  # done! it already is a hard link to the first item of the group.
                # it is a separate file: replace it by a hard link to the first item of the group.
            if not stat.S_ISDIR(st.st_mode):
                os.unlink(path)
            elif stat.S_ISDIR(item.mode):
                # if we have an existing directory and we want to extract a directory,
                # we just use the existing one and do not remove it.
                # This fixes the issue that the existing directory might be a BTRFS subvolume.
                # If we removed it, we would lose the subvolume, see #4233.
                pass
            else:
                os.rmdir(path)  # only works for empty directories
        except UnicodeEncodeError:
            raise self.IncompatibleFilesystemEncodingError(path, sys.getfilesystemencoding()) from None
        except OSError:
            pass

        def make_parent(path):
            parent_dir = os.path.dirname(path)
            if parent_dir in self.safe_dirs:
                # the parent path guard above already verified (this extraction) that parent_dir
                # exists and is a real directory, so there is nothing to do and no need to stat it.
                return
            if not os.path.exists(parent_dir):
                os.makedirs(parent_dir)
            # remember parent_dir as a real directory (it either existed - e.g. dest - or we just
            # created it below an already-verified-safe chain), so later items can skip the stat.
            self.safe_dirs.add(parent_dir)

        mode = item.mode
        if stat.S_ISREG(mode):
            with backup_io("makedirs"):
                make_parent(path)
            with self.extract_helper(item, path, hlm) as hardlink_set:
                if hardlink_set:
                    return
                with backup_io("open"):
                    fd = open(path, "wb")
                try:
                    trailing_hole = False
                    damaged = []  # ids of missing/corrupted chunks that were replaced by zeros
                    for data in self.pipeline.fetch_many(
                        item.chunks, ro_type=ROBJ_FILE_STREAM, replace_corrupted=True, damaged=damaged
                    ):
                        if pi:
                            pi.show(increase=len(data), info=[remove_surrogates(item.path)])
                        with backup_io("write"):
                            if sparse and zeros.startswith(data):
                                # all-zero chunk: create a hole in a sparse file
                                fd.seek(len(data), 1)
                                trailing_hole = True
                            else:
                                fd.write(data)
                                trailing_hole = False
                    with backup_io("truncate_and_attrs"):
                        pos = item_chunks_size = fd.tell()
                        if is_win32 and trailing_hole and pos > 0:
                            # Windows: truncate() does not zero-fill properly (no VDL update).
                            # Writing a single zero at the end forces NTFS to zero-fill the hole
                            # and update valid data length.
                            fd.seek(pos - 1)
                            fd.write(b"\0")
                        fd.truncate(pos)
                        fd.flush()
                        self.restore_attrs(path, item, fd=fd.fileno())
                except BaseException:
                    # Something failed (usually a BackupOSError from above, which the caller reports as a
                    # warning for this file). fd is a buffered writer, so close() flushes what is still
                    # buffered - for a small file, that is its complete content - and if the write above
                    # failed (e.g. disk full), it fails again here. Do not let that replace the exception
                    # in flight: the file's failure is already reported by it, and a repository error or
                    # a KeyboardInterrupt must not be turned into a per-file warning.
                    with suppress(OSError):
                        fd.close()
                    raise
                # close() can fail like a write does (it flushes buffered data, and close(2) itself can
                # fail, e.g. on NFS), so it must be a backup_io error, i.e. a warning for this file - a
                # plain OSError would abort the whole extraction.
                with backup_io("close"):
                    fd.close()
                if "size" in item:
                    item_size = item.size
                    if item_size != item_chunks_size:
                        raise BackupError(
                            f"Size inconsistency detected: size {item_size}, chunks size {item_chunks_size}"
                        )
                if damaged:
                    # the file is complete (size, attrs), but parts of its content are all-zero replacements.
                    raise BackupDamagedChunksError(len(damaged))
            return
        with backup_io:
            # No repository access beyond this point.
            if stat.S_ISDIR(mode):
                make_parent(path)
                if not os.path.exists(path):
                    os.mkdir(path)
                if restore_attrs:
                    # note: if we did not create the directory freshly, existing attributes
                    # might get mixed up with the archived attributes. this is acceptable,
                    # considering we usually extract into an empty base directory.
                    # when continuing an extraction, the existing attributes and the archived
                    # attributes should be identical anyway.
                    # Also, we want to avoid #4223 (losing btrfs subvolumes).
                    self.restore_attrs(path, item)
            elif stat.S_ISLNK(mode):
                make_parent(path)
                with self.extract_helper(item, path, hlm) as hardlink_set:
                    if hardlink_set:
                        # unusual, but possible: this is a hardlinked symlink.
                        return
                    target = item.target
                    try:
                        os.symlink(target, path)
                    except UnicodeEncodeError:
                        raise self.IncompatibleFilesystemEncodingError(target, sys.getfilesystemencoding()) from None
                    self.restore_attrs(path, item, symlink=True)
            elif stat.S_ISFIFO(mode):
                make_parent(path)
                with self.extract_helper(item, path, hlm) as hardlink_set:
                    if hardlink_set:
                        return
                    os.mkfifo(path)
                    self.restore_attrs(path, item)
            elif stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
                make_parent(path)
                with self.extract_helper(item, path, hlm) as hardlink_set:
                    if hardlink_set:
                        return
                    os.mknod(path, item.mode, item.rdev)
                    self.restore_attrs(path, item)
            else:
                raise Exception("Unknown archive item type %r" % item.mode)

    def restore_attrs(self, path, item, symlink=False, fd=None):
        """
        Restore filesystem attributes on *path* (*fd*) from *item*.

        Does not access the repository.
        """
        backup_io.op = "attrs"
        # This code is a bit of a mess due to OS specific differences.
        if not is_win32:
            # by using uid_default = -1 and gid_default = -1, they will not be restored if
            # the archived item has no information about them.
            uid, gid = get_item_uid_gid(item, numeric=self.numeric_ids, uid_default=-1, gid_default=-1)
            # if uid and/or gid is -1, chown will keep it as is and not change it.
            try:
                if fd:
                    os.fchown(fd, uid, gid)
                else:
                    os.chown(path, uid, gid, follow_symlinks=False)
            except OSError:
                pass
            if fd:
                os.fchmod(fd, item.mode)
            else:
                # To check whether a particular function in the os module accepts False for its
                # follow_symlinks parameter, the in operator on supports_follow_symlinks should be
                # used. However, os.chmod is special as some platforms without a working lchmod() do
                # have fchmodat(), which has a flag that makes it behave like lchmod(). fchmodat()
                # is ignored when deciding whether or not os.chmod should be set in
                # os.supports_follow_symlinks. Work around this by using try/except.
                try:
                    os.chmod(path, item.mode, follow_symlinks=False)
                except NotImplementedError:
                    if not symlink:
                        os.chmod(path, item.mode)
            if not self.noacls:
                try:
                    acl_set(path, item, self.numeric_ids, fd=fd)
                except OSError as e:
                    if e.errno not in (errno.ENOTSUP,):
                        raise
            if not self.noxattrs and "xattrs" in item:
                # chown removes Linux capabilities, so set the extended attributes at the end, after chown,
                # since they include the Linux capabilities in the "security.capability" attribute.
                warning = xattr.set_all(fd or path, item.xattrs, follow_symlinks=False)
                if warning:
                    set_ec(EXIT_WARNING)
        # set timestamps rather late
        mtime = item.mtime
        atime = item.atime if "atime" in item else mtime
        birthtime = item.get("birthtime")
        try:
            set_times(path, atime_ns=atime, mtime_ns=mtime, birthtime_ns=birthtime, fd=fd, follow_symlinks=False)
        except OSError as e:
            # some POSIX systems don't support setting the timestamps of a symlink.
            if is_win32:
                # win32 can set the timestamps of a symlink itself, so this is a real problem.
                logger.warning("%s: when setting timestamps: %s", remove_surrogates(item.path), e)
                set_ec(EXIT_WARNING)
        # bsdflags include the immutable flag and need to be set last:
        if not is_win32 and not self.noflags and "bsdflags" in item:
            try:
                set_flags(path, item.bsdflags, fd=fd)
            except OSError as e:
                logger.warning("%s: when setting file flags: %s", remove_surrogates(str(path)), e)
                set_ec(EXIT_WARNING)

    def set_meta(self, key, value):
        metadata = self._load_meta(self.id)
        setattr(metadata, key, value)
        data = self.key.pack_metadata(metadata.as_dict())
        new_id = self.key.id_hash(data)
        self.cache.add_chunk(new_id, {}, data, stats=self.stats, ro_type=ROBJ_ARCHIVE_META)
        # index coverage must be complete before the archive pointer is written, see save().
        self.cache.write_chunks_index()
        self.manifest.archives.create(self.name, new_id, metadata.time, overwrite=True)
        self.id = new_id

    def rename(self, name):
        old_id = self.id
        self.name = name
        self.set_meta("name", name)
        self.manifest.archives.delete_by_id(old_id)

    def copy(self, name):
        """Copy this archive to a new archive with the given name, keeping this archive.

        This is like .rename(), but the original archive entry is not removed, so afterwards the
        repository has two archives with identical contents under two different names (and two
        different archive IDs).

        The copy is an independent archive: deleting either of the two archives does not affect
        the other one, because "borg compact" only frees chunks that no remaining archive
        references.

        Copying is cheap: no file content is read or written, only a new archive metadata object
        is created. The item metadata stream and the file content chunks are shared between the
        two archives (like they are between any deduplicated archives).

        The new name may be the name of some other existing archive (archive names do not need
        to be unique), but it must be different from this archive's name, see below.

        Afterwards, this Archive instance refers to the new archive (new name, new archive ID).
        """
        if name == self.name:
            # the new metadata would be identical, thus have the same archive ID and just overwrite
            # the existing archives directory entry - no second archive would be created.
            raise Error(f"Archive {name} can not be copied to the same name.")
        self.name = name
        self.set_meta("name", name)

    def delete(self):
        # quick and dirty: we just nuke the archive from the archives list - that will
        # potentially orphan all chunks previously referenced by the archive, except the ones also
        # referenced by other archives. In the end, "borg compact" will clean up and free space.
        self.manifest.archives.delete_by_id(self.id)

    @staticmethod
    def compare_archives_iter(
        archive1: "Archive", archive2: "Archive", matcher=None, can_compare_chunk_ids=False, numeric_ids=False
    ) -> Iterator[ItemDiff]:
        """
        Yields an ItemDiff instance describing changes/indicating equality.

        :param matcher: PatternMatcher class to restrict results to only matching paths.
        :param can_compare_chunk_ids: Whether --chunker-params are the same for both archives.
        :param numeric_ids: Whether to compare/report numeric uid/gid instead of user/group names.
        """

        def compare_items(path: str, item1: Item, item2: Item):
            return ItemDiff(
                path,
                item1,
                item2,
                archive1.pipeline.fetch_many(item1.get("chunks", []), ro_type=ROBJ_FILE_STREAM),
                archive2.pipeline.fetch_many(item2.get("chunks", []), ro_type=ROBJ_FILE_STREAM),
                numeric_ids=numeric_ids,
                can_compare_chunk_ids=can_compare_chunk_ids,
            )

        orphans_archive1: dict[str, Item] = {}
        orphans_archive2: dict[str, Item] = {}

        assert matcher is not None, "matcher must be set"

        for item1, item2 in zip_longest(
            archive1.iter_items(lambda item: matcher.match(item.path)),
            archive2.iter_items(lambda item: matcher.match(item.path)),
        ):
            if item1 and item2 and item1.path == item2.path:
                yield compare_items(item1.path, item1, item2)
                continue
            if item1:
                matching_orphan = orphans_archive2.pop(item1.path, None)
                if matching_orphan:
                    yield compare_items(item1.path, item1, matching_orphan)
                else:
                    orphans_archive1[item1.path] = item1
            if item2:
                matching_orphan = orphans_archive1.pop(item2.path, None)
                if matching_orphan:
                    yield compare_items(matching_orphan.path, matching_orphan, item2)
                else:
                    orphans_archive2[item2.path] = item2
        # At this point orphans_* contain items that had no matching partner in the other archive
        for added in orphans_archive2.values():
            path = added.path
            deleted_item = Item.create_deleted(path)
            yield compare_items(path, deleted_item, added)
        for deleted in orphans_archive1.values():
            path = deleted.path
            deleted_item = Item.create_deleted(path)
            yield compare_items(path, deleted, deleted_item)


class MetadataCollector:
    def __init__(self, *, noatime, noctime, nobirthtime, numeric_ids, noflags, noacls, noxattrs):
        self.noatime = noatime
        self.noctime = noctime
        self.numeric_ids = numeric_ids
        self.noflags = noflags
        self.noacls = noacls
        self.noxattrs = noxattrs
        self.nobirthtime = nobirthtime

    def stat_simple_attrs(self, st, path, fd=None):
        attrs = {}
        attrs["mode"] = st.st_mode
        # borg can work with archives only having mtime (very old borg archives do not have
        # atime/ctime). it can be useful to omit atime/ctime, if they change without the
        # file content changing - e.g. to get better metadata deduplication.
        attrs["mtime"] = safe_ns(st.st_mtime_ns)
        if not self.noatime:
            attrs["atime"] = safe_ns(st.st_atime_ns)
        if not self.noctime and not is_win32:
            # win32: st_ctime is the file creation time, that is archived as birthtime, see #8730.
            attrs["ctime"] = safe_ns(st.st_ctime_ns)
        if not self.nobirthtime:
            birthtime_ns = get_birthtime_ns(st, path, fd=fd)
            if birthtime_ns is not None:
                attrs["birthtime"] = safe_ns(birthtime_ns)
        attrs["uid"] = st.st_uid
        attrs["gid"] = st.st_gid
        if not self.numeric_ids:
            user = uid2user(st.st_uid)
            if user is not None:
                attrs["user"] = user
            group = gid2group(st.st_gid)
            if group is not None:
                attrs["group"] = group
        if st.st_ino > 0:
            attrs["inode"] = st.st_ino
        return attrs

    def stat_ext_attrs(self, st, path, fd=None):
        attrs = {}
        if not self.noflags:
            with backup_io("extended stat (flags)"):
                flags = get_flags(path, st, fd=fd)
            attrs["bsdflags"] = flags
        if not self.noxattrs:
            with backup_io("extended stat (xattrs)"):
                xattrs = xattr.get_all(fd or path, follow_symlinks=False)
            attrs["xattrs"] = StableDict(xattrs)
        if not self.noacls:
            with backup_io("extended stat (ACLs)"):
                try:
                    acl_get(path, attrs, st, self.numeric_ids, fd=fd)
                except OSError as e:
                    if e.errno not in (errno.ENOTSUP,):
                        raise
        return attrs

    def stat_attrs(self, st, path, fd=None):
        attrs = self.stat_simple_attrs(st, path, fd=fd)
        attrs |= self.stat_ext_attrs(st, path, fd=fd)
        return attrs


# remember a few recently used all-zero chunk hashes in this mapping.
# (hash_func, chunk_length) -> chunk_hash
# we play safe and have the hash_func in the mapping key, in case we
# have different hash_funcs within the same borg run.
zero_chunk_ids = LRUCache(10)  # type: ignore[var-annotated]


def zero_chunk_id(id_hash, size):
    """return the id of an all-zero chunk of length *size* (memoized)."""
    assert 0 < size <= len(zeros)
    try:
        return zero_chunk_ids[(id_hash, size)]
    except KeyError:
        chunk_id = id_hash(memoryview(zeros)[:size])
        zero_chunk_ids[(id_hash, size)] = chunk_id
        return chunk_id


def zero_chunk_flags(ids, sizes, id_hash):
    """
    Return a list of bools telling whether the chunk with ids[i] / sizes[i] is an all-zero chunk,
    detected by comparing against the (memoized) id of an all-zero chunk of same size.

    Only compute that id for ids occurring repeatedly within this stream: a repeated id
    means repeating plaintext, which usually is a run of zeros (e.g. the "holes" of a
    sparse file, see issue #1678) - and the repetition also keeps the memoization
    effective, as it bounds the computations to a few chunk sizes. For unique ids, only
    already memoized zero chunk ids are compared against (cheap), so the detection may
    have false negatives.
    """
    counts = Counter(ids)
    zero_flags = []
    for id, size in zip(ids, sizes):
        if size is None or not 0 < size <= len(zeros):
            zero_flags.append(False)
        elif counts[id] > 1:
            zero_flags.append(id == zero_chunk_id(id_hash, size))
        else:
            zero_flags.append(id == zero_chunk_ids.get((id_hash, size)))
    return zero_flags


def cached_hash(chunk, id_hash):
    allocation = chunk.meta["allocation"]
    if allocation == CH_DATA:
        data = chunk.data
        chunk_id = id_hash(data)
    elif allocation in (CH_HOLE, CH_ALLOC):
        size = chunk.meta["size"]
        assert size <= len(zeros)
        data = memoryview(zeros)[:size]
        chunk_id = zero_chunk_id(id_hash, size)
    else:
        raise ValueError("unexpected allocation type")
    return chunk_id, data


class ChunksProcessor:
    # Processes an iterator of chunks for an Item

    def __init__(self, *, key, cache, add_item, rechunkify):
        self.key = key
        self.cache = cache
        self.add_item = add_item
        self.rechunkify = rechunkify

    def process_file_chunks(
        self, item, cache, stats, show_progress, chunk_iter, chunk_processor=None, append=False, digester=None
    ):
        """
        Process all chunks of an item's content.

        :param digester: if given, the content is also fed to this ContentDigester (see #4699).
                         Only the default chunk_processor does that, a given one is on its own.
        """
        if not chunk_processor:

            def chunk_processor(chunk):
                started_hashing = time.monotonic()
                chunk_id, data = cached_hash(chunk, self.key.id_hash)
                stats.hashing_time += time.monotonic() - started_hashing
                try:
                    chunk_entry = cache.add_chunk(chunk_id, {}, data, stats=stats, ro_type=ROBJ_FILE_STREAM)
                finally:
                    if digester is None:
                        release_chunk_data(data)
                    else:
                        # the digester takes ownership of data and releases it after hashing.
                        # we are done with data here, so it can be hashed in the background.
                        digester.update(data)
                return chunk_entry

        if not append:
            item.chunks = []  # a --reuse-from caller calls this repeatedly, appending to existing chunks.
        for chunk in chunk_iter:
            chunk_entry = chunk_processor(chunk)
            item.chunks.append(chunk_entry)
            if show_progress:
                stats.show_progress(item=item)


def maybe_exclude_by_attr(item):
    if xattrs := item.get("xattrs"):
        apple_excluded = xattrs.get(b"com.apple.metadata:com_apple_backup_excludeItem")
        linux_included = xattrs.get(b"user.xdg.robots.backup")
        if apple_excluded is not None or linux_included == b"false":
            raise BackupItemExcluded

    if flags := item.get("bsdflags"):
        if flags & stat.UF_NODUMP:
            raise BackupItemExcluded


def build_reuse_plan(input_map, ref_chunks, size, seen_chunk):
    """
    Build a processing plan for --map with --reuse-from, see #4363.

    A reference chunk is reused iff its whole extent lies within "same" map ranges and it
    still exists in the repo (seen_chunk). Everything else is read from the input (with
    "zero" ranges stored as holes without reading). Reading whole reference chunks that
    intersect changed ranges keeps the result correct for any chunker; with the fixed
    chunker, reference chunk boundaries and read windows align exactly.

    Returns a list of parts covering [0, size) in order:
    ("reuse", [ChunkListEntry, ...]) or ("read", [(start, length, is_data), ...]).
    """
    # merge adjacent "same" ranges, so a reference chunk spanning two of them is still reusable.
    same = []
    for start, length, state in input_map:
        if state != MAP_SAME:
            continue
        if same and same[-1][1] == start:
            same[-1][1] = start + length
        else:
            same.append([start, start + length])

    def read_part(a, b):
        # intersect extent [a, b) with the map's ranges: "zero" ranges become holes (not read),
        # everything else (data, or same parts of non-reusable reference chunks) is read.
        fmap = []
        for start, length, state in input_map:
            sub_start, sub_end = max(start, a), min(start + length, b)
            if sub_start < sub_end:
                fmap.append((sub_start, sub_end - sub_start, state != MAP_ZERO))
        return "read", fmap

    parts = []
    read_start = None  # start of the current not-yet-flushed read extent
    offset = 0
    si = 0  # index into same[], both same[] and the chunks are sorted by offset
    for entry in ref_chunks:
        start, end = offset, offset + entry.size
        offset = end
        if start >= size:
            break
        while si < len(same) and same[si][1] <= start:
            si += 1
        reusable = (
            end <= size and si < len(same) and same[si][0] <= start and end <= same[si][1] and seen_chunk(entry.id)
        )
        if reusable:
            if read_start is not None:
                parts.append(read_part(read_start, start))
                read_start = None
            if parts and parts[-1][0] == "reuse":
                parts[-1][1].append(entry)
            else:
                parts.append(("reuse", [entry]))
        elif read_start is None:
            read_start = start
    if read_start is not None:
        # covers non-reusable chunks at the end and any input tail beyond the reference chunks.
        parts.append(read_part(read_start, size))
    elif offset < size:
        parts.append(read_part(offset, size))
    return parts


class FilesystemObjectProcessors:
    # When ported to threading, then this doesn't need chunker, cache, key any more.
    # process_file becomes a callback passed to __init__.

    def __init__(
        self,
        *,
        metadata_collector,
        cache,
        key,
        add_item,
        process_file_chunks,
        chunker_params,
        show_progress,
        sparse,
        log_json,
        file_status_printer=None,
        files_changed="mtime" if is_win32 else "ctime",
        read_special_timeout=None,
        input_map=None,
        reuse_chunks=None,
        digest_algos=DIGEST_ALGOS_DEFAULT,
    ):
        self.metadata_collector = metadata_collector
        self.cache = cache
        self.key = key
        self.add_item = add_item
        self.process_file_chunks = process_file_chunks
        self.show_progress = show_progress
        self.print_file_status = file_status_printer or (lambda *args: None)
        self.files_changed = files_changed
        self.read_special_timeout = read_special_timeout
        self.input_map = input_map  # --map: content range info for the single input file, see #4363
        self.reuse_chunks = reuse_chunks  # --reuse-from: the reference archive item's chunk list, see #4363

        self.hlm = HardLinkManager(id_type=tuple, info_type=tuple)  # (dev, ino) -> (chunks, digests)
        self.stats = Statistics(output_json=log_json)  # threading: done by cache (including progress)
        self.cwd = os.getcwd()
        self.chunker = get_chunker(*chunker_params, key=key, sparse=sparse)
        # computes item.digests (--digests) while we read a file's content
        self.digester = ContentDigester(digest_algos)

    @contextmanager
    def create_helper(self, path, st, status=None, hardlinkable=True, strip_prefix=None):
        if strip_prefix is not None:
            assert not path.endswith("/")
            if path + "/" == strip_prefix:
                # this is the directory the slashdot hack points to - archive it as the root.
                path = "."
            elif strip_prefix.startswith(path + "/"):
                # still on a directory level that shall be stripped - do not create an item for this!
                yield None, "x", False, None
                return
            else:
                # adjust path, remove stripped directory levels
                path = path.removeprefix(strip_prefix)

        sanitized_path = remove_dotdot_prefixes(path)
        item = Item(path=sanitized_path)
        hardlinked = hardlinkable and st.st_nlink > 1
        hl_chunks = None
        update_map = False
        if hardlinked:
            status = "h"  # hard link
            nothing = object()
            info = self.hlm.retrieve(id=(st.st_ino, st.st_dev), default=nothing)
            if info is nothing:
                update_map = True
            else:
                hl_chunks, hl_digests = info
                if hl_digests is not None and self.digester.enabled:
                    item.digests = hl_digests  # same content as the first hard link, thus same digests
            item.hlid = self.hlm.hardlink_id_from_inode(ino=st.st_ino, dev=st.st_dev)
        yield item, status, hardlinked, hl_chunks
        maybe_exclude_by_attr(item)
        self.add_item(item, stats=self.stats)
        if update_map:
            # remember the hlid of this fs object and if the item has chunks,
            # also remember them, so we do not have to re-chunk a hard link.
            chunks = item.chunks if "chunks" in item else None
            digests = item.digests if "digests" in item else None
            self.hlm.remember(id=(st.st_ino, st.st_dev), info=(chunks, digests))

    def process_dir_with_fd(self, *, path, fd, st, strip_prefix):
        with self.create_helper(path, st, "d", hardlinkable=False, strip_prefix=strip_prefix) as (
            item,
            status,
            hardlinked,
            hl_chunks,
        ):
            if item is not None:
                item.update(self.metadata_collector.stat_attrs(st, path, fd=fd))
            return status

    def process_dir(self, *, path, parent_fd, name, st, strip_prefix):
        with self.create_helper(path, st, "d", hardlinkable=False, strip_prefix=strip_prefix) as (
            item,
            status,
            hardlinked,
            hl_chunks,
        ):
            if item is None:
                return status
            with OsOpen(path=path, parent_fd=parent_fd, name=name, flags=flags_dir, noatime=True, op="dir_open") as fd:
                # fd is None for directories on windows, in that case a race condition check is not possible.
                if fd is not None:
                    with backup_io("fstat"):
                        st = stat_update_check(st, os.fstat(fd))
                item.update(self.metadata_collector.stat_attrs(st, path, fd=fd))
                return status

    def process_fifo(self, *, path, parent_fd, name, st, strip_prefix, flags=flags_normal):
        with self.create_helper(path, st, "f", strip_prefix=strip_prefix) as (
            item,
            status,
            hardlinked,
            hl_chunks,
        ):  # fifo
            if item is None:
                return status
            with OsOpen(path=path, parent_fd=parent_fd, name=name, flags=flags, noatime=True) as fd:
                with backup_io("fstat"):
                    st = stat_update_check(st, os.fstat(fd))
                item.update(self.metadata_collector.stat_attrs(st, path, fd=fd))
                return status

    def process_dev(self, *, path, parent_fd, name, st, dev_type, strip_prefix, follow_symlinks=False):
        with self.create_helper(path, st, dev_type, strip_prefix=strip_prefix) as (
            item,
            status,
            hardlinked,
            hl_chunks,
        ):  # char/block device
            # looks like we can not work fd-based here without causing issues when trying to open/close the device
            if item is None:
                return status
            with backup_io("stat"):
                st = stat_update_check(
                    st, os_stat(path=path, parent_fd=parent_fd, name=name, follow_symlinks=follow_symlinks)
                )
            item.rdev = st.st_rdev
            item.update(self.metadata_collector.stat_attrs(st, path))
            return status

    def process_symlink(self, *, path, parent_fd, name, st, strip_prefix):
        with self.create_helper(path, st, "s", hardlinkable=True, strip_prefix=strip_prefix) as (
            item,
            status,
            hardlinked,
            hl_chunks,
        ):
            if item is None:
                return status
            fname = name if name is not None and parent_fd is not None else path
            with backup_io("readlink"):
                target = os.readlink(fname, dir_fd=parent_fd)
            item.target = target
            item.update(self.metadata_collector.stat_attrs(st, path))  # can't use FD here?
            return status

    def process_pipe(self, *, path, cache, fd, mode, user=None, group=None):
        status = "i"  # stdin (or other pipe)
        self.print_file_status(status, path)
        status = None  # we already printed the status
        if user is not None:
            uid = user2uid(user)
            if uid is None:
                raise Error("no such user: %s" % user)
        else:
            uid = None
        if group is not None:
            gid = group2gid(group)
            if gid is None:
                raise Error("no such group: %s" % group)
        else:
            gid = None
        t = int(time.time()) * 1000000000
        item = Item(path=path, mode=mode & 0o107777 | 0o100000, mtime=t, atime=t, ctime=t)  # forcing regular file mode
        if user is not None:
            item.user = user
        if group is not None:
            item.group = group
        if uid is not None:
            item.uid = uid
        if gid is not None:
            item.gid = gid
        self.digester.start()
        self.process_file_chunks(
            item,
            cache,
            self.stats,
            self.show_progress,
            backup_io_iter(self.chunker.chunkify(fd)),
            digester=self.digester,
        )
        digests = self.digester.finish()
        if digests is not None:
            item.digests = digests
        item.get_size(memorize=True)
        self.stats.nfiles += 1
        self.add_item(item, stats=self.stats)
        return status

    def process_file(self, *, path, parent_fd, name, st, cache, flags=flags_normal, last_try=False, strip_prefix):
        if self.read_special_timeout is not None and (stat.S_ISFIFO(st.st_mode) or stat.S_ISCHR(st.st_mode)):
            # timeout-limited reading of fifos / char devices (--read-special-timeout).
            # O_NONBLOCK makes opening a fifo succeed immediately even without a connected
            # writer - waiting for a writer / for data is then subject to the timeout,
            # see SpecialFileReader.
            read_special_timeout = self.read_special_timeout
            flags |= O_("NONBLOCK")
        else:
            read_special_timeout = None
        with self.create_helper(path, st, None, strip_prefix=strip_prefix) as (
            item,
            status,
            hardlinked,
            hl_chunks,
        ):  # no status yet
            if item is None:
                return status
            with OsOpen(path=path, parent_fd=parent_fd, name=name, flags=flags, noatime=True) as fd:
                with backup_io("fstat"):
                    st = stat_update_check(st, os.fstat(fd))
                item.update(self.metadata_collector.stat_simple_attrs(st, path, fd=fd))
                item.update(self.metadata_collector.stat_ext_attrs(st, path, fd=fd))
                maybe_exclude_by_attr(item)  # check early, before processing all the file content
                is_special_file = is_special(st.st_mode)
                if is_special_file:
                    # we process a special file like a regular file. reflect that in mode,
                    # so it can be extracted / accessed in FUSE mount like a regular file.
                    # this needs to be done early, so that part files also get the patched mode.
                    item.mode = stat.S_IFREG | stat.S_IMODE(item.mode)
                # we begin processing chunks now.
                if hl_chunks is not None:  # create_helper gave us chunks from a previous hard link
                    item.chunks = []
                    for chunk_id, chunk_size in hl_chunks:
                        # process one-by-one, so we will know in item.chunks how far we got
                        chunk_entry = cache.reuse_chunk(chunk_id, chunk_size, self.stats)
                        item.chunks.append(chunk_entry)
                else:  # normal case, no "2nd+" hard link
                    if self.input_map is not None:
                        # --map: the given map replaces the files cache as content/change information, see #4363.
                        hashed_path = path_hash = None
                        known, chunks, digests = False, None, None
                    elif not is_special_file:
                        hashed_path = safe_encode(item.path)  # path as in archive item!
                        started_hashing = time.monotonic()
                        path_hash = self.key.id_hash(hashed_path)
                        self.stats.hashing_time += time.monotonic() - started_hashing
                        known, chunks, digests = cache.file_known_and_unchanged(hashed_path, path_hash, st)
                    else:
                        # in --read-special mode, we may be called for special files.
                        # there should be no information in the cache about special files processed in
                        # read-special mode, but we better play safe as this was wrong in the past:
                        hashed_path = path_hash = None
                        known, chunks, digests = False, None, None
                    if chunks is not None:
                        # Make sure all ids are available
                        for chunk in chunks:
                            if not cache.seen_chunk(chunk.id):
                                # cache said it is unmodified, but we lost a chunk: process file like modified
                                status = "M"
                                break
                        else:
                            item.chunks = []
                            for chunk in chunks:
                                # process one-by-one, so we will know in item.chunks how far we got
                                cache.reuse_chunk(chunk.id, chunk.size, self.stats)
                                item.chunks.append(chunk)
                            if digests is not None and self.digester.enabled:
                                # the file did not change, so its digests are still valid and we
                                # do not have to read the file to compute them again.
                                item.digests = StableDict(digests)
                            status = "U"  # regular file, unchanged
                    else:
                        status = "M" if known else "A"  # regular file, modified or added
                    self.print_file_status(status, path)
                    # Only chunkify the file if needed
                    changed_while_backup = False
                    if "chunks" not in item:
                        self.digester.start()
                        start_reading = time.time_ns()
                        # Do NOT wrap this in backup_io("read"): the source-file reads are already
                        # guarded individually by backup_io_iter() below. Wrapping the whole call would
                        # also wrap add_chunk()'s *repository* writes, turning a critical repository IO
                        # failure (e.g. the repo running out of space during a pack flush) into a
                        # non-critical per-file BackupOSError. Borg would then only warn, skip the file,
                        # and still commit the archive -- referencing chunks that were never durably
                        # stored. An unwrapped repository OSError is critical and aborts create before
                        # archive.save() runs (see the BackupOSError docstring).
                        if self.input_map is not None:
                            # --map: read only the "data" ranges, store "zero" ranges as holes without
                            # reading them, see #4363. Non-seekable inputs (fifo/chr) are rejected earlier.
                            with backup_io("seek"):
                                input_size = st.st_size if stat.S_ISREG(st.st_mode) else os.lseek(fd, 0, os.SEEK_END)
                                os.lseek(fd, 0, os.SEEK_SET)
                            input_map_check_size(self.input_map, input_size)
                            if self.reuse_chunks is not None:
                                # --reuse-from: reuse the reference archive's chunks for "same" ranges
                                # without reading them. Each "read" part gets its own chunkify call, so
                                # chunks never span the gap left by reused parts.
                                plan = build_reuse_plan(self.input_map, self.reuse_chunks, input_size, cache.seen_chunk)
                                if any(kind == "reuse" for kind, payload in plan):
                                    # reused chunks are not read, so we can not digest the full content.
                                    self.digester.discard()
                                item.chunks = []
                                for kind, payload in plan:
                                    if kind == "reuse":
                                        for entry in payload:
                                            item.chunks.append(cache.reuse_chunk(entry.id, entry.size, self.stats))
                                        if self.show_progress:
                                            self.stats.show_progress(item=item)
                                    else:
                                        chunk_iter = self.chunker.chunkify(None, fd, fmap=payload, st=st)
                                        self.process_file_chunks(
                                            item,
                                            cache,
                                            self.stats,
                                            self.show_progress,
                                            backup_io_iter(chunk_iter),
                                            append=True,
                                            digester=self.digester,
                                        )
                            else:
                                fmap = [(start, length, state == MAP_DATA) for start, length, state in self.input_map]
                                chunk_iter = self.chunker.chunkify(None, fd, fmap=fmap, st=st)
                                self.process_file_chunks(
                                    item,
                                    cache,
                                    self.stats,
                                    self.show_progress,
                                    backup_io_iter(chunk_iter),
                                    digester=self.digester,
                                )
                        elif read_special_timeout is not None:
                            # all reads go through the timeout-enforcing wrapper (fh stays unused).
                            chunk_iter = self.chunker.chunkify(SpecialFileReader(fd, read_special_timeout), st=st)
                            self.process_file_chunks(
                                item,
                                cache,
                                self.stats,
                                self.show_progress,
                                backup_io_iter(chunk_iter),
                                digester=self.digester,
                            )
                        else:
                            # passing st saves FileReader a stat call; regular files take the
                            # direct read path, special files (--read-special) the buffered one.
                            chunk_iter = self.chunker.chunkify(None, fd, st=st)
                            self.process_file_chunks(
                                item,
                                cache,
                                self.stats,
                                self.show_progress,
                                backup_io_iter(chunk_iter),
                                digester=self.digester,
                            )
                        digests = self.digester.finish()
                        if digests is not None:
                            item.digests = digests
                        self.stats.chunking_time = self.chunker.chunking_time
                        end_reading = time.time_ns()
                        with backup_io("fstat2"):
                            st2 = os.fstat(fd)
                        if self.files_changed == "disabled" or is_special_file:
                            # special files:
                            # - fifos change naturally, because they are fed from the other side. no problem.
                            # - blk/chr devices don't change ctime anyway.
                            pass
                        elif self.files_changed == "ctime":
                            if st.st_ctime_ns != st2.st_ctime_ns:
                                # ctime was changed, this is either a metadata or a data change.
                                changed_while_backup = True
                            elif start_reading - TIME_DIFFERS1_NS < st2.st_ctime_ns < end_reading + TIME_DIFFERS1_NS:
                                # this is to treat a very special race condition, see #3536.
                                # - file was changed right before st.ctime was determined.
                                # - then, shortly afterwards, but already while we read the file, the
                                #   file was changed again, but st2.ctime is the same due to ctime granularity.
                                # when comparing file ctime to local clock, widen interval by TIME_DIFFERS1_NS.
                                changed_while_backup = True
                        elif self.files_changed == "mtime":
                            if st.st_mtime_ns != st2.st_mtime_ns:
                                # mtime was changed, this is either a data change.
                                changed_while_backup = True
                            elif start_reading - TIME_DIFFERS1_NS < st2.st_mtime_ns < end_reading + TIME_DIFFERS1_NS:
                                # this is to treat a very special race condition, see #3536.
                                # - file was changed right before st.mtime was determined.
                                # - then, shortly afterwards, but already while we read the file, the
                                #   file was changed again, but st2.mtime is the same due to mtime granularity.
                                # when comparing file mtime to local clock, widen interval by TIME_DIFFERS1_NS.
                                changed_while_backup = True
                        if changed_while_backup:
                            # regular file changed while we backed it up, might be inconsistent/corrupt!
                            if last_try:
                                status = "C"  # crap! retries did not help.
                            else:
                                raise BackupError("file changed while we read it!")
                        if not is_special_file and not changed_while_backup:
                            # we must not memorize special files, because the contents of e.g. a
                            # block or char device will change without its mtime/size/inode changing.
                            # also, we must not memorize a potentially inconsistent/corrupt file that
                            # changed while we backed it up.
                            cache.memorize_file(hashed_path, path_hash, st, item.chunks, digests)
                    self.stats.files_stats[status] += 1  # must be done late
                    if not changed_while_backup:
                        status = None  # we already called print_file_status
                self.stats.nfiles += 1
                item.get_size(memorize=True)
                return status


def tar_acl_to_borg(acl):
    """Convert a POSIX ACL text from a tar PAX header (SCHILY.acl.*) to borg's ACL format.

    Borg separates entries by newlines and appends the numeric uid/gid as a 4th field to
    named user/group entries (user:name:perms:uid), see acl_get on Linux and FreeBSD.
    star appends it too, but separates entries by commas. GNU tar separates entries by
    newlines and does not append the numeric id, so we look it up locally (like borg create
    does), falling back to the name.
    """
    entries = []
    for entry in acl.replace(",", "\n").split("\n"):
        entry = entry.split("#", 1)[0].strip()  # remove comments
        if not entry:
            continue
        fields = entry.split(":")
        if len(fields) == 3 and fields[1] and fields[0] in ("user", "group"):
            name = fields[1]
            fields.append(str(user2uid(name, name) if fields[0] == "user" else group2gid(name, name)))
        entries.append(":".join(fields))
    return "\n".join(entries).encode("utf-8", errors="surrogateescape")


class TarfileObjectProcessors:
    def __init__(
        self,
        *,
        cache,
        key,
        add_item,
        process_file_chunks,
        chunker_params,
        show_progress,
        log_json,
        file_status_printer=None,
        digest_algos=DIGEST_ALGOS_DEFAULT,
        strip_components=0,
    ):
        self.cache = cache
        self.key = key
        self.add_item = add_item
        self.process_file_chunks = process_file_chunks
        self.show_progress = show_progress
        self.strip_components = strip_components
        self.print_file_status = file_status_printer or (lambda *args: None)

        self.stats = Statistics(output_json=log_json)  # threading: done by cache (including progress)
        self.chunker = get_chunker(*chunker_params, key=key, sparse=False)
        self.hlm = HardLinkManager(id_type=str, info_type=tuple)  # normalized/safe path -> (chunks, digests)
        # computes item.digests (--digests) while we read a file's content
        self.digester = ContentDigester(digest_algos)

    @contextmanager
    def create_helper(self, tarinfo, status=None, type=None):
        ph = tarinfo.pax_headers
        if ph and "BORG.item.version" in ph:
            assert ph["BORG.item.version"] == "1"
            meta_bin = base64.b64decode(ph["BORG.item.meta"])
            meta_dict = msgpack.unpackb(meta_bin, object_hook=StableDict)
            item = Item(internal_dict=meta_dict)
        else:

            def s_to_ns(s):
                return safe_ns(int(float(s) * 1e9))

            # if the tar has names starting with "./", normalize them like borg create also does.
            # ./dir/file must become dir/file in the borg archive.
            normalized_path = posixpath.normpath(tarinfo.name)
            item = Item(
                path=make_path_safe(normalized_path),
                mode=tarinfo.mode | type,
                uid=tarinfo.uid,
                gid=tarinfo.gid,
                mtime=s_to_ns(tarinfo.mtime),
            )
            if tarinfo.uname:
                item.user = tarinfo.uname
            if tarinfo.gname:
                item.group = tarinfo.gname
            if ph:
                # the tarfile module only gives us float timestamps, parse the original strings for full precision.
                for name in "atime", "ctime", "mtime":
                    if name in ph:
                        ns = pax_time_to_ns(ph[name])
                        if ns is not None:
                            setattr(item, name, ns)
                xattrs = StableDict()
                for key, value in ph.items():
                    if key.startswith(SCHILY_XATTR):
                        key = key.removeprefix(SCHILY_XATTR)
                        if key.startswith("system.posix_acl_"):
                            # like borg create, we store the POSIX ACLs separately, not as xattrs.
                            continue
                        # the tarfile code gives us str keys and str values,
                        # but we need bytes keys and bytes values.
                        bkey = key.encode("utf-8", errors="surrogateescape")
                        bvalue = value.encode("utf-8", errors="surrogateescape")
                        xattrs[bkey] = bvalue
                    elif key == SCHILY_ACL_ACCESS:
                        item.acl_access = tar_acl_to_borg(value)
                    elif key == SCHILY_ACL_DEFAULT:
                        item.acl_default = tar_acl_to_borg(value)
                if xattrs:
                    item.xattrs = xattrs
        if self.strip_components:
            # the caller already skips members with too few path components, so this never yields an empty path.
            item.path = "/".join(item.path.split("/")[self.strip_components :])
        yield item, status
        # if we get here, "with"-block worked ok without error/exception, the item was processed ok...
        self.add_item(item, stats=self.stats)

    def process_dir(self, *, tarinfo, status, type):
        with self.create_helper(tarinfo, status, type) as (item, status):
            return status

    def process_fifo(self, *, tarinfo, status, type):
        with self.create_helper(tarinfo, status, type) as (item, status):
            return status

    def process_dev(self, *, tarinfo, status, type):
        with self.create_helper(tarinfo, status, type) as (item, status):
            item.rdev = os.makedev(tarinfo.devmajor, tarinfo.devminor)
            return status

    def process_symlink(self, *, tarinfo, status, type):
        with self.create_helper(tarinfo, status, type) as (item, status):
            item.target = tarinfo.linkname
            return status

    def process_hardlink(self, *, tarinfo, status, type):
        with self.create_helper(tarinfo, status, type) as (item, status):
            # create a not hardlinked borg item, reusing the chunks, see HardLinkManager.__doc__
            normalized_path = posixpath.normpath(tarinfo.linkname)
            safe_path = make_path_safe(normalized_path)
            if self.strip_components:
                # strip the link target like the member paths, so it matches the stripped path remembered in hlm.
                safe_path = "/".join(safe_path.split("/")[self.strip_components :])
            info = self.hlm.retrieve(safe_path)
            if info is not None:
                chunks, digests = info
                item.chunks = chunks
                if digests is not None and self.digester.enabled:
                    item.digests = digests  # same content as the file we link to, thus same digests
            item.get_size(memorize=True, from_chunks=True)
            self.stats.nfiles += 1
            return status

    def process_file(self, *, tarinfo, status, type, tar):
        with self.create_helper(tarinfo, status, type) as (item, status):
            self.print_file_status(status, item.path)
            status = None  # we already printed the status
            fd = tar.extractfile(tarinfo)
            self.digester.start()
            self.process_file_chunks(
                item,
                self.cache,
                self.stats,
                self.show_progress,
                backup_io_iter(self.chunker.chunkify(fd)),
                digester=self.digester,
            )
            digests = self.digester.finish()
            if digests is not None:
                item.digests = digests
            item.get_size(memorize=True, from_chunks=True)
            self.stats.nfiles += 1
            # we need to remember ALL files, see HardLinkManager.__doc__
            self.hlm.remember(id=item.path, info=(item.chunks, digests))
            return status


# item keys are short lowercase identifiers (see ITEM_KEYS), keys added by newer borg versions are expected
# to look alike. this is what the resync heuristic checks a candidate first key against.
ITEM_KEY_CHARS = frozenset(b"abcdefghijklmnopqrstuvwxyz0123456789_")

# valid_msgpacked_dict reads at most this many bytes: map16 header (3) + str8 header (2) + str8 key (255).
MAX_ITEM_HEADER_LEN = 3 + 2 + 255

# RobustUnpacker._try_item_start result: the data ends within the msgpacked object.
INCOMPLETE = object()


def valid_msgpacked_dict(d, offset=0):
    """check if the data <d> at <offset> looks like a msgpacked item dict

    That is: a msgpack map whose first key is a msgpack str that looks like an item key. Items are
    packed with sorted keys, so the first key is the alphabetically smallest key of the item. The key
    is not checked against a list of known keys, so items written by a newer borg version (with keys
    this version does not know) are found as well.

    <d> is only indexed, never sliced: so <d> can be a memoryview and no child views of it are created
    (on PyPy, a child view that was not released keeps the viewed object exported, i.e. not resizable,
    until the garbage collector collects the view).
    """
    d_len = len(d)
    if d_len <= offset:
        return False
    if d[offset] & 0xF0 == 0x80:  # object is a fixmap (up to 15 elements)
        offs = offset + 1
    elif d[offset] == 0xDE:  # object is a map16 (up to 2^16-1 elements)
        offs = offset + 3
    else:
        # object is not a map (dict)
        # note: we must not have dicts with > 2^16-1 elements
        return False
    if d_len <= offs:
        return False
    if d[offs] & 0xE0 == 0xA0:  # key is a fixstr (up to 31 chars)
        key_len = d[offs] & 0x1F
        key_offs = offs + 1
    elif d[offs] == 0xD9:  # key is a str8 (up to 255 chars)
        if d_len <= offs + 1:
            return False
        key_len = d[offs + 1]
        key_offs = offs + 2
    else:
        # key is not a (short) str
        return False
    key_end = key_offs + key_len
    if key_len == 0 or d_len < key_end:
        return False
    # does the key look like an item key?
    return all(d[i] in ITEM_KEY_CHARS for i in range(key_offs, key_end))


class RobustUnpacker:
    """A restartable/robust version of the streaming msgpack unpacker

    After resync(), the fed data is searched for an item start: an offset where valid_msgpacked_dict matches and
    the data unpacks to an object that the validator accepts. Unpacking continues with that object.

    An incomplete item start is an offset where valid_msgpacked_dict matches, but the fed data ends within the
    msgpacked object. It is tried again after each feed() while it is at most MAX_PENDING_ITEM_LEN bytes before the
    end of the fed data. Random data (e.g. chunk ids) can form an incomplete item start declaring a length of up to
    4 GiB, MAX_PENDING_ITEM_LEN limits how much data is buffered for it.
    """

    MAX_PENDING_ITEM_LEN = 4 * 1024 * 1024

    def __init__(self, validator):
        super().__init__()
        self.validator = validator
        self._resync = False
        self._unpacker = msgpack.Unpacker(object_hook=StableDict)
        self._reset_search()

    def _reset_search(self):
        self._buffered_data = bytearray()  # fed data, from the first offset that may still be an item start on
        self._search_offset = 0  # offset in _buffered_data where the valid_msgpacked_dict checks continue
        self._pending_offsets = []  # ascending offsets of incomplete item starts in _buffered_data

    def resync(self):
        self._reset_search()
        self._resync = True

    def feed(self, data):
        if self._resync:
            self._buffered_data += data
        else:
            self._unpacker.feed(data)

    def __iter__(self):
        return self

    def __next__(self):
        if not self._resync:
            return next(self._unpacker)
        item = self._search()
        if item is None:
            raise StopIteration
        self._resync = False
        self._reset_search()
        return item

    def _search(self):
        """Search _buffered_data for an item start, return the item or None."""
        data_len = len(self._buffered_data)
        # valid_msgpacked_dict returns False if the data ends within the map header, key header or key (together at
        # most MAX_ITEM_HEADER_LEN bytes), so the offsets from searched_end on are checked again after the next feed().
        searched_end = max(self._search_offset, data_len - MAX_ITEM_HEADER_LEN)
        pending_offsets = [o for o in self._pending_offsets if data_len - o <= self.MAX_PENDING_ITEM_LEN]
        self._pending_offsets = []
        # _buffered_data is resized below (and by feed()), which fails while a memoryview of it exists. CPython
        # frees an unreferenced view at once, PyPy only when the garbage collector runs, so every view of
        # _buffered_data is released explicitly: data here, the slice in _try_item_start. valid_msgpacked_dict
        # gets (data, offset) instead of a slice of data, it only indexes data.
        with memoryview(self._buffered_data) as data:
            for offset in pending_offsets:
                item = self._try_item_start(data, offset)
                if item is INCOMPLETE:
                    self._pending_offsets.append(offset)
                elif item is not None:
                    return item
            for offset in range(self._search_offset, data_len):
                if not valid_msgpacked_dict(data, offset):
                    continue
                item = self._try_item_start(data, offset)
                if item is INCOMPLETE:
                    if offset < searched_end:
                        self._pending_offsets.append(offset)
                elif item is not None:
                    return item
        # drop the data before the first incomplete item start and before searched_end.
        drop_len = min(self._pending_offsets[:1] + [searched_end])
        del self._buffered_data[:drop_len]
        self._search_offset = searched_end - drop_len
        self._pending_offsets = [o - drop_len for o in self._pending_offsets]
        return None

    def _try_item_start(self, data, offset):
        """Unpack an object from memoryview <data> at <offset>.

        Return INCOMPLETE if <data> ends within the object, None if it is not unpackable or the validator rejects
        it. Otherwise, set up self._unpacker to continue after the object and return the object.
        """
        with data[offset:] as view:
            try:
                item = msgpack.unpackb(view, object_hook=StableDict)
            except msgpack.UnpackException as e:
                error = e.args[0] if e.args else None
                if isinstance(error, msgpack.ExtraData):
                    item = error.unpacked
                # unpackb limits array/map element counts (the pure-Python msgpack: also bin/str/ext lengths) to the
                # data length and raises "exceeds max_..._len" for a larger value, so this error also means that the
                # data ends within the object.
                elif type(error) is ValueError and ("incomplete input" in str(error) or "exceeds max_" in str(error)):
                    return INCOMPLETE
                else:
                    return None
            if not self.validator(item):
                return None
            self._unpacker = msgpack.Unpacker(object_hook=StableDict)
            self._unpacker.feed(view)
        return next(self._unpacker)


class ArchiveChecker:
    # Bound how many missing file chunks rebuild_archives buffers for its end-of-run report,
    # so checking a badly damaged repo with very many missing chunks can not exhaust memory.
    MAX_MISSING_CHUNKS = 1000  # max. distinct missing chunk ids kept for the grouped report
    MAX_REFS_PER_CHUNK = 10  # max. referencing files kept per missing chunk

    def __init__(self):
        self.error_found = False
        self.key = None
        # True once repair changed the packs: it stored a chunk or deleted a defect chunk.
        self.chunks_modified = False
        # ids of the packs repair wrote: stored by put() and flush(), or written by delete() rewriting a pack.
        self.written_packs = set()
        # chunk id -> ids of the packs holding a copy of the chunk that the index built by repair does not name.
        # One entry per chunk id stored more than once, about 400 bytes each (the id, a set, a pack id).
        self.other_copies = {}
        # True if check() was called with verify_data.
        self.verifying_data = False
        # ids of the objects with ro_type ROBJ_ARCHIVE_META that verify_data found.
        # None if verify_data did not run or was interrupted.
        self.archive_meta_ids = None
        # the archive check results, see ArchiveTracker. None until check() loads them.
        self.tracker = None
        # False if this run stores no archive check results, see check().
        self.keep_results = True
        # True if rebuild_archives stopped at the deadline before it reached every archive.
        self.stopped_at_deadline = False

    def record_stored(self, results):
        """Add the pack ids in results to written_packs.

        results: (chunk_id, pack_id, obj_offset, obj_size) tuples of the objects in the stored packs, as
        Repository.put() and flush() return them, or None.
        """
        if results:
            self.written_packs.update(pack_id for _, pack_id, _, _ in results)

    def create_archive_entry(self, name, id, ts):
        """Store the pack writer buffer, record the packs it wrote, create the archives directory entry.

        Archives.create() stores the pack writer buffer too, but does not return the packs it wrote.
        """
        self.record_stored(self.repository.flush())
        self.manifest.archives.create(name, id, ts)

    def note_other_copy(self, chunk_id, pack_id):
        """Record that pack <pack_id> holds a copy of chunk <chunk_id> that the index does not name."""
        self.other_copies.setdefault(chunk_id, set()).add(pack_id)

    def note_dropped_objects(self):
        # The chunk index rebuild skipped repository content to get past a corrupt object header.
        # Record it as a finding: no later step of the check notices that the content is gone.
        self.error_found = True

    def check(
        self,
        repository,
        *,
        format,
        verify_data=False,
        repair=False,
        find_lost_archives=False,
        match=None,
        sort_by="",
        first=0,
        last=0,
        older=None,
        newer=None,
        oldest=None,
        newest=None,
        max_age=0,
        deadline=None,
    ):
        """Perform a set of checks on 'repository'

        :param repair: enable repair mode, write updated or corrected data into repository
        :param find_lost_archives: create archive directory entries that are missing
        :param first/last/sort_by: only check this number of first/last archives ordered by sort_by
        :param match: only check archives matching this pattern
        :param older/newer: only check archives older/newer than timedelta from now
        :param oldest/newest: only check archives older/newer than timedelta from oldest/newest archive timestamp
        :param verify_data: integrity verification of data referenced by archives
        :param format: format string used to describe an archive in the log output
        :param max_age: seconds, 0 = check every archive. Skip the archives whose ok record (see
            ArchiveTracker) is younger than max_age. Ignored with repair or verify_data, and if this run
            stores no archive check results (see below).
        :param deadline: time.monotonic() value at which to stop, None = no limit. The check then
            analyzes the archives without an ok record first, then the least recently checked ones, and
            stops between two archives. It analyzes at least one archive, as the repository check
            verifies at least one pack, so that every run makes progress.

        Each analyzed archive is recorded in cache/checked-archives. repair clears the records first,
        because it rebuilds the index and rewrites the archives. A run clears the records and stores
        none if a pack is recorded corrupt (see PackTracker), or if it runs without repair and has a
        finding before it analyzes the archives (a missing pack, content the index rebuild dropped, a
        verify_data or find_lost_archives error): the chunk index may name chunks that are lost or
        defect then.
        """
        if not isinstance(repository, Repository):
            logger.error("Checking legacy repositories is not supported.")
            return False
        logger.info("Starting archive consistency check...")
        self.check_all = not any((first, last, match, older, newer, oldest, newest))
        self.repair = repair
        self.verifying_data = verify_data
        self.format = format
        self.repository = repository
        self.tracker = ArchiveTracker.load(repository)
        if repair:
            self.tracker.clear()
        # A normal (non-repair) archives check trusts the in-repo index: the repository check verified
        # each index object's store hash, and the index is the authoritative record of which chunks exist,
        # so we do not rebuild it from the packs (reading every pack is far too slow for a routine check).
        # --repair does rebuild from the packs (slow_rebuild=repair), working from the real packs so it
        # can detect and fix archives that reference chunks whose pack has gone missing. It also replaces a
        # corrupt index, see Repository.check.
        # The rebuild validates every object header it walks, because a corrupt data_size parses fine
        # and points the walk into the middle of the pack. That costs one metadata slot read and one
        # decryption per object and it needs the key, so read the key here if we do not have it yet.
        if self.key is None:
            self.key = self.make_key(repository)
        # the validator decrypts metadata slots, so it needs a RepoObj built from the key.
        self.repo_objs = RepoObj(self.key)
        validate = object_validator(self.repo_objs)
        # store the chunks buffered in the pack writer, so the index below has their pack locations
        # (pack id, offset and size in the pack). The result is ignored: written_packs holds only the packs
        # the repair writes.
        self.repository.flush()
        if not repair and self.repository.is_chunk_index_loaded:
            # without --repair, use the loaded index.
            self.chunks = self.repository.chunks
        else:
            # free the loaded index first, so only one index is in memory. --repair builds it from the packs.
            self.repository.invalidate_chunk_index()
            self.chunks = build_chunkindex_from_repo(
                self.repository,
                slow_rebuild=repair,
                validate=validate,
                # dropped content is a check finding, with or without --repair.
                on_drop=self.note_dropped_objects,
                # verify_data looks for an intact copy of each defect chunk it removes.
                on_duplicate=self.note_other_copy if repair and verify_data else None,
                write_immediately=False,
                # Ctrl-C aborts the rebuild and with it the check, #10042.
                interruptible=True,
            )
            # clear F_NEW (entry not in the index/ fragments yet), so Repository.close() does not store
            # this index; finish() stores it with --repair. Without --repair, a repository without index/
            # fragments keeps none. With the invalid marker set (see write_chunkindex_invalid), the build
            # deletes the fragments.
            self.chunks.clear_new()
            # get(), put() and delete() use the repository's index.
            self.repository.chunks = self.chunks
        if repair:
            # --repair re-anchors content: it re-packs the item metadata stream it reads into new chunks
            # with freshly computed ids (see add_callback in rebuild_archives) and it recreates archives
            # directory entries from archive metadata content. Just like re-chunking, that would turn a
            # chunk whose content does not match its id into valid data under a new id, and the violation
            # could not be noticed afterwards. So everything read here is read at the "repair" place, which
            # re-certifies chunkid == id_hash(content) by default, see BORG_ASSERT_ID.
            self.repo_objs.set_assert_id_place("repair")
        else:
            # --repair builds the index from the packs present in packs/, so it references no missing pack.
            self.remove_missing_packs()
        if verify_data:
            self.verify_data()
            self.other_copies.clear()  # verify_data is their only user.
        self.manifest = Manifest.load(repository, key=self.key)
        # On Ctrl-C, skip any scan not yet started; a scan already running stops at its own boundary.
        if find_lost_archives and not sig_int:
            self.rebuild_archives_directory()
        if (self.error_found and not repair) or PackTracker.load(repository).corrupt_ids():
            self.keep_results = False
            self.tracker.clear()
        if repair or verify_data or not self.keep_results:
            max_age = 0
        if not sig_int:
            self.rebuild_archives(
                match=match,
                first=first,
                last=last,
                sort_by=sort_by,
                older=older,
                oldest=oldest,
                newer=newer,
                newest=newest,
                max_age=max_age,
                deadline=deadline,
            )
        # finish() writes a consistent chunk index; run it on Ctrl-C too (#9850).
        self.finish()
        if sig_int:
            if self.error_found:
                logger.error("Archive consistency check interrupted, problems found so far.")
            else:
                logger.info("Archive consistency check interrupted, no problems found so far.")
            raise Error("Got Ctrl-C / SIGINT.")
        if self.stopped_at_deadline:
            if self.error_found:
                logger.error("Archive consistency check stopped by --max-duration, problems found so far.")
            else:
                logger.info("Archive consistency check stopped by --max-duration, no problems found so far.")
        elif self.error_found:
            logger.error("Archive consistency check complete, problems found.")
        else:
            logger.info("Archive consistency check complete, no problems found.")
        return self.repair or not self.error_found

    def make_key(self, repository):
        """Return the key of repository, see key_factory."""
        return key_factory(repository)

    def remove_missing_packs(self):
        """Remove the entries of the chunks stored in missing packs from self.chunks and log these packs as errors.

        A missing pack is a pack the index references, but that is absent from packs/. The archives check then
        reports the objects stored in it as missing. The stored index is not changed.
        """
        present_names = {info.name for info in self.repository.store_list("packs")}
        # F_PENDING marks a chunk whose pack location is unresolved: its pack_id is a placeholder.
        referenced_pack_ids = {
            entry.pack_id for _, entry in self.chunks.iteritems() if not (entry.flags & ChunkIndex.F_PENDING)
        }
        # store.info() confirms that each pack the listing lacks is missing.
        missing_pack_ids = sorted(
            pack_id
            for pack_id in referenced_pack_ids
            if bin_to_hex(pack_id) not in present_names
            and not self.repository.store.info("packs/" + bin_to_hex(pack_id)).exists
        )
        if not missing_pack_ids:
            return
        removed = remove_missing_pack_entries(self.chunks, missing_pack_ids)
        self.error_found = True
        # one id per line (the list can be long).
        logger.error(f"{len(missing_pack_ids)} pack(s) referenced by the index are missing:")
        for pack_id in missing_pack_ids:
            logger.error(f"Missing pack: {bin_to_hex(pack_id)}")
        logger.error(f"The {removed} chunk(s) stored in these packs are lost.")
        logger.error('Run "borg check --repair" to remove their entries from the repository index.')

    def verify_data(self):
        logger.info("Starting cryptographic data integrity verification...")
        chunks_count = len(self.chunks)
        errors = 0
        verified = 0  # chunks actually verified
        defect_chunks = []
        archive_meta_ids = set()
        untrusted_pack_ids = set()  # ids of the packs that are missing or hold a defect chunk
        pi = ProgressIndicatorPercent(
            total=chunks_count, msg="Verifying data %6.2f%%", step=0.01, msgid="check.verify_data"
        )
        workers = get_extract_workers()
        use_pool = workers > 1 and getattr(self.repo_objs.key, "decrypt_thread_safe", False)
        pool_cm = (
            ThreadPoolExecutor(max_workers=workers, thread_name_prefix="borg-verify") if use_pool else nullcontext()
        )
        # pack by pack, each pack's chunks in offset order: get_many() loads a whole pack and serves
        # all requested chunks from that copy, so each pack is fetched once and read front to back.
        with pool_cm as pool:
            max_in_flight = 2 * workers
            for pack_id, chunk_ids in self.chunks.iter_packs():
                pending = deque()
                try:
                    if pool is not None and len(chunk_ids) > 1:

                        def consume_verify_result(chunk_id, future):
                            nonlocal errors, verified
                            pi.show()
                            verified += 1
                            try:
                                meta, _ = future.result()
                                if meta["type"] == ROBJ_ARCHIVE_META:
                                    archive_meta_ids.add(chunk_id)
                            except IntegrityErrorBase as integrity_error:
                                self.error_found = True
                                errors += 1
                                logger.error("chunk %s, integrity error: %s", bin_to_hex(chunk_id), integrity_error)
                                defect_chunks.append(chunk_id)
                                untrusted_pack_ids.add(pack_id)

                        for chunk_id, encrypted_data in zip(chunk_ids, self.repository.get_many(chunk_ids)):
                            if sig_int:
                                break
                            # we must decompress, so it'll call assert_id() in there.
                            # this is the audit that re-certifies the id/content invariant, so it reads at its
                            # own place, which always verifies and can not be switched off, see BORG_ASSERT_ID.
                            fut = pool.submit(
                                self.repo_objs.parse,
                                chunk_id,
                                encrypted_data,
                                decompress=True,
                                ro_type=ROBJ_DONTCARE,
                                assert_id_place="verify_data",
                            )
                            pending.append((chunk_id, fut))
                            if len(pending) >= max_in_flight:
                                consume_verify_result(*pending.popleft())
                        while pending:
                            if sig_int:
                                break
                            consume_verify_result(*pending.popleft())
                    else:
                        for chunk_id, encrypted_data in zip(chunk_ids, self.repository.get_many(chunk_ids)):
                            if sig_int:
                                break
                            pi.show()
                            verified += 1
                            try:
                                # we must decompress, so it'll call assert_id() in there.
                                # this is the audit that re-certifies the id/content invariant, so it reads at its
                                # own place, which always verifies and can not be switched off, see BORG_ASSERT_ID.
                                meta, _ = self.repo_objs.parse(
                                    chunk_id,
                                    encrypted_data,
                                    decompress=True,
                                    ro_type=ROBJ_DONTCARE,
                                    assert_id_place="verify_data",
                                )
                                if meta["type"] == ROBJ_ARCHIVE_META:
                                    archive_meta_ids.add(chunk_id)
                            except IntegrityErrorBase as integrity_error:
                                self.error_found = True
                                errors += 1
                                logger.error("chunk %s, integrity error: %s", bin_to_hex(chunk_id), integrity_error)
                                defect_chunks.append(chunk_id)
                                untrusted_pack_ids.add(pack_id)
                except Repository.PackNotFound:
                    # the pack is gone, thus every chunk the index places in it is lost. get_many() loads the
                    # whole pack for the first chunk, so it raises before any chunk of this pack was read.
                    # one error line for the pack, the chunk ids at debug level: a pack holds thousands of them.
                    self.error_found = True
                    untrusted_pack_ids.add(pack_id)
                    lost = len(chunk_ids)
                    errors += lost
                    verified += lost  # they are not read, but they are accounted for, like a failed read
                    logger.error("pack %s is missing, %d chunks are lost.", bin_to_hex(pack_id), lost)
                    for missing_id in chunk_ids:
                        logger.debug("chunk %s: pack %s is missing.", bin_to_hex(missing_id), bin_to_hex(pack_id))
                    pi.show(increase=lost)
                finally:
                    if pending:
                        running = []
                        for _, fut in pending:
                            if not fut.cancel():
                                running.append(fut)
                        if running:
                            concurrent.futures.wait(running)
                # this pack is done: drop it, the cache would else keep PACK_READER_CACHE_SIZE whole packs
                # of which none is read again, and the retries below must really re-read from the store.
                self.repository.clear_pack_cache()
                if sig_int:
                    break
        pi.finish()
        if defect_chunks:
            if self.repair:
                logger.warning("Found defect chunks, removing them from the repository.")
                validate = object_validator(self.repo_objs)
                removed_chunks = []
                replaced_packs = {}  # id of a pack delete() removed -> id of the pack replacing it, or None
                pi = ProgressIndicatorPercent(
                    total=len(defect_chunks), msg="Removing defect chunks %3.0f%%", msgid="check.remove_defect_chunks"
                )
                for defect_chunk in defect_chunks:
                    pi.show()
                    # remote repo (ssh): retry might help for strange network / NIC / RAM errors
                    # as the chunk will be retransmitted from remote server.
                    # local repo (fs): as the loop above usually pumps a lot of data through,
                    # a defect chunk is likely not in the fs cache any more and really gets re-read
                    # from the underlying media.
                    try:
                        encrypted_data = self.repository.get(defect_chunk)
                        # we must decompress, so it'll call assert_id() in there (see above):
                        meta, _ = self.repo_objs.parse(
                            defect_chunk,
                            encrypted_data,
                            decompress=True,
                            ro_type=ROBJ_DONTCARE,
                            assert_id_place="verify_data",
                        )
                    except IntegrityErrorBase:
                        # failed twice -> remove this defect chunk. delete rewrites its pack without it,
                        # keeping the other chunks, and removes it from self.chunks, so rebuild_archives
                        # reports the file it belongs to. update_index=False: finish() stores the index
                        # and clears the invalid marker delete() writes.
                        # untrusted_pack_ids: the rewrite keeps an object of the pack that no index entry
                        # covers, if the index maps its chunk id into one of these packs.
                        old_pack_id = self.chunks[defect_chunk].pack_id
                        # new_pack_id: the pack holding the other objects of the old pack, None if there were none.
                        new_pack_id, _ = self.repository.delete(
                            defect_chunk, update_index=False, validate=validate, untrusted_pack_ids=untrusted_pack_ids
                        )
                        self.chunks_modified = True
                        removed_chunks.append(defect_chunk)
                        replaced_packs[old_pack_id] = new_pack_id
                        self.written_packs.discard(old_pack_id)  # delete() removed the old pack
                        if new_pack_id is not None:
                            self.written_packs.add(new_pack_id)
                            untrusted_pack_ids.add(new_pack_id)  # it may hold other defect chunks of the old pack
                    else:
                        logger.warning("chunk %s not deleted, did not consistently fail.", bin_to_hex(defect_chunk))
                        if meta["type"] == ROBJ_ARCHIVE_META:
                            archive_meta_ids.add(defect_chunk)
                pi.finish()
                # a removed chunk gets indexed again if another copy of it is intact.
                archive_meta_ids.update(self.index_other_copies(removed_chunks, replaced_packs))
            else:
                logger.warning("Found defect chunks. Run with --repair to remove them.")
                for defect_chunk in defect_chunks:
                    logger.debug("chunk %s is defect.", bin_to_hex(defect_chunk))
        if not sig_int:
            # the ids of an interrupted pass are incomplete.
            self.archive_meta_ids = archive_meta_ids
        log = logger.error if errors else logger.info
        if sig_int:
            log(
                "Interrupted cryptographic data integrity verification, "
                "verified %d of %d chunks with %d integrity errors.",
                verified,
                chunks_count,
                errors,
            )
        else:
            log(
                "Finished cryptographic data integrity verification, verified %d chunks with %d integrity errors.",
                verified,
                errors,
            )

    def index_other_copies(self, chunk_ids, replaced_packs):
        """Index an intact other copy of each chunk in chunk_ids, if the repository holds one.

        chunk_ids: ids of the defect chunks verify_data removed; the index has no entry for them.
        replaced_packs: id of each pack removed with them -> id of the pack replacing it, or None.

        The packs other_copies names for these chunks are walked, a replaced pack by its replacement. Of the
        objects with one of these chunk ids, the first one in pack id and offset order that passes
        verify_object is indexed. A copy that fails it is logged and not indexed here.

        Returns the ids of the indexed chunks with ro_type ROBJ_ARCHIVE_META.
        """
        archive_meta_ids = set()
        wanted = set()
        pack_ids = set()
        for chunk_id in chunk_ids:
            for pack_id in self.other_copies.get(chunk_id, ()):
                while pack_id in replaced_packs:
                    pack_id = replaced_packs[pack_id]
                if pack_id is not None:
                    wanted.add(chunk_id)
                    pack_ids.add(pack_id)
        validate = object_validator(self.repo_objs)
        for pack_id in sorted(pack_ids):
            # PackReader reads from the store, which does not refresh the repository lock.
            self.repository._lock_refresh()
            reader = PackReader(self.repository.store, pack_id)
            for chunk_id, obj_offset, obj_size in reader.iter_headers(validate=validate):
                if chunk_id not in wanted or chunk_id in self.chunks:
                    continue
                chunk_hex = bin_to_hex(chunk_id)
                location = f"pack {bin_to_hex(pack_id)}, offset {obj_offset}"
                try:
                    meta = self.verify_object(chunk_id, pack_id, obj_offset, obj_size)
                except IntegrityErrorBase as integrity_error:
                    logger.error("chunk %s, copy in %s, integrity error: %s", chunk_hex, location, integrity_error)
                    continue
                # size=0: the object header does not hold the plaintext size.
                self.chunks[chunk_id] = ChunkIndexEntry(
                    flags=ChunkIndex.F_USED, size=0, pack_id=pack_id, obj_offset=obj_offset, obj_size=obj_size
                )
                logger.warning("chunk %s: indexed the intact copy in %s.", chunk_hex, location)
                if meta["type"] == ROBJ_ARCHIVE_META:
                    archive_meta_ids.add(chunk_id)
        return archive_meta_ids

    def verify_object(self, chunk_id, pack_id, obj_offset, obj_size):
        """Read the object at this location of pack <pack_id> like verify_data reads a chunk, return its meta dict.

        Raises IntegrityErrorBase if the object does not authenticate, decompress or match chunk_id.

        The object is read once. verify_data removes an indexed chunk only after it failed two reads, as a
        failed read can be transient. Here, a failed read keeps the object out of the index: a transient
        failure leaves an intact copy unindexed, and no defect copy gets indexed.
        """
        # PackReader reads from the store, which does not refresh the repository lock.
        self.repository._lock_refresh()
        cdata = PackReader(self.repository.store, pack_id).read(obj_offset, obj_size)
        # we must decompress, so it'll call assert_id() in there (see verify_data).
        meta, _ = self.repo_objs.parse(
            chunk_id, cdata, decompress=True, ro_type=ROBJ_DONTCARE, assert_id_place="verify_data"
        )
        return meta

    def rebuild_archives_directory(self):
        """Rebuild the archives directory, undeleting archives.

        Reads the archive metadata objects (ro_type ROBJ_ARCHIVE_META) in the repository. When
        finding some that do not have a corresponding archives directory entry (either a normal
        entry for an "existing" archive, or a soft-deleted entry for a "deleted" archive), it will
        create that entry (making the archives directory consistent with the repository).

        If self.archive_meta_ids is not None, it reads only these objects. Otherwise, it reads the
        meta dict (ro_type and other object metadata, without the data) of every object to find them.
        """

        def valid_archive(obj):
            if not isinstance(obj, dict):
                return False
            return REQUIRED_ARCHIVE_KEYS.issubset(obj)

        def check_archive_meta(chunk_id):
            """Load the archive metadata object chunk_id. If it has no archives directory entry, create one
            (with --repair) or log that it would create one.
            """
            cdata = self.repository.get(chunk_id)
            try:
                meta, data = self.repo_objs.parse(chunk_id, cdata, ro_type=ROBJ_DONTCARE)
            except IntegrityErrorBase as exc:
                logger.error("Skipping corrupted chunk: %s", exc)
                self.error_found = True
                return
            if meta["type"] != ROBJ_ARCHIVE_META:
                return  # should never happen
            try:
                archive = msgpack.unpackb(data)
            # Ignore exceptions that might be raised when feeding msgpack with invalid data
            except msgpack.UnpackException:
                return
            if valid_archive(archive):
                archive = self.key.unpack_archive(data)
                archive = ArchiveItem(internal_dict=archive)
                name = archive.name
                archive_id, archive_id_hex = chunk_id, bin_to_hex(chunk_id)
                if self.manifest.archives.exists_id(archive_id, deleted=False):
                    logger.debug(f"We already have an archives directory entry for {name} {archive_id_hex}.")
                elif self.manifest.archives.exists_id(archive_id, deleted=True):
                    logger.debug(
                        f"We already have a soft-deleted archives directory entry for {name} {archive_id_hex}."
                    )
                else:
                    self.error_found = True
                    if self.repair:
                        logger.warning(f"Creating archives directory entry for {name} {archive_id_hex}.")
                        self.create_archive_entry(name, archive_id, archive.time)
                    else:
                        logger.warning(f"Would create archives directory entry for {name} {archive_id_hex}.")

        if self.archive_meta_ids is not None:
            logger.info("Rebuilding missing archives directory entries...")
            logger.debug("Using the %d archive metadata objects found by verify_data.", len(self.archive_meta_ids))
            # sorted, so the entries are logged in the same order on every run.
            chunk_ids = sorted(self.archive_meta_ids)
            total = len(chunk_ids)
        else:
            logger.info("Rebuilding missing archives directory entries, this might take some time...")
            chunk_ids = (chunk_id for chunk_id, _ in self.chunks.iteritems())
            total = len(self.chunks)
        pi = ProgressIndicatorPercent(
            total=total,
            msg="Rebuilding missing archives directory entries %6.2f%%",
            step=0.01,
            msgid="check.rebuild_archives_directory",
        )
        for chunk_id in chunk_ids:
            if sig_int:
                break
            pi.show()
            if self.archive_meta_ids is None:
                try:
                    cdata = self.repository.get(chunk_id, read_data=False)  # only get metadata
                    meta = self.repo_objs.parse_meta(chunk_id, cdata, ro_type=ROBJ_DONTCARE)
                except IntegrityErrorBase as exc:
                    logger.error("Skipping corrupted chunk: %s", exc)
                    self.error_found = True
                    continue
                if meta["type"] != ROBJ_ARCHIVE_META:
                    continue
            check_archive_meta(chunk_id)

        pi.finish()
        if sig_int:
            logger.info("Rebuilding missing archives directory entries interrupted.")
        else:
            logger.info("Rebuilding missing archives directory entries completed.")

    def rebuild_archives(
        self,
        first=0,
        last=0,
        sort_by="",
        match=None,
        older=None,
        newer=None,
        oldest=None,
        newest=None,
        max_age=0,
        deadline=None,
    ):
        """Analyze and rebuild archives, expecting some damage and trying to make stuff consistent again.

        max_age, deadline: see check().
        """
        tracker = self.tracker
        analyzed = 0  # archives analyzed in this run
        reused = 0  # archives skipped because of a recent ok record

        def record_result(archive_id, found_before, *, complete=True):
            """Record the result of the archive just analyzed, then merge it into error_found.

            error_found holds the findings of this archive only while it is analyzed: the loop below
            resets it for each archive and passes its previous value as found_before.
            An archive that was not analyzed to its end (complete=False) gets a record only if it has a
            finding.
            """
            if complete or self.error_found:
                tracker.record(archive_id, not self.error_found)
            self.error_found = self.error_found or found_before

        # Missing file chunks, collected during the per-archive checks and reported grouped as
        # chunk -> files -> archives after all archives were analyzed. Bounded by
        # MAX_MISSING_CHUNKS / MAX_REFS_PER_CHUNK.
        missing_chunks = {}  # chunk_id -> (size, {path: {archive_name}})
        missing_chunks_truncated = False  # True once the MAX_MISSING_CHUNKS cap was hit
        missing_refs_truncated = set()  # chunk_ids whose MAX_REFS_PER_CHUNK cap was hit
        missing_refs_total = 0  # total missing chunk references seen (every file x chunk occurrence, uncapped)

        def record_missing_chunk(archive_name, path, chunk_id, size):
            nonlocal missing_chunks_truncated, missing_refs_total
            missing_refs_total += 1
            entry = missing_chunks.get(chunk_id)
            if entry is None:
                if len(missing_chunks) >= self.MAX_MISSING_CHUNKS:
                    missing_chunks_truncated = True
                    return
                entry = missing_chunks[chunk_id] = (size, {})
                # one line per chunk id (not per file), so an interrupted check still logs what it found.
                logger.error(f"Missing chunk detected: {bin_to_hex(chunk_id)}, {format_file_size(size)}.")
            size, refs = entry
            if path in refs:
                refs[path].add(archive_name)
            elif len(refs) < self.MAX_REFS_PER_CHUNK:
                refs[path] = {archive_name}
            else:
                missing_refs_truncated.add(chunk_id)

        def add_callback(chunk):
            id_ = self.key.id_hash(chunk)
            cdata = None
            if self.repair and id_ not in self.chunks:
                # cdata: the compressed and encrypted chunk, which only add_reference stores.
                cdata = self.repo_objs.format(id_, {}, chunk, ro_type=ROBJ_ARCHIVE_STREAM)
            add_reference(id_, len(chunk), cdata)
            return id_

        def add_reference(id_, size, cdata):
            # size: unused, part of the archive_put_items callback signature.
            # with --repair, store a chunk the repository does not have; put() adds it to self.chunks.
            if self.repair and id_ not in self.chunks:
                assert cdata is not None
                self.record_stored(self.repository.put(id_, cdata))
                self.chunks_modified = True

        def verify_file_chunks(archive_name, item):
            """Verify that all of a file's chunks are present, collecting any missing ones for the report."""
            offset = 0
            for chunk in item.chunks:
                chunk_id, size = chunk
                if chunk_id not in self.chunks:
                    logger.debug(
                        "{}: {}: Missing file chunk detected (Byte {}-{}, Chunk {}).".format(
                            archive_name, item.path, offset, offset + size, bin_to_hex(chunk_id)
                        )
                    )
                    record_missing_chunk(archive_name, item.path, chunk_id, size)
                    self.error_found = True
                offset += size
            if "size" in item:
                item_size = item.size
                item_chunks_size = item.get_size(from_chunks=True)
                if item_size != item_chunks_size:
                    # just warn, but keep the inconsistency, so that borg extract can warn about it.
                    logger.warning(
                        "{}: {}: size inconsistency detected: size {}, chunks size {}".format(
                            archive_name, item.path, item_size, item_chunks_size
                        )
                    )

        def report_missing_chunks():
            """Report the collected missing chunks, grouped as chunk -> files -> archives."""
            if not missing_chunks:
                return
            logger.error("The following chunks are missing in the repository:")
            for chunk_id, (size, refs) in missing_chunks.items():
                logger.error(f"- Chunk {bin_to_hex(chunk_id)}, {format_file_size(size)}")
                for path in sorted(refs):
                    archive_names = ", ".join(sorted(refs[path]))
                    logger.error(f"    - {path}: {archive_names}")
                if chunk_id in missing_refs_truncated:
                    logger.error(f"    - ... (only the first {self.MAX_REFS_PER_CHUNK} files are listed)")
            if missing_chunks_truncated:
                logger.error(
                    f"... (only the first {self.MAX_MISSING_CHUNKS} missing chunks are listed; "
                    f"{missing_refs_total} missing chunk references total)"
                )

        def robust_iterator(archive):
            """Iterates through all archive items

            Missing item chunks will be skipped and the msgpack stream will be restarted
            """
            required_item_keys = REQUIRED_ITEM_KEYS
            unknown_keys = set()  # item keys this borg version does not know, collected for one warning per archive
            unpacker = RobustUnpacker(lambda item: isinstance(item, StableDict) and "path" in item)
            _state = 0

            def missing_chunk_detector(chunk_id):
                nonlocal _state
                if _state % 2 != int(chunk_id not in self.chunks):
                    _state += 1
                return _state

            def report(msg, chunk_id, chunk_no):
                cid = bin_to_hex(chunk_id)
                msg += " [chunk: %06d_%s]" % (chunk_no, cid)  # see "debug dump-archive-items"
                self.error_found = True
                logger.error(msg)

            def list_keys_safe(keys):
                return ", ".join(k.decode(errors="replace") if isinstance(k, bytes) else str(k) for k in keys)

            def valid_item(obj):
                if not isinstance(obj, StableDict):
                    return False, "not a dictionary"
                keys = set(obj)
                if not required_item_keys.issubset(keys):
                    return False, "missing required keys: " + list_keys_safe(required_item_keys - keys)
                return True, ""

            def robust_item_ids():
                """Returns the item metadata chunk ids, skipping missing or corrupted item_ptrs chunks."""
                item_ids = []
                for ptr_no, ptr_id in enumerate(archive.item_ptrs):
                    cid = bin_to_hex(ptr_id)
                    if ptr_id not in self.chunks:
                        self.error_found = True
                        logger.error(f"Archive {archive.name}: item pointers chunk {ptr_no} {cid} is missing!")
                        continue
                    try:
                        cdata = self.repository.get(ptr_id)
                        _, data = self.repo_objs.parse(ptr_id, cdata, ro_type=ROBJ_ARCHIVE_CHUNKIDS)
                        item_ids.extend(msgpack.unpackb(data))
                    except IntegrityErrorBase as integrity_error:
                        self.error_found = True
                        logger.error(
                            f"Archive {archive.name}: item pointers chunk {ptr_no} {cid} is corrupted: "
                            f"{integrity_error}"
                        )
                    except msgpack.UnpackException:
                        self.error_found = True
                        logger.error(f"Archive {archive.name}: item pointers chunk {ptr_no} {cid} is not unpackable.")
                return item_ids

            i = 0
            archive_items = robust_item_ids()
            for state, items in groupby(archive_items, missing_chunk_detector):
                items = list(items)
                if state % 2:
                    for chunk_id in items:
                        report("item metadata chunk missing", chunk_id, i)
                        i += 1
                    continue
                if state > 0:
                    unpacker.resync()
                for chunk_id, cdata in zip(items, self.repository.gather_many(items)):
                    try:
                        _, data = self.repo_objs.parse(chunk_id, cdata, ro_type=ROBJ_ARCHIVE_STREAM)
                        unpacker.feed(data)
                        for item in unpacker:
                            valid, reason = valid_item(item)
                            if valid:
                                # keys we do not know are kept as they are (see Item), they are likely
                                # from a newer borg version. they are not an error, but worth a warning.
                                unknown_keys.update(set(item) - ITEM_KEYS)
                                yield Item(internal_dict=item)
                            else:
                                report(
                                    "Did not get expected metadata dict when unpacking item metadata (%s)" % reason,
                                    chunk_id,
                                    i,
                                )
                    except IntegrityError as integrity_error:
                        # repo_objs.parse() detected integrity issues.
                        # maybe the repo gave us a valid cdata, but not for the chunk_id we wanted.
                        # or the authentication of cdata failed, meaning the encrypted data was corrupted.
                        report(str(integrity_error), chunk_id, i)
                    except msgpack.UnpackException:
                        report("Unpacker crashed while unpacking item metadata, trying to resync...", chunk_id, i)
                        unpacker.resync()
                    except Exception:
                        report("Exception while decrypting or unpacking item metadata", chunk_id, i)
                        raise
                    i += 1
            if unknown_keys:
                logger.warning(
                    f"Archive {archive.name}: items have keys unknown to this borg version "
                    f"(possibly written by a newer borg): {list_keys_safe(sorted(unknown_keys))}"
                )

        sort_by = sort_by.split(",")
        if any((first, last, match, older, newer, newest, oldest)):
            archive_infos = self.manifest.archives.list(
                sort_by=sort_by,
                match=match,
                first=first,
                last=last,
                oldest=oldest,
                newest=newest,
                older=older,
                newer=newer,
            )
            if match and not archive_infos:
                logger.warning("--match-archives %s does not match any archives", match)
            if first and len(archive_infos) < first:
                logger.warning("--first %d archives: only found %d archives", first, len(archive_infos))
            if last and len(archive_infos) < last:
                logger.warning("--last %d archives: only found %d archives", last, len(archive_infos))
        else:
            archive_infos = self.manifest.archives.list(sort_by=sort_by)
        num_archives = len(archive_infos)
        if deadline is not None:
            # archives without an ok record first, then the least recently checked ones, so that
            # repeated runs reach every archive. The sort is stable, so sort_by orders equal keys.
            def check_order(info):
                entry = tracker.get(info.id)
                if entry is None:
                    return False, 0
                return bool(entry.result), entry.timestamp

            archive_infos.sort(key=check_order)
        formatter = ArchiveFormatter(self.format, self.repository, self.manifest, self.key)

        pi = ProgressIndicatorPercent(
            total=num_archives, msg="Checking archives %3.1f%%", step=0.1, msgid="check.rebuild_archives"
        )
        # report the missing chunks collected so far even if the loop is interrupted (Ctrl-C) or aborts
        # with an exception (e.g. the "Unknown archive metadata version" raise below), so a check of a
        # badly damaged repo does not throw away everything it already found.
        try:
            for i, info in enumerate(archive_infos):
                if sig_int:
                    # --repair rewrites each archive as a whole, so with --repair the check stops only here.
                    break
                if deadline is not None and analyzed and time.monotonic() >= deadline:
                    self.stopped_at_deadline = True
                    break
                pi.show(i)
                archive_id, archive_id_hex = info.id, bin_to_hex(info.id)
                if tracker.is_recent(archive_id, max_age):
                    reused += 1
                    continue
                analyzed += 1
                found_before, self.error_found = self.error_found, False
                try:
                    formatted = formatter.format_item(info, jsonline=False)
                    # the formatter uses defaults for keys like {comment} if it has no archive metadata.
                    metadata_missing = bool(formatter.used_call_keys) and formatter.archive is None
                except (Repository.ObjectNotFound, IntegrityErrorBase):
                    metadata_missing = True
                if metadata_missing:
                    # keys like {comment} need the archive metadata, which is damaged or missing here.
                    # use the values from the archive directory entry, they are always available.
                    formatted = f"{info.name} {OutputTimestamp(info.ts)} {archive_id_hex}"
                logger.info(f"Analyzing archive {formatted} ({i + 1}/{num_archives})")
                if archive_id not in self.chunks:
                    logger.error(f"Archive metadata block {archive_id_hex} is missing!")
                    self.error_found = True
                    if self.repair:
                        logger.error(f"Deleting broken archive {info.name} {archive_id_hex}.")
                        self.manifest.archives.delete_by_id(archive_id)
                    else:
                        logger.error(f"Would delete broken archive {info.name} {archive_id_hex}.")
                    record_result(archive_id, found_before)
                    continue
                cdata = self.repository.get(archive_id)
                try:
                    _, data = self.repo_objs.parse(archive_id, cdata, ro_type=ROBJ_ARCHIVE_META)
                except IntegrityErrorBase as integrity_error:
                    logger.error(f"Archive metadata block {archive_id_hex} is corrupted: {integrity_error}")
                    self.error_found = True
                    if self.repair:
                        logger.error(f"Deleting broken archive {info.name} {archive_id_hex}.")
                        self.manifest.archives.delete_by_id(archive_id)
                    else:
                        logger.error(f"Would delete broken archive {info.name} {archive_id_hex}.")
                    record_result(archive_id, found_before)
                    continue
                archive = self.key.unpack_archive(data)
                archive = ArchiveItem(internal_dict=archive)
                if archive.version != 2:
                    raise Exception("Unknown archive metadata version")
                if "item_ptrs" not in archive or "items" in archive:
                    logger.error(f"Archive metadata block {archive_id_hex} is invalid: needs item_ptrs and no items")
                    self.error_found = True
                    if self.repair:
                        logger.error(f"Deleting broken archive {info.name} {archive_id_hex}.")
                        self.manifest.archives.delete_by_id(archive_id)
                    else:
                        logger.error(f"Would delete broken archive {info.name} {archive_id_hex}.")
                    record_result(archive_id, found_before)
                    continue
                items_buffer = ChunkBuffer(self.key)
                items_buffer.write_chunk = add_callback
                complete = False
                for item in robust_iterator(archive):
                    if sig_int and not self.repair:
                        # without --repair the archive is only read, so the check also stops within it.
                        break
                    if "chunks" in item:
                        verify_file_chunks(info.name, item)
                    items_buffer.add(item)
                else:
                    complete = True
                items_buffer.flush(flush=True)
                if self.repair:
                    archive.item_ptrs = archive_put_items(
                        items_buffer.chunks, repo_objs=self.repo_objs, add_reference=add_reference
                    )
                    data = self.key.pack_metadata(archive.as_dict())
                    new_archive_id = self.key.id_hash(data)
                    logger.debug(f"archive id old: {bin_to_hex(archive_id)}")
                    logger.debug(f"archive id new: {bin_to_hex(new_archive_id)}")
                    cdata = self.repo_objs.format(new_archive_id, {}, data, ro_type=ROBJ_ARCHIVE_META)
                    add_reference(new_archive_id, len(data), cdata)
                    self.create_archive_entry(info.name, new_archive_id, info.ts)
                    if archive_id != new_archive_id:
                        self.manifest.archives.delete_by_id(archive_id)
                        archive_id = new_archive_id
                record_result(archive_id, found_before, complete=complete)
        finally:
            pi.finish()
            report_missing_chunks()
            if self.stopped_at_deadline:
                # like a pack recorded corrupt, an archive recorded with a problem fails the check until
                # a check finds it ok again.
                unchecked = archive_infos[analyzed + reused :]
                failed_ids = set(tracker.failed_ids())
                failed = sum(1 for info in unchecked if info.id in failed_ids)
                if failed:
                    self.error_found = True
                    logger.error(f"{failed} archive(s) recorded with problems were not checked again in this run.")
                logger.info(f"Stopping the archive check after --max-duration, {len(unchecked)} archive(s) left.")
            summary = f"Analyzed {analyzed} archive(s)."
            if reused:
                summary += f" Reused {reused} recent archive check result(s)."
            logger.info(summary)
            if self.keep_results:
                archives = self.manifest.archives
                tracker.prune(set(archives.ids()) | set(archives.ids(deleted=True)))

    def verify_written_packs(self):
        """Read the object headers of the packs in written_packs and make the chunks index match them.

        put() and delete() compute the index entries of the packs they write from the data they write.
        This compares the (chunk_id, obj_offset, obj_size) of each object header in a written pack, read
        with a validator, with the index entries that name the pack. Each difference sets error_found and is
        logged. The index is fixed, except for an object that fails verify_object, which stays unindexed:

        - an index entry names an object the pack does not hold: the entry is removed.
        - the pack holds an object whose chunk id is not indexed: the object is indexed. With verifying_data,
          only an object that passes verify_object is indexed: a pack delete() wrote can hold a copy of a
          defect chunk verify_data removed, and that copy can be defect too.
        - the pack does not exist: its index entries are removed.

        A superseded duplicate is an object whose chunk id is indexed at another location. It is logged at
        debug level. A pack delete() wrote holds one if compact_pack copied a byte range that no index entry
        covers.
        """
        pack_ids = sorted(self.written_packs)
        if not pack_ids:
            return
        logger.info(f"Re-reading {len(pack_ids)} pack(s) written by the repair.")
        # (chunk_id, obj_offset, obj_size) of the index entries, per written pack.
        indexed = {pack_id: set() for pack_id in pack_ids}
        for chunk_id, entry in self.chunks.iteritems():
            entries = indexed.get(entry.pack_id)
            if entries is not None:
                entries.add((chunk_id, entry.obj_offset, entry.obj_size))
        validate = object_validator(self.repo_objs)
        # pass 1 removes the index entries of every pack before pass 2 indexes any object, so whether an object
        # is unindexed does not depend on the order the packs are read in.
        found_in = {}  # pack_id -> (chunk_id, obj_offset, obj_size) of the objects in the pack
        not_found_in = {}  # pack_id -> sorted index entries naming an object the pack does not hold
        pi = ProgressIndicatorPercent(
            total=len(pack_ids), msg="Re-reading written packs %3.0f%%", msgid="check.verify_written_packs"
        )
        for pack_id in pack_ids:
            pi.show()
            # PackReader reads from the store, which does not refresh the repository lock.
            self.repository._lock_refresh()
            expected = indexed[pack_id]
            key = "packs/" + bin_to_hex(pack_id)
            info = self.repository.store.info(key)
            if not info.exists:
                self.error_found = True
                logger.error(
                    f"pack {bin_to_hex(pack_id)}: written by the repair, but it is missing. Removing its index entries."
                )
                for chunk_id, _, _ in expected:
                    del self.chunks[chunk_id]
                continue
            reader = PackReader(self.repository.store, pack_id, pack_size=info.size)
            found = list(reader.iter_headers(validate=validate, on_drop=self.note_dropped_objects))
            not_found = sorted(expected.difference(found))
            for chunk_id, _, _ in not_found:
                del self.chunks[chunk_id]
            found_in[pack_id] = found
            not_found_in[pack_id] = not_found
        pi.finish()
        # pass 2 indexes each unindexed object, so of several unindexed copies of a chunk, the first in pack id and
        # offset order is indexed and the others are superseded duplicates. With verifying_data, that is the
        # first one passing verify_object.
        for pack_id, found in found_in.items():
            pack_hex = bin_to_hex(pack_id)
            expected = indexed[pack_id]
            not_found = not_found_in[pack_id]
            unindexed = []
            for obj in found:
                chunk_id, obj_offset, obj_size = obj
                if obj in expected:
                    continue
                if chunk_id in self.chunks:
                    logger.debug(
                        f"pack {pack_hex}: {bin_to_hex(chunk_id)} at offset {obj_offset}, {obj_size} bytes: "
                        "superseded duplicate"
                    )
                    continue
                if self.verifying_data:
                    try:
                        self.verify_object(chunk_id, pack_id, obj_offset, obj_size)
                    except IntegrityErrorBase as integrity_error:
                        self.error_found = True
                        logger.error(
                            f"chunk {bin_to_hex(chunk_id)}, copy in pack {pack_hex}, offset {obj_offset}, "
                            f"integrity error: {integrity_error}"
                        )
                        continue
                unindexed.append(obj)
                # size=0: the object header does not hold the plaintext size.
                self.chunks[chunk_id] = ChunkIndexEntry(
                    flags=ChunkIndex.F_USED, size=0, pack_id=pack_id, obj_offset=obj_offset, obj_size=obj_size
                )
            if not (not_found or unindexed):
                continue
            self.error_found = True
            # an object the pack holds whose index entry has a wrong offset or size counts in both numbers,
            # unless pass 2 indexed another copy of it first or the object failed verify_object.
            logger.error(
                f"pack {pack_hex}: the chunks index does not match the pack. Indexed objects not in the pack: "
                f"{len(not_found)}, objects in the pack with an unindexed chunk id: {len(unindexed)}. "
                "Fixed the index."
            )
            for chunk_id, obj_offset, obj_size in not_found:
                logger.debug(
                    f"pack {pack_hex}: {bin_to_hex(chunk_id)} at offset {obj_offset}, {obj_size} bytes: not in pack"
                )
            for chunk_id, obj_offset, obj_size in unindexed:
                logger.debug(
                    f"pack {pack_hex}: {bin_to_hex(chunk_id)} at offset {obj_offset}, {obj_size} bytes: not indexed"
                )

    def finish(self):
        if self.repair:
            # store the pack writer buffer before the index is written (close() requires an empty buffer, #10055).
            self.record_stored(self.repository.flush())
            if self.chunks_modified or self.written_packs:
                # the index/ fragments lack the pack changes of this repair.
                write_chunkindex_invalid(self.repository)
                # Runs to completion, also after a Ctrl-C: delete_chunkindex_invalid() below declares the
                # stored index to match the packs, which holds only once every written pack was re-read.
                self.verify_written_packs()
            logger.info("Writing the repository chunks index.")
            write_chunkindex_to_repo(
                self.repository, self.chunks, incremental=False, clear=False, force_write=True, delete_other=True
            )
            # close() persists the in-memory index: drop it, the stored one is current.
            self.repository.invalidate_chunk_index()
            self.chunks = None
            # the stored index matches the packs: clear the invalid marker.
            delete_chunkindex_invalid(self.repository)


class ArchiveRecreater:
    class Interrupted(Exception):
        def __init__(self, metadata=None):
            self.metadata = metadata or {}

    @staticmethod
    def is_temporary_archive(archive_name):
        return archive_name.endswith(".recreate")

    def __init__(
        self,
        manifest,
        cache,
        matcher,
        exclude_caches=False,
        exclude_if_present=None,
        keep_exclude_tags=False,
        chunker_params=None,
        dry_run=False,
        stats=False,
        progress=False,
        file_status_printer=None,
        timestamp=None,
    ):
        self.manifest = manifest
        self.repository = manifest.repository
        self.key = manifest.key
        self.repo_objs = manifest.repo_objs
        self.cache = cache

        self.matcher = matcher
        self.exclude_caches = exclude_caches
        self.exclude_if_present = exclude_if_present or []
        self.keep_exclude_tags = keep_exclude_tags

        self.rechunkify = chunker_params is not None
        if self.rechunkify:
            logger.debug("Rechunking archives to %s", chunker_params)
            # Re-chunking computes new ids from the plaintext we read, so a chunk whose content does not match
            # its id would just silently become a valid chunk under a new id and the violation could not be
            # noticed any more. Thus we read at the "rechunk" place, which re-certifies the id/content
            # invariant by default, like borg transfer does, see BORG_ASSERT_ID.
            self.repo_objs.set_assert_id_place("rechunk")
        self.chunker_params = chunker_params or CHUNKER_PARAMS
        self.seen_chunks = set()

        self.timestamp = timestamp
        self.dry_run = dry_run
        self.stats = stats
        self.progress = progress
        self.print_file_status = file_status_printer or (lambda *args: None)

    def recreate(self, archive_info, target_name, delete_original, comment=None):
        archive = self.open_archive(archive_info)
        target = self.create_target(archive, target_name)
        if self.exclude_if_present or self.exclude_caches:
            self.matcher_add_tagged_dirs(archive)
        if self.matcher.empty() and not target.recreate_rechunkify and comment is None and self.timestamp is None:
            # nothing to do
            return False
        self.process_items(archive, target)
        self.save(archive, target, comment, delete_original=delete_original)
        return True

    def process_items(self, archive, target):
        matcher = self.matcher

        for item in archive.iter_items():
            if not matcher.match(item.path):
                self.print_file_status("-", item.path)  # excluded (either by "-" or by "!")
                continue
            if self.dry_run:
                self.print_file_status("+", item.path)  # included
            else:
                self.process_item(archive, target, item)
        if self.progress:
            target.stats.show_progress(final=True)

    def process_item(self, archive, target, item):
        status = file_status(item.mode)
        if "chunks" in item:
            self.print_file_status(status, item.path)
            status = None
            self.process_chunks(archive, target, item)
            target.stats.nfiles += 1
        target.add_item(item, stats=target.stats)
        self.print_file_status(status, item.path)

    def process_chunks(self, archive, target, item):
        if not target.recreate_rechunkify:
            for chunk_id, size in item.chunks:
                self.cache.reuse_chunk(chunk_id, size, target.stats)
            return item.chunks
        chunk_iterator = self.iter_chunks(archive, target, list(item.chunks))
        chunk_processor = partial(self.chunk_processor, target)
        target.process_file_chunks(item, self.cache, target.stats, self.progress, chunk_iterator, chunk_processor)

    def chunk_processor(self, target, chunk):
        chunk_id, data = cached_hash(chunk, self.key.id_hash)
        size = len(data)
        try:
            if chunk_id in self.seen_chunks:
                return self.cache.reuse_chunk(chunk_id, size, target.stats)
            chunk_entry = self.cache.add_chunk(chunk_id, {}, data, stats=target.stats, ro_type=ROBJ_FILE_STREAM)
        finally:
            release_chunk_data(data)
        self.seen_chunks.add(chunk_entry.id)
        return chunk_entry

    def iter_chunks(self, archive, target, chunks):
        chunk_iterator = archive.pipeline.fetch_many(chunks, ro_type=ROBJ_FILE_STREAM)
        if target.recreate_rechunkify:
            # The target.chunker will read the file contents through ChunkIteratorFileWrapper chunk-by-chunk
            # (does not load the entire file into memory)
            file = ChunkIteratorFileWrapper(chunk_iterator)
            yield from target.chunker.chunkify(file)
        else:
            for chunk in chunk_iterator:
                yield Chunk(chunk, size=len(chunk), allocation=CH_DATA)

    def save(self, archive, target, comment=None, delete_original=True):
        if self.dry_run:
            return
        if comment is None:
            comment = archive.metadata.get("comment", "")
        additional_metadata = {
            "command_line": archive.metadata.command_line,
            # but also remember recreate metadata:
            "recreate_command_line": join_cmd(sys.argv),
        }
        if self.timestamp is None:
            # if no timestamp is specified, keep the original timestamp
            additional_metadata["time"] = archive.metadata.time
        target.save(comment=comment, timestamp=self.timestamp, additional_metadata=additional_metadata)
        if delete_original:
            archive.delete()
        if self.stats:
            log_multi(str(target), str(target.stats), logger=logging.getLogger("borg.output.stats"))

    def matcher_add_tagged_dirs(self, archive):
        """Add excludes to the matcher created by exclude_cache and exclude_if_present."""

        def exclude(dir, tag_item):
            if self.keep_exclude_tags:
                tag_files.append(PathPrefixPattern(tag_item.path, recurse_dir=False))
                tagged_dirs.append(FnmatchPattern(dir + "/", recurse_dir=False))
            else:
                tagged_dirs.append(PathPrefixPattern(dir, recurse_dir=False))

        matcher = self.matcher
        tag_files = []
        tagged_dirs = []

        for item in archive.iter_items(
            filter=lambda item: os.path.basename(item.path) == CACHE_TAG_NAME or matcher.match(item.path)
        ):
            dir, tag_file = os.path.split(item.path)
            if tag_file in self.exclude_if_present:
                exclude(dir, item)
            elif self.exclude_caches and tag_file == CACHE_TAG_NAME and stat.S_ISREG(item.mode):
                file = open_item(archive, item)
                if file.read(len(CACHE_TAG_CONTENTS)) == CACHE_TAG_CONTENTS:
                    exclude(dir, item)
        matcher.add(tag_files, IECommand.Include)
        matcher.add(tagged_dirs, IECommand.ExcludeNoRecurse)

    def create_target(self, archive, target_name):
        """Create target archive."""
        source_chunker_params = tuple(archive.metadata.get("chunker_params", []))
        if len(source_chunker_params) == 4 and isinstance(source_chunker_params[0], int):
            # this is a borg < 1.2 chunker_params tuple, no chunker algo specified, but we only had buzhash:
            source_chunker_params = (CH_BUZHASH,) + source_chunker_params
        # if we do not rechunkify, the target archive just reuses the source archive's chunks,
        # so it must also keep the source archive's chunker params (if we know them), see #10127.
        target_chunker_params = self.chunker_params if self.rechunkify else source_chunker_params
        target = self.create_target_archive(target_name, target_chunker_params or self.chunker_params)
        # If the archives use the same chunker params, then don't rechunkify
        target.recreate_rechunkify = self.rechunkify and source_chunker_params != target.chunker_params
        if target.recreate_rechunkify:
            logger.debug(
                "Rechunking archive from %s to %s", source_chunker_params or "(unknown)", target.chunker_params
            )
        target.process_file_chunks = ChunksProcessor(
            cache=self.cache, key=self.key, add_item=target.add_item, rechunkify=target.recreate_rechunkify
        ).process_file_chunks
        target.chunker = get_chunker(*target.chunker_params, key=self.key, sparse=False)
        return target

    def create_target_archive(self, name, chunker_params=None):
        target = Archive(
            self.manifest,
            name,
            create=True,
            progress=self.progress,
            chunker_params=chunker_params or self.chunker_params,
            cache=self.cache,
        )
        return target

    def open_archive(self, archive_info, **kwargs):
        return Archive(self.manifest, archive_info, cache=self.cache, **kwargs)
