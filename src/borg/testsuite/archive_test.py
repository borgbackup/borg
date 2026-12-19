import json
import os
import random
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from io import StringIO
from unittest.mock import Mock

import pytest

from . import rejected_dotdot_paths, is_utime_fully_supported, make_test_key, set_test_key_on_open
from ..cache import ChunkListEntry
from ..compress import get_compressor
from ..constants import ROBJ_ARCHIVE_META, ROBJ_ARCHIVE_STREAM, ROBJ_FILE_STREAM, zeros
from ..crypto.key import AESOCBKey, AuthenticatedKey, Blake3AESOCBKey, Blake3AuthenticatedKey, CHPOKey
from ..archive import Archive, ArchiveChecker, CacheChunkBuffer, DownloadPipeline, RobustUnpacker
from ..archive import valid_msgpacked_dict, get_extract_workers
from ..archive import ITEM_KEYS, Statistics
from ..archive import zero_chunk_flags, zero_chunk_id, zero_chunk_ids
from ..archive import BackupOSError, BackupRaceConditionError, backup_io, backup_io_iter, get_item_uid_gid
from ..archive import stat_update_check, is_automount, tar_acl_to_borg
from ..helpers import Error, IntegrityError, bin_to_hex, msgpack, StableDict
from ..legacy.crypto.key import AESCTRKey, PlaintextKey
from ..repoobj import RepoObj
from ..item import Item, ArchiveItem
from ..manifest import Archives, Manifest
from ..repository import Repository
from ..platform import uid2user, gid2group, is_win32


@pytest.fixture()
def stats():
    stats = Statistics()
    stats.update(20, unique=True)
    stats.nfiles = 1
    return stats


def show_progress_force(stats, **kwargs):
    # bypass the BORG_PROGRESS_FPS rate limiting, so every call produces output
    stats.last_progress = float("-inf")
    stats.show_progress(**kwargs)


class TTYStringIO(StringIO):
    def isatty(self):
        return True


def test_stats_basic(stats):
    assert stats.osize == 20
    assert stats.usize == 20
    stats.update(20, unique=False)
    assert stats.osize == 40
    assert stats.usize == 20


def test_stats_progress_tty(stats, monkeypatch, columns=80):
    monkeypatch.setenv("COLUMNS", str(columns))
    out = TTYStringIO()
    show_progress_force(stats, stream=out)
    s = "20 B O 20 B U 1 N "
    buf = " " * (columns - len(s))
    assert out.getvalue() == s + buf + "\r"

    out = TTYStringIO()
    stats.update(10**3, unique=False)
    show_progress_force(stats, item=Item(path="foo"), final=False, stream=out)
    s = "1.02 kB O 20 B U 1 N foo"
    buf = " " * (columns - len(s))
    assert out.getvalue() == s + buf + "\r"

    out = TTYStringIO()
    show_progress_force(stats, item=Item(path="foo" * 40), final=False, stream=out)
    s = "1.02 kB O 20 B U 1 N foofoofoofoofoofoofoofoofo...foofoofoofoofoofoofoofoofoofoo"
    buf = " " * (columns - len(s))
    assert out.getvalue() == s + buf + "\r"


@pytest.mark.parametrize(
    "columns, s",
    [
        (80, "1.00 TB O 20 B U 1 N foo"),  # narrow terminal: compact format, so the path stays visible
        (109, "1.00 TB O 20 B U 1 N foo"),  # still too narrow
        (110, "1.000000 TB O 20 B U 1 N foo"),  # wide terminal: more decimals, see #3559
    ],
)
def test_stats_progress_tty_fine(stats, monkeypatch, columns, s):
    monkeypatch.setenv("COLUMNS", str(columns))
    stats.update(10**12, unique=False)
    out = TTYStringIO()
    show_progress_force(stats, item=Item(path="foo"), final=False, stream=out)
    buf = " " * (columns - len(s))
    assert out.getvalue() == s + buf + "\r"


def test_stats_progress_file(stats, monkeypatch):
    out = StringIO()
    show_progress_force(stats, stream=out)
    s = "20 B O 20 B U 1 N "
    assert out.getvalue() == s + "\n"

    out = StringIO()
    stats.update(10**3, unique=False)
    path = "foo"
    show_progress_force(stats, item=Item(path=path), final=False, stream=out)
    s = f"1.02 kB O 20 B U 1 N {path}"
    assert out.getvalue() == s + "\n"

    out = StringIO()
    path = "foo" * 40
    show_progress_force(stats, item=Item(path=path), final=False, stream=out)
    s = f"1.02 kB O 20 B U 1 N {path}"
    assert out.getvalue() == s + "\n"

    out = StringIO()
    stats.update(10**12, unique=False)
    path = "foo"
    show_progress_force(stats, item=Item(path=path), final=False, stream=out)
    s = f"1.000000 TB O 20 B U 1 N {path}"  # no width limit here, so always more decimals, see #3559
    assert out.getvalue() == s + "\n"


def test_stats_progress_rate_limited(stats):
    out = StringIO()
    stats.show_progress(stream=out)  # the first update is always shown
    assert out.getvalue() != ""
    out = StringIO()
    stats.show_progress(stream=out)  # immediately after: suppressed by the BORG_PROGRESS_FPS rate limit
    assert out.getvalue() == ""
    out = StringIO()
    stats.show_progress(stream=out, final=True)  # the final update is never suppressed
    assert out.getvalue() != ""


def test_stats_format(stats):
    assert (
        str(stats)
        == """\
Number of files: 1
Original size: 20 B
Deduplicated size: 20 B
Time spent in hashing: 0.000 seconds
Time spent in chunking: 0.000 seconds
Added files: 0
Unchanged files: 0
Modified files: 0
Error files: 0
Files changed while reading: 0
"""
    )
    s = f"{stats.osize_fmt}"
    assert s == "20 B"
    # kind of redundant, but id is variable so we can't match reliably
    assert repr(stats) == f"<Statistics object at {id(stats):#x} (20, 20)>"


def test_stats_progress_json(stats):
    stats.output_json = True

    out = StringIO()
    show_progress_force(stats, item=Item(path="foo"), stream=out)
    result = json.loads(out.getvalue())
    assert result["type"] == "archive_progress"
    assert isinstance(result["time"], float)
    assert result["finished"] is False
    assert result["path"] == "foo"
    assert result["original_size"] == 20
    assert result["deduplicated_size"] == 20
    assert result["nfiles"] == 1

    out = StringIO()
    stats.show_progress(stream=out, final=True)
    result = json.loads(out.getvalue())
    assert result["type"] == "archive_progress"
    assert isinstance(result["time"], float)
    assert result["finished"] is True  # see #6570
    assert "path" not in result
    assert "original_size" not in result
    assert "nfiles" not in result


def test_stats_as_dict(stats):
    # stats collected while creating an archive know the deduplicated size
    result = stats.as_dict()
    assert result["original_size"] == 20
    assert result["deduplicated_size"] == 20
    assert result["nfiles"] == 1
    # the deduplicated size of an existing archive is unknown, so it is not reported (see Archive.calc_stats)
    stats.usize = None
    assert "deduplicated_size" not in stats.as_dict()


@pytest.mark.parametrize(
    "isoformat, expected",
    [
        ("1970-01-01T00:00:01.000001", datetime(1970, 1, 1, 0, 0, 1, 1, timezone.utc)),  # test with microseconds
        ("1970-01-01T00:00:01", datetime(1970, 1, 1, 0, 0, 1, 0, timezone.utc)),  # test without microseconds
    ],
)
def test_timestamp_parsing(monkeypatch, isoformat, expected):
    repository = Mock()
    key = make_test_key(repository)
    manifest = Manifest(key, repository)
    a = Archive(manifest, "test", create=True)
    a.metadata = ArchiveItem(time=isoformat)
    assert a.ts == expected


class MockCache:
    class MockRepo:
        pass

    def __init__(self):
        self.objects = {}
        self.repository = self.MockRepo()

    def add_chunk(self, id, meta, data, stats=None, ro_type=None):
        assert ro_type is not None
        self.objects[id] = data
        return id, len(data)


def test_cache_chunk_buffer():
    data = [Item(path="p1"), Item(path="p2")]
    cache = MockCache()
    key = make_test_key(None)
    chunks = CacheChunkBuffer(cache, key, None)
    for d in data:
        chunks.add(d)
        chunks.flush()
    chunks.flush(flush=True)
    assert len(chunks.chunks) == 2
    unpacker = msgpack.Unpacker()
    for id in chunks.chunks:
        unpacker.feed(cache.objects[id])
    assert data == [Item(internal_dict=d) for d in unpacker]


def test_partial_cache_chunk_buffer():
    big = "0123456789abcdefghijklmnopqrstuvwxyz" * 25000
    data = [Item(path="full", target=big), Item(path="partial", target=big)]
    cache = MockCache()
    key = make_test_key(None)
    chunks = CacheChunkBuffer(cache, key, None)
    for d in data:
        chunks.add(d)
    chunks.flush(flush=False)
    # the code is expected to leave the last partial chunk in the buffer
    assert len(chunks.chunks) == 3
    assert chunks.buffer.tell() > 0
    # now really flush
    chunks.flush(flush=True)
    assert len(chunks.chunks) == 4
    assert chunks.buffer.tell() == 0
    unpacker = msgpack.Unpacker()
    for id in chunks.chunks:
        unpacker.feed(cache.objects[id])
    assert data == [Item(internal_dict=d) for d in unpacker]


class MockFetchRepo:
    """serve repo objects from a dict, recording all requested ids."""

    def __init__(self, objects):
        self.objects = objects  # id -> cdata
        self.requested_ids = []

    def get_many(self, ids, read_data=True, raise_missing=True):
        for id in ids:
            self.requested_ids.append(id)
            yield self.objects[id]


def test_download_pipeline_parsed_cache():
    # a content data stream may reference the same chunk many times (e.g. the all-zero
    # chunks of a sparse file): repeated chunks shall be parsed (decrypted, authenticated,
    # decompressed) only once, see issue #1678.
    key = make_test_key(None)
    repo_objs = RepoObj(key)
    # note: repeated, but not all-zero data, so it is not served via the zeros shortcut
    chunks_data = [b"foobar" * 100, b"idletone" * 125, b"barbaz" * 100]
    entries = []
    objects = {}
    for data in chunks_data:
        id = repo_objs.id_hash(data)
        objects[id] = repo_objs.format(id, {}, data, ro_type=ROBJ_FILE_STREAM)
        entries.append(ChunkListEntry(id, len(data)))
    # reference the second chunk many times, interleaved with the other chunks
    chunk_list = [entries[0]] + [entries[1]] * 5 + [entries[2]] + [entries[1]] * 5
    repository = MockFetchRepo(objects)
    pipeline = DownloadPipeline(repository, repo_objs)
    parsed_ids = []
    orig_parse = repo_objs.parse

    def counting_parse(id, cdata, **kw):
        parsed_ids.append(id)
        return orig_parse(id, cdata, **kw)

    repo_objs.parse = counting_parse
    result = list(pipeline.fetch_many(chunk_list, ro_type=ROBJ_FILE_STREAM))
    assert result == [chunks_data[0]] + [chunks_data[1]] * 5 + [chunks_data[2]] + [chunks_data[1]] * 5
    # each distinct chunk was parsed only once, the repetitions were served from the cache
    assert len(parsed_ids) == 3
    assert len(set(parsed_ids)) == 3


@pytest.mark.parametrize("replacement_chunk", [False, True])
def test_download_pipeline_missing_chunk(replacement_chunk):
    # a chunk missing in the repository is either replaced by all-zero data of the
    # correct size, or reported as None - and never blows up on the size check.
    key = make_test_key(None)
    repo_objs = RepoObj(key)
    data = b"foobar" * 100
    id = repo_objs.id_hash(data)
    repository = MockFetchRepo({id: None})  # the object is gone
    pipeline = DownloadPipeline(repository, repo_objs)
    chunk_list = [ChunkListEntry(id, len(data))]
    result = list(pipeline.fetch_many(chunk_list, ro_type=ROBJ_FILE_STREAM, replacement_chunk=replacement_chunk))
    assert result == [zeros[: len(data)] if replacement_chunk else None]


def test_download_pipeline_zero_chunks_served_locally():
    # repeated all-zero chunks (e.g. from the holes of a sparse file) shall be served
    # directly from the zeros constant, without repository access, see issue #1678.
    key = make_test_key(None)
    repo_objs = RepoObj(key)
    data = b"foobar" * 100
    data_id = repo_objs.id_hash(data)
    objects = {data_id: repo_objs.format(data_id, {}, data, ro_type=ROBJ_FILE_STREAM)}
    zero_size = 1000
    zero_id = repo_objs.id_hash(zeros[:zero_size])
    # note: the all-zero chunk is intentionally NOT in the repository objects,
    # thus serving it can only work without repository access.
    chunk_list = [
        ChunkListEntry(zero_id, zero_size),
        ChunkListEntry(data_id, len(data)),
        ChunkListEntry(zero_id, zero_size),
        ChunkListEntry(zero_id, zero_size),
    ]
    repository = MockFetchRepo(objects)
    pipeline = DownloadPipeline(repository, repo_objs)
    result = list(pipeline.fetch_many(chunk_list, ro_type=ROBJ_FILE_STREAM))
    assert result == [zeros[:zero_size], data, zeros[:zero_size], zeros[:zero_size]]
    assert repository.requested_ids == [data_id]
    # now that the zero chunk id of this size is known, even a single occurrence
    # is served locally:
    repository.requested_ids.clear()
    result = list(pipeline.fetch_many([ChunkListEntry(zero_id, zero_size)], ro_type=ROBJ_FILE_STREAM))
    assert result == [zeros[:zero_size]]
    assert repository.requested_ids == []
    # but a single occurrence of an all-zero chunk of an unknown size is still
    # fetched from the repository:
    other_size = 500
    other_id = repo_objs.id_hash(zeros[:other_size])
    objects[other_id] = repo_objs.format(other_id, {}, zeros[:other_size], ro_type=ROBJ_FILE_STREAM)
    result = list(pipeline.fetch_many([ChunkListEntry(other_id, other_size)], ro_type=ROBJ_FILE_STREAM))
    assert result == [zeros[:other_size]]
    assert repository.requested_ids == [other_id]


def test_download_pipeline_item_stream_reads_ranges(tmp_path, monkeypatch):
    # item metadata chunks share packs with file content chunks: reading an archive's items gathers just
    # their byte ranges, while file content is still read by loading the whole pack.
    set_test_key_on_open(monkeypatch)  # the index/ objects need a key, see Repository.set_key
    key = make_test_key(None)
    repo_objs = RepoObj(key)
    items = [Item(path=f"file{i}", mode=0o100644) for i in range(3)]
    stream = b"".join(msgpack.packb(item.as_dict()) for item in items)
    item_chunks = [stream[:20], stream[20:]]
    content = os.urandom(10000)
    with Repository(os.fspath(tmp_path / "repository"), exclusive=True, create=True) as repository:
        content_id = repo_objs.id_hash(content)
        repository.put(content_id, repo_objs.format(content_id, {}, content, ro_type=ROBJ_FILE_STREAM))
        item_ids = []
        for data in item_chunks:
            item_id = repo_objs.id_hash(data)
            repository.put(item_id, repo_objs.format(item_id, {}, data, ro_type=ROBJ_ARCHIVE_STREAM))
            item_ids.append(item_id)
        repository.flush()
        assert len({repository.chunks[id].pack_id for id in item_ids + [content_id]}) == 1  # all in one pack
        pipeline = DownloadPipeline(repository, repo_objs)

        loads_before, gathers_before = repository.store.stats["load_calls"], repository.store.stats["gather_calls"]
        assert [item.path for item in pipeline.unpack_many(item_ids)] == [item.path for item in items]
        assert repository.store.stats["gather_calls"] - gathers_before == 1
        assert repository.store.stats["load_calls"] == loads_before  # no whole-pack load

        loads_before = repository.store.stats["load_calls"]
        assert list(pipeline.fetch_many([ChunkListEntry(content_id, len(content))], ro_type=ROBJ_FILE_STREAM)) == [
            content
        ]
        assert repository.store.stats["load_calls"] - loads_before == 1  # the whole pack
        assert len(repository._pack_cache) == 1


def _make_mock_chunks(repo_objs, payloads):
    entries = []
    objects = {}
    for data in payloads:
        cid = repo_objs.id_hash(data)
        objects[cid] = repo_objs.format(cid, {}, data, ro_type=ROBJ_FILE_STREAM)
        entries.append(ChunkListEntry(cid, len(data)))
    return entries, objects


def test_extract_workers_from_env(monkeypatch):
    def workers_for(env_value):
        monkeypatch.setattr("borg.archive._extract_workers", None)  # drop the cache
        if env_value is None:
            monkeypatch.delenv("BORG_EXTRACT_WORKERS", raising=False)
        else:
            monkeypatch.setenv("BORG_EXTRACT_WORKERS", env_value)
        return get_extract_workers()

    cpus = os.cpu_count() or 1
    assert workers_for(None) == min(cpus, 4)
    for empty in ["", " "]:
        assert workers_for(empty) == min(cpus, 4)
    for value, expected in [("0", 0), ("1", 1), ("4", 4), ("12", 12)]:
        assert workers_for(value) == expected
    for invalid in ["yes", "4x", "1.5", "-1"]:
        with pytest.raises(Error):
            workers_for(invalid)


def test_download_pipeline_parallel_order_and_concurrency(monkeypatch):
    monkeypatch.setattr("borg.archive._extract_workers", 4)
    key = make_test_key(None)
    repo_objs = RepoObj(key)
    payloads = [f"chunk-{i}-".encode() * 100 for i in range(10)]
    entries, objects = _make_mock_chunks(repo_objs, payloads)
    repository = MockFetchRepo(objects)
    pipeline = DownloadPipeline(repository, repo_objs)

    barrier = threading.Barrier(2, timeout=5)
    barrier_ids = {entries[0].id, entries[1].id}
    orig_parse = repo_objs.parse

    def concurrent_parse(id, cdata, **kw):
        if id in barrier_ids:
            barrier.wait()  # only succeeds if at least 2 chunks parse concurrently
        # stagger completion so later chunks finish before earlier ones
        delay = (len(payloads) - payloads.index(orig_parse(id, cdata, **kw)[1])) * 0.005
        time.sleep(delay)
        return orig_parse(id, cdata, **kw)

    repo_objs.parse = concurrent_parse
    try:
        result = list(pipeline.fetch_many(entries, ro_type=ROBJ_FILE_STREAM))
        assert result == payloads
    finally:
        pipeline.close()


def test_download_pipeline_parallel_parsed_cache_and_in_flight_dedup(monkeypatch):
    monkeypatch.setattr("borg.archive._extract_workers", 4)
    key = make_test_key(None)
    repo_objs = RepoObj(key)
    payloads = [b"alpha" * 100, b"beta" * 125, b"gamma" * 100]
    entries, objects = _make_mock_chunks(repo_objs, payloads)
    chunk_list = [entries[0], entries[1], entries[1], entries[1], entries[2], entries[1]]
    repository = MockFetchRepo(objects)
    pipeline = DownloadPipeline(repository, repo_objs)

    parsed_ids = []
    lock = threading.Lock()
    orig_parse = repo_objs.parse

    def slow_counting_parse(id, cdata, **kw):
        with lock:
            parsed_ids.append(id)
        if id == entries[1].id:
            time.sleep(0.03)
        return orig_parse(id, cdata, **kw)

    repo_objs.parse = slow_counting_parse
    try:
        result = list(pipeline.fetch_many(chunk_list, ro_type=ROBJ_FILE_STREAM))
        assert result == [payloads[0], payloads[1], payloads[1], payloads[1], payloads[2], payloads[1]]
        assert len(parsed_ids) == 3
        assert set(parsed_ids) == {e.id for e in entries}
    finally:
        pipeline.close()


@pytest.mark.parametrize("repeated", [False, True])
def test_download_pipeline_parallel_corrupted_chunk(monkeypatch, repeated):
    monkeypatch.setattr("borg.archive._extract_workers", 4)
    key = make_test_key(None)
    repo_objs = RepoObj(key)
    payloads = [f"good-{i}-".encode() * 100 for i in range(6)]
    entries, objects = _make_mock_chunks(repo_objs, payloads)
    bad_idx = 2
    bad_id = entries[bad_idx].id
    raw = bytearray(objects[bad_id])
    raw[-1] ^= 0xFF
    objects[bad_id] = bytes(raw)
    if repeated:
        chunk_list = entries[:3] + [entries[bad_idx]] + entries[3:]
        expected = payloads[:2] + [zeros[: len(payloads[bad_idx])]] * 2 + payloads[3:]
        expected_damaged = [bad_id, bad_id]
    else:
        chunk_list = entries
        expected = payloads[:2] + [zeros[: len(payloads[bad_idx])]] + payloads[3:]
        expected_damaged = [bad_id]

    repository = MockFetchRepo(objects)
    pipeline = DownloadPipeline(repository, repo_objs)
    try:
        with pytest.raises(IntegrityError, match=bin_to_hex(bad_id)):
            list(pipeline.fetch_many(chunk_list, ro_type=ROBJ_FILE_STREAM, replace_corrupted=False))

        damaged = []
        result = list(
            pipeline.fetch_many(chunk_list, ro_type=ROBJ_FILE_STREAM, replace_corrupted=True, damaged=damaged)
        )
        assert result == expected
        assert damaged == expected_damaged
    finally:
        pipeline.close()


def test_download_pipeline_parallel_early_exit(monkeypatch):
    monkeypatch.setattr("borg.archive._extract_workers", 4)
    key = make_test_key(None)
    repo_objs = RepoObj(key)
    payloads = [f"early-{i}-".encode() * 100 for i in range(12)]
    entries, objects = _make_mock_chunks(repo_objs, payloads)
    repository = MockFetchRepo(objects)
    pipeline = DownloadPipeline(repository, repo_objs)

    lock = threading.Lock()
    active = 0
    orig_parse = repo_objs.parse

    def tracked_parse(id, cdata, **kw):
        nonlocal active
        with lock:
            active += 1
        try:
            time.sleep(0.01)
            return orig_parse(id, cdata, **kw)
        finally:
            with lock:
                active -= 1

    repo_objs.parse = tracked_parse
    try:
        gen = pipeline.fetch_many(entries, ro_type=ROBJ_FILE_STREAM)
        first = next(gen)
        assert first == payloads[0]
        gen.close()
        with lock:
            assert active == 0
    finally:
        pipeline.close()


@pytest.mark.parametrize("comp_name", ["none", "lz4", "zstd", "zlib", "lzma"])
@pytest.mark.parametrize("key_cls", [AESOCBKey, CHPOKey, Blake3AESOCBKey, AuthenticatedKey, Blake3AuthenticatedKey])
def test_download_pipeline_parallel_compressors_and_keys(monkeypatch, comp_name, key_cls):
    monkeypatch.setattr("borg.archive._extract_workers", 4)
    key = key_cls(None)
    key.init_from_given_data(crypt_key=b"c" * 64, id_key=b"i" * 32, chunk_seed=0)
    key.init_ciphers()
    assert key.decrypt_thread_safe is True
    assert AESCTRKey.decrypt_thread_safe is False
    assert PlaintextKey.decrypt_thread_safe is True

    repo_objs = RepoObj(key)
    repo_objs.compressor = get_compressor(comp_name)
    payloads = [b"borg-parallel-" * 2000 + bytes([i]) * 64 for i in range(8)]
    entries, objects = _make_mock_chunks(repo_objs, payloads)
    repository = MockFetchRepo(objects)
    pipeline = DownloadPipeline(repository, repo_objs)
    try:
        result = list(pipeline.fetch_many(entries, ro_type=ROBJ_FILE_STREAM))
        assert result == payloads
    finally:
        pipeline.close()


def test_download_pipeline_non_thread_safe_key_stays_serial(monkeypatch):
    monkeypatch.setattr("borg.archive._extract_workers", 4)
    key = make_test_key(None)
    key.decrypt_thread_safe = False
    repo_objs = RepoObj(key)
    payloads = [f"serial-{i}-".encode() * 100 for i in range(6)]
    entries, objects = _make_mock_chunks(repo_objs, payloads)
    repository = MockFetchRepo(objects)
    pipeline = DownloadPipeline(repository, repo_objs)

    main_thread = threading.current_thread()
    seen_threads = []
    orig_parse = repo_objs.parse

    def recording_parse(id, cdata, **kw):
        seen_threads.append(threading.current_thread())
        return orig_parse(id, cdata, **kw)

    repo_objs.parse = recording_parse
    result = list(pipeline.fetch_many(entries, ro_type=ROBJ_FILE_STREAM))
    assert result == payloads
    assert seen_threads and all(t is main_thread for t in seen_threads)
    assert pipeline._pool is None


def test_verify_data_parallel(tmp_path, monkeypatch):
    set_test_key_on_open(monkeypatch)
    key = make_test_key(None)
    repo_objs = RepoObj(key)
    repo_path = os.fspath(tmp_path / "repository")
    with Repository(repo_path, exclusive=True, create=True) as repository:
        file_ids = []
        for i in range(12):
            data = f"verify-{i}-".encode() * 200
            cid = repo_objs.id_hash(data)
            repository.put(cid, repo_objs.format(cid, {}, data, ro_type=ROBJ_FILE_STREAM))
            file_ids.append(cid)
        meta_payload = msgpack.packb({"name": "a1"})
        meta_id = repo_objs.id_hash(meta_payload)
        repository.put(meta_id, repo_objs.format(meta_id, {}, meta_payload, ro_type=ROBJ_ARCHIVE_META))
        # Store one corrupted object directly in the pack.
        bad_data = b"corrupted-target" * 100
        bad_id = repo_objs.id_hash(bad_data)
        bad_blob = bytearray(repo_objs.format(bad_id, {}, bad_data, ro_type=ROBJ_FILE_STREAM))
        bad_blob[-1] ^= 0xFF
        repository.put(bad_id, bytes(bad_blob))
        repository.flush()

        results = {}
        for workers in (1, 4):
            monkeypatch.setattr("borg.archive._extract_workers", workers)
            checker = ArchiveChecker()
            checker.repository = repository
            checker.repo_objs = repo_objs
            checker.chunks = repository.chunks
            checker.repair = False
            checker.verify_data()
            results[workers] = (checker.error_found, checker.archive_meta_ids)

        assert results[1] == results[4]
        assert results[4][0] is True
        assert results[4][1] == {meta_id}


def test_zero_chunk_flags():
    # cheap all-zero chunk detection from the chunk ids/sizes alone: the zero chunk id
    # is computed for ids occurring repeatedly, while unique ids are only compared
    # against already memoized zero chunk ids.
    key = make_test_key(None)
    id_hash = key.id_hash
    data = b"foobar" * 100
    data_id = id_hash(data)
    repeated_size, unique_size = 1234, 4321
    repeated_id = id_hash(zeros[:repeated_size])
    unique_id = id_hash(zeros[:unique_size])
    # make sure nothing is memoized for these sizes yet
    for size in (repeated_size, unique_size):
        zero_chunk_ids.pop((id_hash, size), None)
    ids = [repeated_id, data_id, repeated_id, unique_id]
    sizes = [repeated_size, len(data), repeated_size, unique_size]
    # the repeated zero id gets detected, the unique one is missed (nothing memoized yet)
    assert zero_chunk_flags(ids, sizes, id_hash) == [True, False, True, False]
    # once its size's zero chunk id is memoized, the unique one gets detected, too
    zero_chunk_id(id_hash, unique_size)
    assert zero_chunk_flags(ids, sizes, id_hash) == [True, False, True, True]
    # unknown (None) or out-of-range sizes disable the detection
    assert zero_chunk_flags([repeated_id, repeated_id], [None, None], id_hash) == [False, False]


def make_chunks(items):
    return b"".join(msgpack.packb({"path": item}) for item in items)


def _validator(value):
    return isinstance(value, dict) and value.get("path") in ("foo", "bar", "boo", "baz")


def process(input):
    unpacker = RobustUnpacker(validator=_validator)
    result = []
    for should_sync, chunks in input:
        if should_sync:
            unpacker.resync()
        for data in chunks:
            unpacker.feed(data)
            for item in unpacker:
                result.append(item)
    return result


def test_extra_garbage_no_sync():
    chunks = [(False, [make_chunks(["foo", "bar"])]), (False, [b"garbage"] + [make_chunks(["boo", "baz"])])]
    res = process(chunks)
    assert res == [{"path": "foo"}, {"path": "bar"}, 103, 97, 114, 98, 97, 103, 101, {"path": "boo"}, {"path": "baz"}]


def split(left, length):
    parts = []
    while left:
        parts.append(left[:length])
        left = left[length:]
    return parts


def test_correct_stream():
    chunks = split(make_chunks(["foo", "bar", "boo", "baz"]), 2)
    input = [(False, chunks)]
    result = process(input)
    assert result == [{"path": "foo"}, {"path": "bar"}, {"path": "boo"}, {"path": "baz"}]


def test_missing_chunk():
    chunks = split(make_chunks(["foo", "bar", "boo", "baz"]), 4)
    input = [(False, chunks[:3]), (True, chunks[4:])]
    result = process(input)
    assert result == [{"path": "foo"}, {"path": "boo"}, {"path": "baz"}]


def test_corrupt_chunk():
    chunks = split(make_chunks(["foo", "bar", "boo", "baz"]), 4)
    input = [(False, chunks[:3]), (True, [b"gar", b"bage"] + chunks[3:])]
    result = process(input)
    assert result == [{"path": "foo"}, {"path": "boo"}, {"path": "baz"}]


@pytest.mark.parametrize(
    "packed",
    [b"", b"x", b"foobar"]
    + [
        msgpack.packb(o)
        for o in (
            [None, 0, 0.0, False, "", {}, [], ()]
            + [42, 23.42, True, b"foobar", {b"foo": b"bar"}, [b"foo", b"bar"], (b"foo", b"bar")]
            # maps whose first key does not look like an item key:
            + [{"": b""}, {"Path": b""}, {"a b": b""}, {"päth": b""}, {"path-x": b""}, {1: b""}]
        )
    ],
)
def test_invalid_msgpacked_item(packed):
    assert not valid_msgpacked_dict(packed)


# pytest-xdist always requires the same order for the keys and dicts:
IK = sorted(list(ITEM_KEYS))


@pytest.mark.parametrize(
    "packed",
    [
        msgpack.packb(o)
        for o in [
            {"path": b"/a/b/c"},  # small (different msgpack mapping type!)
            OrderedDict((k, b"") for k in IK),  # as big (key count) as it gets
            OrderedDict((k, b"x" * 1000) for k in IK),  # as big (key count and volume) as it gets
            {"aaa": 1, "path": b"/a/b/c"},  # first key unknown to this borg version (e.g. from a newer one)
            {"a" * 255: 1, "path": b"/a/b/c"},  # str8 key
        ]
    ],
    ids=["minimal", "empty-values", "long-values", "unknown-key", "str8-key"],
)
def test_valid_msgpacked_items(packed):
    assert valid_msgpacked_dict(packed)


def test_key_length_msgpacked_items():
    key = "x" * 32  # 31 bytes is the limit for fixstr msgpack type
    data = {key: b""}
    assert valid_msgpacked_dict(msgpack.packb(data))


def test_valid_msgpacked_dict_offset():
    packed = msgpack.packb({"path": b"/a/b/c"})
    data = b"garbage" + packed
    assert valid_msgpacked_dict(data, len(b"garbage"))
    assert not valid_msgpacked_dict(data, 0)
    # the data ends within the key (fixmap header 1 byte, fixstr header 1 byte, key "path" 4 bytes)
    assert not valid_msgpacked_dict(data[: len(b"garbage") + 1 + 1 + 3], len(b"garbage"))
    assert not valid_msgpacked_dict(data, len(data))
    # a memoryview is only indexed, never sliced (see valid_msgpacked_dict)
    with memoryview(data) as view:
        assert valid_msgpacked_dict(view, len(b"garbage"))


def test_resync_on_item_with_unknown_first_key():
    # after damage, an item whose first key is unknown to this borg version is still found as a resync point.
    item = {"aaa": 1, "path": "foo"}  # "aaa" sorts before all known item keys
    unpacker = RobustUnpacker(validator=_validator)
    unpacker.resync()
    unpacker.feed(b"\x00\xff\xc1garbage" + msgpack.packb(item) + make_chunks(["bar"]))
    assert list(unpacker) == [item, {"path": "bar"}]


def feed_and_unpack(unpacker, pieces):
    result = []
    for data in pieces:
        unpacker.feed(data)
        result.extend(unpacker)
    return result


def test_resync_item_header_split_across_feeds():
    unpacker = RobustUnpacker(validator=_validator)
    unpacker.resync()
    data = b"garbage" + make_chunks(["foo", "bar"])
    assert feed_and_unpack(unpacker, split(data, 1)) == [{"path": "foo"}, {"path": "bar"}]


def test_resync_item_spanning_feeds():
    item = {"acl_access": b"x" * 1000, "path": "foo"}
    unpacker = RobustUnpacker(validator=_validator)
    unpacker.resync()
    data = b"garbage" + msgpack.packb(item) + make_chunks(["bar"])
    assert feed_and_unpack(unpacker, split(data, 16)) == [item, {"path": "bar"}]


def test_resync_item_with_long_chunk_list_spanning_feeds():
    # the chunks array header declares more elements than bytes are fed when the item start is tried.
    item = {"chunks": [[bytes(32), 1000]] * 1000, "path": "foo"}
    unpacker = RobustUnpacker(validator=_validator)
    unpacker.resync()
    data = b"garbage" + msgpack.packb(item) + make_chunks(["bar"])
    assert feed_and_unpack(unpacker, split(data, 16)) == [item, {"path": "bar"}]


def test_resync_forgets_long_incomplete_item():
    item = {"acl_access": b"x" * 1000, "path": "foo"}
    unpacker = RobustUnpacker(validator=_validator)
    unpacker.MAX_PENDING_ITEM_LEN = 500
    unpacker.resync()
    data = msgpack.packb(item) + make_chunks(["bar"])
    assert feed_and_unpack(unpacker, split(data, 16)) == [{"path": "bar"}]


def test_resync_skipping_chunk_list_keeps_buffer_small():
    # the chunk ids in a msgpacked chunk list form incomplete item starts, but no item start.
    rng = random.Random(0)
    chunk_list = msgpack.packb([[rng.randbytes(32), rng.randrange(1 << 21)] for _ in range(25000)])
    unpacker = RobustUnpacker(validator=_validator)
    unpacker.MAX_PENDING_ITEM_LEN = 64 * 1024
    unpacker.resync()
    for data in split(chunk_list, 16 * 1024):
        unpacker.feed(data)
        assert list(unpacker) == []
        assert len(unpacker._buffered_data) <= unpacker.MAX_PENDING_ITEM_LEN
    unpacker.feed(make_chunks(["foo", "bar"]))
    assert list(unpacker) == [{"path": "foo"}, {"path": "bar"}]


def reference_resync_unpack(pieces):
    """Return the items RobustUnpacker returns for <pieces> after resync(), searching all fed data after each piece."""
    result, buffered, unpacker = [], b"", None
    for piece in pieces:
        if unpacker is not None:
            unpacker.feed(piece)
            result.extend(unpacker)
            continue
        buffered += piece
        for offset in range(len(buffered)):
            if not valid_msgpacked_dict(buffered[offset:]):
                continue
            unpacker = msgpack.Unpacker(object_hook=StableDict)
            unpacker.feed(buffered[offset:])
            try:
                item = next(unpacker)
            except (msgpack.UnpackException, StopIteration):
                continue
            if _validator(item):
                result.append(item)
                result.extend(unpacker)
                break
        else:
            unpacker = None
    return result


@pytest.mark.parametrize("seed", range(5))
def test_resync_like_reference(seed):
    rng = random.Random(seed)
    for _ in range(100):
        items = []
        for _ in range(rng.randrange(1, 10)):
            item = {"path": rng.choice(["foo", "bar", "boo", "baz"]), "mode": rng.randrange(1 << 16)}
            if rng.random() < 0.5:
                item["chunks"] = [[rng.randbytes(32), rng.randrange(1 << 21)] for _ in range(rng.randrange(20))]
            items.append(dict(sorted(item.items())))
        data = rng.randbytes(rng.randrange(20)) + b"".join(msgpack.packb(item) for item in items)
        pieces = split(data, rng.choice([1, 3, 50, 300]))
        unpacker = RobustUnpacker(validator=_validator)
        unpacker.resync()
        assert feed_and_unpack(unpacker, pieces) == reference_resync_unpack(pieces)


def test_backup_io():
    with pytest.raises(BackupOSError):
        with backup_io:
            raise OSError(123)


def test_backup_io_iter():
    class Iterator:
        def __init__(self, exc):
            self.exc = exc

        def __next__(self):
            raise self.exc()

    oserror_iterator = Iterator(OSError)
    with pytest.raises(BackupOSError):
        for _ in backup_io_iter(oserror_iterator):
            pass

    normal_iterator = Iterator(StopIteration)
    for _ in backup_io_iter(normal_iterator):
        assert False, "StopIteration handled incorrectly"


def _stat_with_atime(path, atime_ns, mtime_ns=234567890000000000):
    os.utime(path, ns=(atime_ns, mtime_ns))
    return os.stat(path)


@pytest.mark.skipif(not is_utime_fully_supported(), reason="cannot properly setup and execute test without utime")
def test_stat_update_check_atime_updated(tmpdir):
    path = str(tmpdir.join("file"))
    with open(path, "wb") as f:
        f.write(b"12345")
    st_old = _stat_with_atime(path, 123456789000000000)
    st_curr = _stat_with_atime(path, 987654321000000000)
    st = stat_update_check(st_old, st_curr)
    # the atime is the one from before we (usually: by opening the file) touched it, see #6194:
    assert st.st_atime_ns == st_old.st_atime_ns
    assert st.st_atime == st_old.st_atime
    # everything else comes from the current stat:
    assert st.st_mode == st_curr.st_mode
    assert st.st_ino == st_curr.st_ino
    assert st.st_size == st_curr.st_size
    assert st.st_mtime_ns == st_curr.st_mtime_ns
    # optional attributes must be present (or absent) just like on a real stat result:
    assert hasattr(st, "st_birthtime_ns") == hasattr(st_curr, "st_birthtime_ns")
    with pytest.raises(AttributeError):
        st.st_does_not_exist


@pytest.mark.skipif(not is_utime_fully_supported(), reason="cannot properly setup and execute test without utime")
def test_stat_update_check_atime_unchanged(tmpdir):
    path = str(tmpdir.join("file"))
    with open(path, "wb") as f:
        f.write(b"12345")
    st_old = _stat_with_atime(path, 123456789000000000)
    st_curr = os.stat(path)
    assert st_old.st_atime_ns == st_curr.st_atime_ns
    # nothing to fix up, so we get the current stat result as is:
    assert stat_update_check(st_old, st_curr) is st_curr


def test_stat_update_check_race_conditions(tmpdir):
    file_path = str(tmpdir.join("file"))
    with open(file_path, "wb"):
        pass
    other_path = str(tmpdir.join("other_file"))
    with open(other_path, "wb"):
        pass
    st_file, st_other, st_dir = os.stat(file_path), os.stat(other_path), os.stat(str(tmpdir))
    with pytest.raises(BackupRaceConditionError):  # file type changed
        stat_update_check(st_file, st_dir)
    with pytest.raises(BackupRaceConditionError):  # inode changed
        stat_update_check(st_file, st_other)


@pytest.mark.parametrize("mounted", [False, True, None])
def test_is_automount(tmp_path, monkeypatch, mounted):
    import borg.archive as archive_module

    monkeypatch.setattr(archive_module, "on_different_mounts", lambda fd1, fd2: mounted)
    (tmp_path / "dir1").mkdir()
    (tmp_path / "dir2").mkdir()
    (tmp_path / "file").touch()
    st_dir1, st_dir2, st_file = (os.stat(tmp_path / name) for name in ("dir1", "dir2", "file"))
    parent_fd, fd = 3, 4  # only passed through to on_different_mounts
    # a different directory is only accepted if it is on a different mount than its parent:
    assert is_automount(st_dir1, st_dir2, parent_fd, fd) is (mounted is True)
    # the same directory is no automount, but the normal case:
    assert is_automount(st_dir1, st_dir1, parent_fd, fd) is False
    # a file type change is never accepted:
    assert is_automount(st_file, st_dir2, parent_fd, fd) is False
    assert is_automount(st_dir1, st_file, parent_fd, fd) is False
    # without a parent fd (recursion roots), we can not check:
    assert is_automount(st_dir1, st_dir2, None, fd) is False


def test_get_item_uid_gid():
    # test requires that:
    # - a user/group name for the current process' real uid/gid exists.
    # - a system user/group udoesnotexist:gdoesnotexist does NOT exist.

    try:
        puid, pgid = os.getuid(), os.getgid()  # UNIX only
    except AttributeError:
        puid, pgid = 0, 0
    puser, pgroup = uid2user(puid), gid2group(pgid)

    # This is intentionally a "strange" item, with non-matching IDs/names.
    item = Item(path="filename", uid=1, gid=2, user=puser, group=pgroup)

    uid, gid = get_item_uid_gid(item, numeric=False)
    # these are found via a name-to-id lookup
    assert uid == puid
    assert gid == pgid

    uid, gid = get_item_uid_gid(item, numeric=True)
    # these are directly taken from the item.uid and .gid
    assert uid == 1
    assert gid == 2

    uid, gid = get_item_uid_gid(item, numeric=False, uid_forced=3, gid_forced=4)
    # these are enforced (not from item metadata)
    assert uid == 3
    assert gid == 4

    # item metadata broken, has negative ids.
    item = Item(path="filename", uid=-1, gid=-2, user=puser, group=pgroup)

    uid, gid = get_item_uid_gid(item, numeric=True)
    # use the uid/gid defaults (which both default to 0).
    assert uid == 0
    assert gid == 0

    uid, gid = get_item_uid_gid(item, numeric=True, uid_default=5, gid_default=6)
    # use the uid/gid defaults (as given).
    assert uid == 5
    assert gid == 6

    # item metadata broken, has negative ids and non-existing user/group names.
    item = Item(path="filename", uid=-3, gid=-4, user="udoesnotexist", group="gdoesnotexist")

    uid, gid = get_item_uid_gid(item, numeric=False)
    # use the uid/gid defaults (which both default to 0).
    assert uid == 0
    assert gid == 0

    uid, gid = get_item_uid_gid(item, numeric=True, uid_default=7, gid_default=8)
    # use the uid/gid defaults (as given).
    assert uid == 7
    assert gid == 8

    if not is_win32:
        # Due to the hack in borg.platform.windows_ug, user2uid/group2gid always return 0
        # (no matter which username we ask for), and they never raise a KeyError (e.g., for
        # a non-existing user/group name). Thus, these tests can currently not succeed on win32.

        # item metadata has valid uid/gid, but non-existing user/group names.
        item = Item(path="filename", uid=9, gid=10, user="udoesnotexist", group="gdoesnotexist")

        uid, gid = get_item_uid_gid(item, numeric=False)
        # because user/group name does not exist here, use valid numeric ids from item metadata.
        assert uid == 9
        assert gid == 10

        uid, gid = get_item_uid_gid(item, numeric=False, uid_default=11, gid_default=12)
        # because item uid/gid seems valid, do not use the given uid/gid defaults
        assert uid == 9
        assert gid == 10

    # item metadata only has uid/gid, but no user/group.
    item = Item(path="filename", uid=13, gid=14)

    uid, gid = get_item_uid_gid(item, numeric=False)
    # It will check user/group first, but as there is nothing in the item, it falls back to uid/gid.
    assert uid == 13
    assert gid == 14

    uid, gid = get_item_uid_gid(item, numeric=True)
    # does not check user/group, directly returns uid/gid.
    assert uid == 13
    assert gid == 14

    # item metadata has no uid/gid/user/group.
    item = Item(path="filename")

    uid, gid = get_item_uid_gid(item, numeric=False, uid_default=15)
    # As there is nothing, it will fall back to uid_default/gid_default.
    assert uid == 15
    assert gid == 0

    uid, gid = get_item_uid_gid(item, numeric=True, gid_default=16)
    # As there is nothing, it will fall back to uid_default/gid_default.
    assert uid == 0
    assert gid == 16


@pytest.mark.parametrize(
    "acl, expected",
    [
        # GNU tar: newline separated, no numeric id for named entries
        (
            "user::rw-\nuser:{user}:rw-\ngroup::r--\nmask::rw-\nother::r--\n",
            "user::rw-\nuser:{user}:rw-:{uid}\ngroup::r--\nmask::rw-\nother::r--",
        ),
        # star: comma separated, numeric id appended
        (
            "user::rw-,user:root:rw-:0,group::r--,mask::rw-,other::r--",
            "user::rw-\nuser:root:rw-:0\ngroup::r--\nmask::rw-\nother::r--",
        ),
        # borg export-tar: newline separated, numeric id appended
        (
            "user::rw-\nuser:root:rw-:0\ngroup::r--\nmask::rw-\nother::r--",
            "user::rw-\nuser:root:rw-:0\ngroup::r--\nmask::rw-\nother::r--",
        ),
        # unknown names fall back to the name (Windows maps every name to 0)
        pytest.param(
            "group:nosuchgroup-borgtest:r--",
            "group:nosuchgroup-borgtest:r--:nosuchgroup-borgtest",
            marks=pytest.mark.skipif(is_win32, reason="no name lookups on Windows"),
        ),
        # comments get removed
        ("user:{user}:r--\t#effective:r--\n", "user:{user}:r--:{uid}"),
        ("", ""),
    ],
)
def test_tar_acl_to_borg(acl, expected):
    # the name lookups need an existing user, e.g. Haiku has no "root" user.
    try:
        uid = os.getuid()  # UNIX only
    except AttributeError:
        uid = 0
    user = uid2user(uid)
    acl, expected = acl.format(user=user, uid=uid), expected.format(user=user, uid=uid)
    assert tar_acl_to_borg(acl) == expected.encode()


def test_reject_non_sanitized_item():
    for path in rejected_dotdot_paths:
        with pytest.raises(ValueError, match="unexpected '..' element in path"):
            Item(path=path, user="root", group="root")


def test_archives_get_by_id_missing_returns_none():
    repo = Mock()
    repo.store_list.return_value = []  # empty store — id will not be found
    manifest = Mock()
    archives = Archives(repo, manifest)
    assert archives.get_by_id(b"\x01" * 32) is None


class TestBuildReusePlan:
    """Tests for the --map/--reuse-from processing plan, see #4363."""

    @staticmethod
    def plan(input_map, chunk_sizes, size, missing=()):
        from ..archive import build_reuse_plan

        ref_chunks = [ChunkListEntry(i.to_bytes(4, "big"), chunk_size) for i, chunk_size in enumerate(chunk_sizes)]
        return ref_chunks, build_reuse_plan(input_map, ref_chunks, size, lambda id: id not in missing)

    def test_all_same(self):
        ref, plan = self.plan([(0, 8192, "same")], [4096, 4096], 8192)
        assert plan == [("reuse", ref)]

    def test_all_data_and_zero(self):
        _, plan = self.plan([(0, 4096, "data"), (4096, 4096, "zero")], [4096, 4096], 8192)
        assert plan == [("read", [(0, 4096, True), (4096, 4096, False)])]

    def test_mixed(self):
        # chunks 0 and 2 reusable, chunk 1 changed.
        input_map = [(0, 4096, "same"), (4096, 4096, "data"), (8192, 4096, "same")]
        ref, plan = self.plan(input_map, [4096, 4096, 4096], 12288)
        assert plan == [("reuse", ref[0:1]), ("read", [(4096, 4096, True)]), ("reuse", ref[2:3])]

    def test_partial_overlap_reads_whole_chunk(self):
        # a reference chunk that only partially lies in a "same" range is re-read completely,
        # including its "same" part.
        input_map = [(0, 6000, "same"), (6000, 2192, "data")]
        ref, plan = self.plan(input_map, [4096, 4096], 8192)
        assert plan == [("reuse", ref[0:1]), ("read", [(4096, 1904, True), (6000, 2192, True)])]

    def test_adjacent_same_ranges_merge(self):
        # a chunk spanning two adjacent "same" map ranges is still reusable.
        input_map = [(0, 2048, "same"), (2048, 6144, "same")]
        ref, plan = self.plan(input_map, [4096, 4096], 8192)
        assert plan == [("reuse", ref)]

    def test_zero_inside_read_part(self):
        # a "zero" range makes its chunk non-reusable, but is stored as a hole, not read.
        input_map = [(0, 4096, "same"), (4096, 4096, "zero")]
        ref, plan = self.plan(input_map, [4096, 4096], 8192)
        assert plan == [("reuse", ref[0:1]), ("read", [(4096, 4096, False)])]

    def test_grown_input(self):
        # the tail beyond the reference chunks must be read.
        input_map = [(0, 8192, "same"), (8192, 4096, "data")]
        ref, plan = self.plan(input_map, [4096, 4096], 12288)
        assert plan == [("reuse", ref), ("read", [(8192, 4096, True)])]

    def test_shrunk_input(self):
        # reference chunks beyond the new input size are dropped.
        input_map = [(0, 4096, "same")]
        ref, plan = self.plan(input_map, [4096, 4096, 4096], 4096)
        assert plan == [("reuse", ref[0:1])]

    def test_shrunk_input_straddling_chunk(self):
        # a reference chunk straddling the new end of the input cannot be reused.
        input_map = [(0, 6000, "same")]
        ref, plan = self.plan(input_map, [4096, 4096], 6000)
        assert plan == [("reuse", ref[0:1]), ("read", [(4096, 1904, True)])]

    def test_missing_chunk_is_read(self):
        input_map = [(0, 8192, "same")]
        ref, plan = self.plan(input_map, [4096, 4096], 8192, missing={ref_id(1)})
        assert plan == [("reuse", ref[0:1]), ("read", [(4096, 4096, True)])]


def ref_id(i):
    return i.to_bytes(4, "big")
