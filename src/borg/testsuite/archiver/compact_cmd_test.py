import logging
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from ...constants import *  # NOQA
from ...helpers import get_cache_dir, bin_to_hex, hex_to_bin, sig_int, Error, format_file_size, get_reset_ec
from ...hashindex import ChunkIndex
from ...repoobj import RepoObj
from ...repository import Repository, PackReader, PackTracker, GAP_READ_SIZE, META_READ_SIZE
from ...cache import files_cache_name, discover_files_cache_names, list_chunkindex_hashes
from ...cache import delete_chunkindex_from_repo, write_chunkindex_to_repo
from ...manifest import Manifest
from ...archive import Archive
from ...archiver import compact_cmd
from ...archiver.compact_cmd import ArchiveGarbageCollector
from ... import cache
from . import cmd, create_regular_file, create_src_archive, generate_archiver_tests, open_repository, RK_ENCRYPTION
from . import changedir
from .. import make_test_key
from ..repository_test import H, fchunk, pdchunk, corrupt_chunk_on_disk

pytest_generate_tests = lambda metafunc: generate_archiver_tests(metafunc, kinds="local,remote,binary")  # NOQA


def gc_manifest(repository):
    """Return a manifest stand-in for ArchiveGarbageCollector, whose repo_objs use a test key.

    The test key also becomes the repository key, which the index/ and cache/ objects need.
    """
    key = make_test_key(repository)
    repository.set_key(key)
    return SimpleNamespace(repo_objs=RepoObj(key))


@pytest.mark.parametrize("stats", (True, False))
def test_compact_empty_repository(archivers, request, stats):
    archiver = request.getfixturevalue(archivers)

    cmd(archiver, "repo-create", RK_ENCRYPTION)

    args = ("-v", "--stats") if stats else ("-v",)
    output = cmd(archiver, "compact", *args, exit_code=0)
    assert "Starting compaction" in output
    if stats:
        assert "Repository size is 0 B in 0 objects." in output
    else:
        assert "Repository size is" not in output
        assert "Repository has data stored in" not in output
    assert "Finished compaction" in output


@pytest.mark.parametrize("stats", (True, False))
def test_compact_after_deleting_all_archives(archivers, request, stats):
    archiver = request.getfixturevalue(archivers)

    cmd(archiver, "repo-create", RK_ENCRYPTION)
    create_src_archive(archiver, "archive")
    cmd(archiver, "delete", "-a", "archive", exit_code=0)

    args = ("-v", "--stats") if stats else ("-v",)
    output = cmd(archiver, "compact", *args, exit_code=0)
    assert "Starting compaction" in output
    assert "Deleting " in output
    if stats:
        assert "Repository size is 0 B in 0 objects." in output
    else:
        assert "Repository size is" not in output
        assert "Repository has data stored in" not in output
    assert "Finished compaction" in output


@pytest.mark.parametrize("stats", (True, False))
def test_compact_after_deleting_some_archives(archivers, request, stats):
    archiver = request.getfixturevalue(archivers)

    cmd(archiver, "repo-create", RK_ENCRYPTION)
    create_src_archive(archiver, "archive1")
    create_src_archive(archiver, "archive2")
    cmd(archiver, "delete", "-a", "archive1", exit_code=0)

    args = ("-v", "--stats") if stats else ("-v",)
    output = cmd(archiver, "compact", *args, exit_code=0)
    assert "Starting compaction" in output
    assert "Deleting " in output
    if stats:
        assert "Repository size is 0 B in 0 objects." not in output
    else:
        assert "Repository size is" not in output
        assert "Repository has data stored in" not in output
    assert "Finished compaction" in output


def test_compact_index_corruption(archivers, request):
    # see issue #8813 (borg did not write a complete index)
    archiver = request.getfixturevalue(archivers)

    cmd(archiver, "repo-create", RK_ENCRYPTION)
    create_src_archive(archiver, "archive1")

    output = cmd(archiver, "compact", "-v", "--stats", exit_code=0)
    assert "missing objects" not in output

    output = cmd(archiver, "compact", "-v", exit_code=0)
    assert "missing objects" not in output

    output = cmd(archiver, "compact", "-v", exit_code=0)
    assert "missing objects" not in output

    output = cmd(archiver, "compact", "-v", "--stats", exit_code=0)
    assert "missing objects" not in output


@pytest.mark.parametrize("stats", (True, False))
def test_compact_interrupted_does_not_poison_chunk_index(archivers, request, monkeypatch, stats):
    """Regression test for issue #9748.

    If a compact is interrupted after it deleted repository objects but before it wrote the
    updated chunk index, the still-existing index/* must not claim that the deleted
    objects are still present. Otherwise a later "borg create" trusts the stale index, does
    not re-upload the affected chunks and silently produces an archive with dangling object
    references (which extracts to zero bytes).

    The fix invalidates all chunk indexes before the first delete, so an interruption
    is conservative: the next client rebuilds the index from actual repository contents and
    re-uploads any deleted data. This is tested for both compact paths (default and --stats).
    """

    archiver = request.getfixturevalue(archivers)

    # Unique content, so the chunk(s) become unused once we delete the only archive referencing them.
    content = os.urandom(1024 * 1024)
    create_regular_file(archiver.input_path, "file1", contents=content)

    cmd(archiver, "repo-create", RK_ENCRYPTION)
    cmd(archiver, "create", "archive1", "input")
    cmd(archiver, "delete", "-a", "archive1")

    # Simulate an interruption inside compact: run the real garbage collection (which deletes the
    # unused objects), but force it to abort right before it writes the fresh, updated chunk index.
    repository = open_repository(archiver)
    with repository:
        manifest = Manifest.load(repository)
        gc = ArchiveGarbageCollector(repository, manifest, stats=stats, threshold=40.0)

        def interrupt():
            raise KeyboardInterrupt("simulated interruption before save_chunk_index")

        monkeypatch.setattr(gc, "save_chunk_index", interrupt)
        with pytest.raises(KeyboardInterrupt):
            gc.garbage_collect()

    # The objects were deleted, so no readable chunk index may still list them.
    repository = open_repository(archiver)
    with repository:
        assert list_chunkindex_hashes(repository) == []

    # A later backup of identical content must re-upload the deleted chunks, ...
    cmd(archiver, "create", "archive2", "input")
    # ... and extracting it must reproduce the original bytes without missing-object warnings.
    with changedir("output"):
        output = cmd(archiver, "extract", "archive2")
        assert "missing" not in output
        with open(os.path.join("input", "file1"), "rb") as fd:
            assert fd.read() == content


def test_compact_soft_interrupt_persists_valid_index(archivers, request, monkeypatch):
    """One Ctrl-C during pack deletion stops at the next pack boundary, saves a chunk index that
    still matches the repository, and exits with an error (#9830). A later compact finishes the rest."""
    from ...archiver.compact_cmd import ArchiveGarbageCollector

    archiver = request.getfixturevalue(archivers)
    monkeypatch.setenv("BORG_PACK_MAX_COUNT", "1")  # one object per pack -> several packs to stop between

    for i in range(3):
        create_regular_file(archiver.input_path, f"file{i}", contents=os.urandom(1024))
    cmd(archiver, "repo-create", RK_ENCRYPTION)
    cmd(archiver, "create", "archive", "input")
    cmd(archiver, "delete", "-a", "archive")

    repository = open_repository(archiver)
    with repository:
        pack_names_before = {info.name for info in repository.store_list("packs")}
        assert len(pack_names_before) >= 2  # need several packs to observe an early stop

        manifest = Manifest.load(repository)
        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=10)

        original_store_delete = repository.store_delete
        calls = []

        def store_delete_then_interrupt(name, **kwargs):
            original_store_delete(name, **kwargs)
            if name.startswith("packs/"):  # only real pack deletes, not the earlier archive/index deletes
                calls.append(name)
                if len(calls) == 1:
                    sig_int._sig_int_triggered = True  # one Ctrl-C after the first pack is deleted

        monkeypatch.setattr(repository, "store_delete", store_delete_then_interrupt)
        try:
            with pytest.raises(Error, match="Got Ctrl-C"):
                gc.garbage_collect()
        finally:
            sig_int._sig_int_triggered = False  # reset the global flag for the following tests

    # every persisted index entry points at a pack that still exists
    repository = open_repository(archiver)
    with repository:
        assert list_chunkindex_hashes(repository) != []
        pack_names_after = {info.name for info in repository.store_list("packs")}
        assert 0 < len(pack_names_after) < len(pack_names_before)  # some packs deleted, some left
        for id, entry in repository.chunks.iteritems():
            assert bin_to_hex(entry.pack_id) in pack_names_after

    output = cmd(archiver, "compact", "-v", exit_code=0)
    assert "Finished compaction" in output


def test_compact_packs_respects_threshold(tmp_path):
    # Two multi-object packs in one repo, then pack-level compaction at a 40% threshold. The pack that
    # wastes 2/3 of its bytes is rewritten down to its single kept object (and its old file deleted); the
    # pack that wastes only 1/3 stays untouched, since copying its kept objects to reclaim that little is
    # not worth it. This covers the rewrite, leave-alone and keep/drop split unique to multi-object packs.

    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        repository._pack_writer.max_count = 4  # buffer several objects, so each flush() writes one pack
        for i in range(3):  # H0..H2 -> wasteful pack
            repository.put(H(i), fchunk(f"DATA{i}".encode(), chunk_id=H(i)))
        repository.flush()
        for i in range(3, 6):  # H3..H5 -> frugal pack
            repository.put(H(i), fchunk(f"DATA{i}".encode(), chunk_id=H(i)))
        repository.flush()

        wasteful_pack = repository.chunks[H(0)].pack_id
        frugal_pack = repository.chunks[H(3)].pack_id
        # wasteful pack keeps only H0 (2/3 wasted), frugal pack keeps H3 and H4 (1/3 wasted)
        used = {H(0), H(3), H(4)}
        for i in range(6):
            entry = repository.chunks[H(i)]
            flags = ChunkIndex.F_USED if H(i) in used else ChunkIndex.F_NONE
            repository.chunks[H(i)] = entry._replace(flags=flags)

        gc = ArchiveGarbageCollector(repository, gc_manifest(repository), stats=False, threshold=40)
        gc.chunks = repository.chunks
        gc.compact_packs()

        # wasteful pack was rewritten: the kept object reads back, the dropped objects and the old file are gone
        assert pdchunk(repository.get(H(0))) == b"DATA0"
        assert repository.get(H(1), raise_missing=False) is None
        assert repository.get(H(2), raise_missing=False) is None
        # frugal pack stayed below threshold: untouched, every object (even the unused H5) still present
        for i in range(3, 6):
            assert pdchunk(repository.get(H(i))) == f"DATA{i}".encode()
        pack_names = [info.name for info in repository.store_list("packs")]
        assert bin_to_hex(wasteful_pack) not in pack_names
        assert bin_to_hex(frugal_pack) in pack_names


def test_compact_superseded_duplicate(tmp_path):
    # Issue #9868 repro. Concurrent backups can write the same chunk into two packs; when the index
    # fragments merge, only one copy stays indexed and the other is left as unindexed bytes in a pack.
    # Rewriting such a pack (because of its ordinary unused objects) reclaims those superseded bytes:
    # the surviving copy is authoritative, so the duplicate is dropped.
    from ...archiver.compact_cmd import ArchiveGarbageCollector

    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        manifest = gc_manifest(repository)
        repo_objs = manifest.repo_objs
        # objects formatted by repo_objs, so the superseded copy of X validates.
        w, x, y = b"WWWW", b"XXXX", b"YYYY"
        w_id, x_id, y_id = (repo_objs.id_hash(data) for data in (w, x, y))
        repository._pack_writer.max_count = 4  # one flush() -> one pack
        # pack A: three objects W, X, Y (X will be the one later superseded by a copy in pack B)
        for cid, data in [(w_id, w), (x_id, x), (y_id, y)]:
            repository.put(cid, repo_objs.format(cid, {}, data, ro_type=ROBJ_FILE_STREAM))
        repository.flush()
        pack_a = repository.chunks[w_id].pack_id
        pack_a_size = next(i.size for i in repository.store_list("packs") if i.name == bin_to_hex(pack_a))
        x_size = repository.chunks[x_id].obj_size  # X's copy in pack A becomes a superseded gap
        y_size = repository.chunks[y_id].obj_size

        # pack B: a second copy of X only, in its own pack (as a concurrent writer would have produced).
        repository.put(x_id, repo_objs.format(x_id, {}, x, ro_type=ROBJ_FILE_STREAM))
        repository.flush()
        pack_b = repository.chunks[x_id].pack_id
        assert pack_b != pack_a
        # after the (simulated) fragment merge, the index points X at pack B; pack A's X bytes are now
        # a superseded, unindexed span. put() already repointed the index to pack B, so nothing to do.

        # mark usage: W and X used, Y unused. pack A is now mixed (W used, X superseded gap, Y unused).
        used = {w_id, x_id}
        for cid in (w_id, x_id, y_id):
            entry = repository.chunks[cid]
            flags = ChunkIndex.F_USED if cid in used else ChunkIndex.F_NONE
            repository.chunks[cid] = entry._replace(flags=flags)

        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=10)
        gc.chunks = repository.chunks
        gc.compact_packs()

        # W still readable; X still readable from pack B; Y (the unused indexed object) dropped.
        assert repo_objs.parse(w_id, repository.get(w_id), ro_type=ROBJ_FILE_STREAM)[1] == w
        assert repo_objs.parse(x_id, repository.get(x_id), ro_type=ROBJ_FILE_STREAM)[1] == x
        assert repository.get(y_id, raise_missing=False) is None
        # pack A rewritten, shrunk by Y's bytes (unused indexed) plus X's superseded gap: only W remains.
        assert bin_to_hex(pack_a) not in [info.name for info in repository.store_list("packs")]
        new_pack = repository.chunks[w_id].pack_id
        new_size = next(i.size for i in repository.store_list("packs") if i.name == bin_to_hex(new_pack))
        assert new_size == pack_a_size - y_size - x_size


@pytest.mark.parametrize("untrusted", ("missing", "corrupt", "truncated"))
def test_compact_keeps_duplicate_indexed_in_untrusted_pack(tmp_path, untrusted):
    # X is indexed in pack B, pack A holds another copy of X in a gap. With pack B missing from the
    # store, recorded corrupt or truncated before the end of X, the copy in pack A may be the only
    # readable one: rewriting pack A (for its unused Y) keeps it (#10474).
    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        manifest = gc_manifest(repository)
        repo_objs = manifest.repo_objs
        w, x, y = b"WWWW", b"XXXX", os.urandom(1000)
        w_id, x_id, y_id = (repo_objs.id_hash(data) for data in (w, x, y))
        repository._pack_writer.max_count = 4  # one flush() -> one pack
        for cid, data in [(w_id, w), (x_id, x), (y_id, y)]:
            repository.put(cid, repo_objs.format(cid, {}, data, ro_type=ROBJ_FILE_STREAM))
        repository.flush()
        pack_a = repository.chunks[w_id].pack_id
        pack_a_size = next(i.size for i in repository.store_list("packs") if i.name == bin_to_hex(pack_a))
        y_size = repository.chunks[y_id].obj_size
        repository.put(x_id, repo_objs.format(x_id, {}, x, ro_type=ROBJ_FILE_STREAM))
        repository.flush()
        pack_b = repository.chunks[x_id].pack_id
        assert pack_b != pack_a
        key_b = "packs/" + bin_to_hex(pack_b)
        if untrusted == "missing":
            repository.store_delete(key_b)
        elif untrusted == "corrupt":
            record_corrupt(repository, pack_b)
        else:
            repository.store_store(key_b, repository.store_load(key_b)[:-1])
        for cid in (w_id, x_id, y_id):
            flags = ChunkIndex.F_NONE if cid == y_id else ChunkIndex.F_USED
            repository.chunks[cid] = repository.chunks[cid]._replace(flags=flags)

        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=10)
        gc.chunks = repository.chunks
        gc.compact_packs()

        # the packs other than pack B: only the pack that replaced pack A.
        packs = {i.name: i.size for i in repository.store_list("packs") if i.name != bin_to_hex(pack_b)}
        ((new_pack_hex, new_size),) = packs.items()
        assert new_pack_hex != bin_to_hex(pack_a)  # pack A was rewritten
        assert new_size == pack_a_size - y_size  # only the unused Y was dropped
        reader = PackReader(store=repository.store, pack_id=hex_to_bin(new_pack_hex))
        assert x_id in [chunk_id for chunk_id, _, _ in reader.iter_headers()]  # the gap copy of X is kept


def put_pack(repository, repo_objs, datas):
    """Store datas as repo objects in one new pack, return (chunk ids, pack id)."""
    ids = [repo_objs.id_hash(data) for data in datas]
    repository._pack_writer.max_count = len(datas)  # one flush() -> one pack
    for cid, data in zip(ids, datas):
        repository.put(cid, repo_objs.format(cid, {}, data, ro_type=ROBJ_FILE_STREAM))
    repository.flush()
    return ids, repository.chunks[ids[0]].pack_id


def pack_sizes(repository):
    return {hex_to_bin(info.name): info.size for info in repository.store_list("packs")}


def mark_used(repository, ids):
    for cid, entry in repository.chunks.iteritems():
        flags = ChunkIndex.F_USED if cid in ids else ChunkIndex.F_NONE
        repository.chunks[cid] = entry._replace(flags=flags)


def test_compact_drops_pack_of_superseded_duplicates(tmp_path, caplog):
    # A crashed borg create left pack A, the re-run stored its chunks again in pack B (#10471).
    # Pack A holds only superseded duplicates: compact deletes it.
    caplog.set_level(logging.INFO)
    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        manifest = gc_manifest(repository)
        repo_objs = manifest.repo_objs
        datas = [os.urandom(1000), os.urandom(1000)]
        _, pack_a = put_pack(repository, repo_objs, datas)
        ids, pack_b = put_pack(repository, repo_objs, datas + [b"new"])
        mark_used(repository, set(ids))

        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=10)
        gc.chunks = repository.chunks
        gc.compact_packs()

        assert "Deleting 0 unused objects and 2 superseded duplicates" in caplog.text
        assert pack_sizes(repository).keys() == {pack_b}
        for cid, data in zip(ids, datas + [b"new"]):
            assert repo_objs.parse(cid, repository.get(cid), ro_type=ROBJ_FILE_STREAM)[1] == data
        assert "not covered by the index" not in caplog.text


@pytest.mark.parametrize("threshold, rewritten", ((10, True), (90, False)))
def test_compact_rewrites_pack_for_superseded_duplicates(tmp_path, threshold, rewritten):
    # Pack A holds the used W and superseded duplicates of X and Y, indexed in pack B. Their bytes
    # count toward --threshold.
    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        manifest = gc_manifest(repository)
        repo_objs = manifest.repo_objs
        w, x, y = os.urandom(1000), os.urandom(1000), os.urandom(1000)
        (w_id, x_id, y_id), _ = put_pack(repository, repo_objs, [w, x, y])
        w_size = repository.chunks[w_id].obj_size
        put_pack(repository, repo_objs, [x, y])
        mark_used(repository, {w_id, x_id, y_id})
        sizes_before = pack_sizes(repository)

        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=threshold)
        gc.chunks = repository.chunks
        gc.compact_packs()

        new_pack = repository.chunks[w_id].pack_id
        if rewritten:
            assert pack_sizes(repository)[new_pack] == w_size  # only W was copied into the new pack
        else:
            assert pack_sizes(repository) == sizes_before
        for cid, data in [(w_id, w), (x_id, x), (y_id, y)]:
            assert repo_objs.parse(cid, repository.get(cid), ro_type=ROBJ_FILE_STREAM)[1] == data


def test_compact_dry_run_counts_superseded_duplicates(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        manifest = gc_manifest(repository)
        repo_objs = manifest.repo_objs
        datas = [os.urandom(1000), os.urandom(1000)]
        _, pack_a = put_pack(repository, repo_objs, datas)
        ids, _ = put_pack(repository, repo_objs, datas + [b"new"])
        mark_used(repository, set(ids))
        sizes_before = pack_sizes(repository)

        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=10, dry_run=True)
        gc.chunks = repository.chunks
        gc.compact_packs()

        assert f"Would free {format_file_size(sizes_before[pack_a])} by dropping 1 packs" in caplog.text
        assert pack_sizes(repository) == sizes_before


def test_compact_keeps_pack_of_duplicates_indexed_in_missing_pack(tmp_path):
    # Pack A holds only copies of chunks indexed in pack B, which is missing from the store: these
    # copies are not superseded duplicates, compact keeps pack A (#10474).
    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        manifest = gc_manifest(repository)
        repo_objs = manifest.repo_objs
        datas = [os.urandom(1000), os.urandom(1000)]
        _, pack_a = put_pack(repository, repo_objs, datas)
        ids, pack_b = put_pack(repository, repo_objs, datas + [b"new"])
        repository.store_delete("packs/" + bin_to_hex(pack_b))
        mark_used(repository, set(ids))

        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=10)
        gc.chunks = repository.chunks
        gc.compact_packs()

        assert pack_a in pack_sizes(repository)


def test_compact_keeps_duplicates_indexed_in_truncated_pack(tmp_path):
    # Pack A holds only copies of X and Y, which are indexed in pack B. Pack B is truncated before X:
    # compact keeps pack A.
    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        manifest = gc_manifest(repository)
        repo_objs = manifest.repo_objs
        datas = [os.urandom(1000), os.urandom(1000)]
        _, pack_a = put_pack(repository, repo_objs, datas)
        ids, pack_b = put_pack(repository, repo_objs, [b"new"] + datas)
        key_b = "packs/" + bin_to_hex(pack_b)
        repository.store_store(key_b, repository.store_load(key_b)[:100])
        mark_used(repository, set(ids))

        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=10)
        gc.chunks = repository.chunks
        gc.compact_packs()

        assert pack_a in pack_sizes(repository)


@pytest.mark.parametrize("case", ("overlap", "overlap_in_gap_pack", "oversized_entry"))
def test_compact_keeps_duplicates_indexed_in_inconsistent_pack(tmp_path, caplog, case):
    # Pack A holds only copies of X and Y, which are indexed in pack B. The index entries of pack B
    # overlap. Compact logs the error for pack B, keeps packs A and B and drops pack C, which holds only
    # an unused object.
    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        manifest = gc_manifest(repository)
        repo_objs = manifest.repo_objs
        datas = [os.urandom(1000), os.urandom(1000)]
        _, pack_a = put_pack(repository, repo_objs, datas)
        (new_id, x_id, y_id), pack_b = put_pack(repository, repo_objs, [b"new"] + datas)
        put_pack(repository, repo_objs, [os.urandom(1000)])
        chunks = repository.chunks
        if case == "overlap":  # Y at the offset of X: the entries of pack B still sum to its file size
            chunks[y_id] = chunks[y_id]._replace(obj_offset=chunks[x_id].obj_offset)
        elif case == "overlap_in_gap_pack":
            del chunks[new_id]
            chunks[y_id] = chunks[y_id]._replace(obj_offset=chunks[x_id].obj_offset + 1)
        else:  # the first entry covers the whole pack: the entries of pack B sum to more than its file size
            chunks[new_id] = chunks[new_id]._replace(obj_size=pack_sizes(repository)[pack_b])
        mark_used(repository, {new_id, x_id, y_id})

        get_reset_ec()
        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=10)
        gc.chunks = repository.chunks
        gc.compact_packs()

        assert get_reset_ec() == EXIT_ERROR
        assert f"pack {bin_to_hex(pack_b)}: overlapping objects" in caplog.text
        assert pack_sizes(repository).keys() == {pack_a, pack_b}


@pytest.mark.parametrize("count, size", ((20, 100), (3, 100000)))
def test_compact_gap_walk_store_requests(tmp_path, monkeypatch, count, size):
    # Pack A has no index entries, so it is one gap. Objects smaller than GAP_READ_SIZE share a store
    # request. After an object larger than that, the walk reads META_READ_SIZE bytes.
    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        manifest = gc_manifest(repository)
        repo_objs = manifest.repo_objs
        datas = [os.urandom(size) for _ in range(count)]
        _, pack_a = put_pack(repository, repo_objs, datas)
        ids, pack_b = put_pack(repository, repo_objs, datas + [b"new"])
        assert pack_b != pack_a
        mark_used(repository, set(ids))
        pack_a_size = pack_sizes(repository)[pack_a]

        read_sizes = []  # the size of each read of pack A
        store_load = repository.store.load

        def load(name, **kw):
            if name == "packs/" + bin_to_hex(pack_a):
                read_sizes.append(kw["size"])
            return store_load(name, **kw)

        monkeypatch.setattr(repository.store, "load", load)
        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=10, dry_run=True)
        gc.chunks = repository.chunks
        gc.compact_packs()

        if size < GAP_READ_SIZE:
            assert pack_a_size < GAP_READ_SIZE
            assert read_sizes == [pack_a_size]
        else:
            assert read_sizes == [GAP_READ_SIZE] + [META_READ_SIZE] * (count - 1)


@pytest.mark.parametrize("ctrl_c", (False, True))
def test_compact_gap_walk_refreshes_lock_and_stops_on_ctrl_c(tmp_path, monkeypatch, ctrl_c):
    # Packs A1 and A2 hold only superseded duplicates. The lock is refreshed before each pack is walked.
    # Ctrl-C during the walk of the first pack stops the walk, and compact changes nothing.
    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        manifest = gc_manifest(repository)
        repo_objs = manifest.repo_objs
        datas = [os.urandom(1000), os.urandom(1000)]
        put_pack(repository, repo_objs, datas[:1])
        put_pack(repository, repo_objs, datas[1:])
        ids, pack_b = put_pack(repository, repo_objs, datas + [b"new"])
        mark_used(repository, set(ids))
        sizes_before = pack_sizes(repository)

        events = []
        lock_refresh, gap_ranges = repository._lock_refresh, compact_cmd.superseded_gap_ranges

        def walk(*args, **kw):
            events.append("walk")
            sig_int._sig_int_triggered = ctrl_c
            return gap_ranges(*args, **kw)

        monkeypatch.setattr(repository, "_lock_refresh", lambda: events.append("refresh") or lock_refresh())
        monkeypatch.setattr(compact_cmd, "superseded_gap_ranges", walk)
        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=10)
        gc.chunks = repository.chunks
        try:
            gc.compact_packs()
        finally:
            sig_int._sig_int_triggered = False  # reset the global flag for the following tests

        walks = [i for i, event in enumerate(events) if event == "walk"]
        if ctrl_c:
            assert len(walks) == 1
            assert gc.store_changed is False
            assert pack_sizes(repository) == sizes_before
        else:
            first, second = walks
            assert "refresh" in events[first + 1 : second]  # the walk itself does not refresh the lock
            assert pack_sizes(repository).keys() == {pack_b}


@pytest.mark.parametrize("pack_b_fate", ("dropped", "rewritten"))
def test_compact_drops_duplicate_of_unused_chunk(tmp_path, caplog, pack_b_fate):
    # Pack A holds the used W and a copy of X. X is unused and indexed in pack B, which compact drops
    # (it holds nothing else) or rewrites (it also holds the used V). Compact removes X from pack B and
    # rewrites pack A without its copy of X, as logged.
    caplog.set_level(logging.INFO)
    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        manifest = gc_manifest(repository)
        repo_objs = manifest.repo_objs
        w, x, v = os.urandom(1000), os.urandom(1000), os.urandom(1000)
        (w_id, x_id), pack_a = put_pack(repository, repo_objs, [w, x])
        used = {w_id}
        if pack_b_fate == "dropped":
            put_pack(repository, repo_objs, [x])
        else:
            (_, v_id), _ = put_pack(repository, repo_objs, [x, v])
            used.add(v_id)
        kept = sum(repository.chunks[cid].obj_size for cid in used)
        mark_used(repository, used)
        freed = sum(pack_sizes(repository).values()) - kept

        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=10)
        gc.chunks = repository.chunks
        size_before, size_after = gc.compact_packs()

        assert (
            f"Deleting 1 unused objects and 1 superseded duplicates, freeing {format_file_size(freed)}" in caplog.text
        )
        assert size_before - size_after == freed
        assert x_id not in gc.chunks
        assert pack_sizes(repository) == {gc.chunks[cid].pack_id: gc.chunks[cid].obj_size for cid in used}


def test_compact_nothing_to_do_message(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        manifest = gc_manifest(repository)
        ids, _ = put_pack(repository, manifest.repo_objs, [os.urandom(1000)])
        mark_used(repository, set(ids))

        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=10)
        gc.chunks = repository.chunks
        gc.compact_packs()

        assert "Deleting 0 unused objects and 0 superseded duplicates, freeing 0 B..." in caplog.text
        assert gc.store_changed is False


def test_compact_merges_tiny_pack_not_rewritten_for_superseded_duplicates(tmp_path, monkeypatch):
    # The tiny pack A holds the used W and a superseded duplicate of X, which reaches --threshold. The
    # space to reclaim in all packs is below the all-packs gate, so pack A is not rewritten. It is
    # merged with the other tiny packs.
    monkeypatch.setenv("BORG_PACK_MAX_SIZE", "4000")
    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        manifest = gc_manifest(repository)
        repo_objs = manifest.repo_objs
        w, x = b"W", os.urandom(200)
        (w_id, x_id), pack_a = put_pack(repository, repo_objs, [w, x])
        put_pack(repository, repo_objs, [x])
        objects = {w_id: w, x_id: x}
        while sum(pack_sizes(repository).values()) < repository.pack_max_size:
            data = os.urandom(50)
            (cid,), _ = put_pack(repository, repo_objs, [data])
            objects[cid] = data
        mark_used(repository, set(objects))
        packs_before = pack_sizes(repository).keys()

        merged = []  # the pack id sets passed to merge_packs
        merge_packs = repository.merge_packs
        monkeypatch.setattr(
            repository, "merge_packs", lambda ids, **kw: merged.append(set(ids)) or merge_packs(ids, **kw)
        )
        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=50)
        gc.chunks = repository.chunks
        gc.compact_packs()

        assert merged == [set(packs_before)]  # all packs are merge candidates, pack A included
        for cid, data in objects.items():
            assert repo_objs.parse(cid, repository.get(cid), ro_type=ROBJ_FILE_STREAM)[1] == data


def test_compact_keeps_orphan_pack(tmp_path):
    # A pack with no index entries at all (a backup that crashed after writing the pack but before
    # writing its index) is left alone: its objects hold no reclaimable indexed waste and may be live
    # data, so dropping them is "borg check --repair"'s call, not compact's (#9868).
    from ...archiver.compact_cmd import ArchiveGarbageCollector

    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        repository._pack_writer.max_count = 4
        repository.put(H(0), fchunk(b"KEEP", chunk_id=H(0)))
        repository.flush()
        live_pack = repository.chunks[H(0)].pack_id
        repository.chunks[H(0)] = repository.chunks[H(0)]._replace(flags=ChunkIndex.F_USED)

        # write an extra pack directly to the store, with NO chunk-index entry for it.
        orphan_key = "packs/" + "ab" * 32
        repository.store_store(orphan_key, b"orphan pack bytes")
        assert "ab" * 32 in [info.name for info in repository.store_list("packs")]

        gc = ArchiveGarbageCollector(repository, gc_manifest(repository), stats=False, threshold=10)
        gc.chunks = repository.chunks
        gc.compact_packs()

        pack_names = [info.name for info in repository.store_list("packs")]
        assert "ab" * 32 in pack_names  # orphan pack kept for check --repair
        assert bin_to_hex(live_pack) in pack_names  # the used pack kept
        assert pdchunk(repository.get(H(0))) == b"KEEP"


def test_compact_keeps_unindexed_waste(tmp_path):
    # A pack whose indexed objects are all used, but which also holds unindexed bytes, is left alone:
    # compact reclaims only indexed-but-unused bytes, never bytes no index entry covers. Those may be
    # live data for "borg check --repair" (#9868). Delete one object's index entry to make a big
    # unindexed span; compact must not rewrite the pack over it.
    from ...archiver.compact_cmd import ArchiveGarbageCollector

    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        repository._pack_writer.max_count = 4
        for cid, data in [(H(0), b"AAAA"), (H(1), b"BBBBBBBBBB"), (H(2), b"CCCC")]:
            repository.put(cid, fchunk(data, chunk_id=cid))
        repository.flush()
        pack = repository.chunks[H(0)].pack_id
        # every remaining indexed object is used ...
        for i in (0, 2):
            repository.chunks[H(i)] = repository.chunks[H(i)]._replace(flags=ChunkIndex.F_USED)
        # ... but H(1)'s big object becomes an unindexed superseded span (well over threshold if counted).
        del repository.chunks[H(1)]

        gc = ArchiveGarbageCollector(repository, gc_manifest(repository), stats=False, threshold=10)
        gc.chunks = repository.chunks
        gc.compact_packs()

        assert repository.chunks[H(0)].pack_id == pack  # not rewritten: unindexed bytes are not reclaimed
        assert bin_to_hex(pack) in [info.name for info in repository.store_list("packs")]
        assert pdchunk(repository.get(H(0))) == b"AAAA"
        assert pdchunk(repository.get(H(2))) == b"CCCC"


def test_compact_reclaims_indexed_waste_only(tmp_path, caplog):
    # compact reclaims a pack's indexed-but-unused bytes, but leaves alone a pack whose only waste is
    # unindexed (bytes no index entry covers): those may be live data "borg check --repair" can
    # recover (#9868). It logs what a full "borg check --repair" does about them (#10429).
    from ...archiver.compact_cmd import ArchiveGarbageCollector

    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        repository._pack_writer.max_count = 4
        # indexed-waste pack: one used, one unused object -> reclaimable waste, every byte still indexed.
        for cid, data in [(H(0), b"KEEP"), (H(1), b"DROPME")]:
            repository.put(cid, fchunk(data, chunk_id=cid))
        repository.flush()
        waste_pack = repository.chunks[H(0)].pack_id
        repository.chunks[H(0)] = repository.chunks[H(0)]._replace(flags=ChunkIndex.F_USED)
        repository.chunks[H(1)] = repository.chunks[H(1)]._replace(flags=ChunkIndex.F_NONE)  # unused waste

        # unindexed-waste pack: one used object plus unindexed bytes (H(3)'s entry dropped from the index).
        for cid, data in [(H(2), b"LIVE"), (H(3), b"UNINDEXED")]:
            repository.put(cid, fchunk(data, chunk_id=cid))
        repository.flush()
        unindexed_pack = repository.chunks[H(2)].pack_id
        repository.chunks[H(2)] = repository.chunks[H(2)]._replace(flags=ChunkIndex.F_USED)
        del repository.chunks[H(3)]  # its bytes remain in unindexed_pack as unindexed data

        gc = ArchiveGarbageCollector(repository, gc_manifest(repository), stats=False, threshold=10)
        gc.chunks = repository.chunks
        with caplog.at_level(logging.INFO):
            gc.compact_packs()

        assert "in pack files is not covered by the index" in caplog.text
        assert '"borg check --repair" (without --repository-only) indexes the objects' in caplog.text
        pack_names = [info.name for info in repository.store_list("packs")]
        # indexed waste -> compacted, kept object still readable
        assert bin_to_hex(waste_pack) not in pack_names
        assert pdchunk(repository.get(H(0))) == b"KEEP"
        # only unindexed waste -> left untouched for check --repair
        assert bin_to_hex(unindexed_pack) in pack_names
        assert pdchunk(repository.get(H(2))) == b"LIVE"


def test_compact_keeps_undelete_data_when_chunks_missing(archivers, request):
    # On a damaged repo, compact preserves soft-deleted archives whole (metadata and data), so
    # "borg undelete" can still recover them until "borg check --repair" has run (#9868).
    archiver = request.getfixturevalue(archivers)

    cmd(archiver, "repo-create", RK_ENCRYPTION)
    # two archives with distinct content, so the soft-deleted one has its own chunks to preserve.
    create_regular_file(archiver.input_path, "kept_dir/kept_file", contents=b"K" * (1024 * 80))
    create_regular_file(archiver.input_path, "gone_dir/gone_file", contents=b"G" * (1024 * 80))
    cmd(archiver, "create", "kept", "input/kept_dir")
    cmd(archiver, "create", "gone", "input/gone_dir")
    cmd(archiver, "delete", "gone")  # soft-delete: finalized only once compact nukes it

    # damage the repo: drop a content chunk index entry of the live "kept" archive, so compact
    # sees a missing object and treats the repo as damaged.
    repository = open_repository(archiver)
    with repository:
        manifest = Manifest.load(repository)
        kept = Archive(manifest, manifest.archives.get_one(["kept"]).id)
        victim = next(id for item in kept.iter_items() if "chunks" in item for id, _ in item.chunks)
        del repository.chunks[victim]
        write_chunkindex_to_repo(repository, repository.chunks, incremental=False, force_write=True, delete_other=True)

    output = cmd(archiver, "compact", "-v", exit_code=EXIT_ERROR)
    assert "missing objects" in output  # the repo is seen as damaged ...
    assert "Cleaning archives directory" not in output  # ... so soft-deleted archives are not nuked

    cmd(archiver, "undelete", "gone")  # recover the soft-deleted archive
    with changedir("output"):
        cmd(archiver, "extract", "gone")
    with open("output/input/gone_dir/gone_file", "rb") as fd:
        assert fd.read() == b"G" * (1024 * 80)  # its data survived compaction


def test_compact_soft_deleted_archive_metadata_missing(archivers, request):
    # On a damaged repo, compact skips a soft-deleted archive whose metadata object is gone and
    # goes on compacting (#10435).
    archiver = request.getfixturevalue(archivers)

    cmd(archiver, "repo-create", RK_ENCRYPTION)
    create_regular_file(archiver.input_path, "kept_dir/kept_file", contents=b"K" * (1024 * 80))
    create_regular_file(archiver.input_path, "gone_dir/gone_file", contents=b"G" * (1024 * 80))
    cmd(archiver, "create", "kept", "input/kept_dir")
    cmd(archiver, "create", "gone", "input/gone_dir")
    cmd(archiver, "delete", "gone")  # soft-delete

    repository = open_repository(archiver)
    with repository:
        manifest = Manifest.load(repository)
        kept = Archive(manifest, manifest.archives.get_one(["kept"]).id)
        victim = next(id for item in kept.iter_items() if "chunks" in item for id, _ in item.chunks)
        gone_id = manifest.archives.get_one(["gone"], deleted=True).id
    # damage the repo: a content chunk of the live "kept" archive (so compact sees missing objects and
    # preserves the soft-deleted archives) and the metadata object of the soft-deleted "gone" archive.
    cmd(archiver, "debug", "delete-obj", bin_to_hex(victim))
    cmd(archiver, "debug", "delete-obj", bin_to_hex(gone_id))

    output = cmd(archiver, "compact", "-v", exit_code=EXIT_ERROR)
    assert "missing objects" in output
    assert f"Soft-deleted archive archive-does-not-exist {bin_to_hex(gone_id)} cannot be fully preserved" in output
    assert f"Archive {bin_to_hex(gone_id)} does not exist" in output  # the error shows the id as hex
    assert "Finished compaction" in output


def test_compact_keeps_corrupt_pack(archivers, request):
    # compact keeps a pack "borg check" recorded corrupt unchanged and warns (#10410).
    archiver = request.getfixturevalue(archivers)

    cmd(archiver, "repo-create", RK_ENCRYPTION)
    keep = os.urandom(200_000)
    create_regular_file(archiver.input_path, "s3/keep", contents=keep)
    create_regular_file(archiver.input_path, "s3/drop", contents=os.urandom(30_000))
    create_regular_file(archiver.input_path, "s3k/keep", contents=keep)
    cmd(archiver, "create", "a", "input/s3")
    cmd(archiver, "create", "b", "input/s3k")  # dedups against a
    cmd(archiver, "delete", "-a", "a")  # the s3/drop chunk is unused now
    repository = open_repository(archiver)
    with repository:
        manifest = Manifest.load(repository)
        b = Archive(manifest, manifest.archives.get_one(["b"]).id)
        keep_id = next(id for item in b.iter_items() if "chunks" in item for id, _ in item.chunks)
        pack_key = "packs/" + bin_to_hex(repository.chunks[keep_id].pack_id)
        corrupt_chunk_on_disk(repository, keep_id)
        pack_before = repository.store_load(pack_key)
    cmd(archiver, "check", exit_code=1)

    output = cmd(archiver, "compact", "-v", "--threshold", "0", exit_code=EXIT_WARNING)
    assert '1 pack(s) recorded corrupt by "borg check" are not rewritten or merged.' in output
    assert 'Run "borg check --repair" to salvage them.' in output
    repository = open_repository(archiver)
    with repository:
        assert repository.store_load(pack_key) == pack_before
    cmd(archiver, "check", exit_code=1)

    # the repair salvages the pack, dropping the corrupt chunk: compact reports it missing and no corrupt pack.
    cmd(archiver, "check", "--repair", exit_code=EXIT_SUCCESS)
    output = cmd(archiver, "compact", "-v", "--threshold", "0", exit_code=EXIT_ERROR)
    assert "missing objects" in output
    assert "recorded corrupt" not in output


def test_compact_keeps_stale_index_entries(tmp_path):
    # A stale index entry references a pack file absent from the store. compact keeps and reports it; a
    # used stale entry means data is missing (#9850).
    from ...archiver.compact_cmd import ArchiveGarbageCollector

    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        repository._pack_writer.max_count = 4
        repository.put(H(0), fchunk(b"GONE", chunk_id=H(0)))
        repository.flush()
        gone_pack = repository.chunks[H(0)].pack_id
        repository.chunks[H(0)] = repository.chunks[H(0)]._replace(flags=ChunkIndex.F_USED)
        repository.store_delete("packs/" + bin_to_hex(gone_pack))  # delete the pack file the index still references

        gc = ArchiveGarbageCollector(repository, gc_manifest(repository), stats=False, threshold=10)
        gc.chunks = repository.chunks
        gc.compact_packs()

        assert H(0) in repository.chunks  # stale entry kept for check --repair, not dropped


def test_compact_skips_oversized_index_entry(tmp_path):
    # An index entry claiming more bytes than its pack file holds means index corruption: compact must
    # leave the pack untouched rather than rewrite it from a bad size (#9868).
    from ...archiver.compact_cmd import ArchiveGarbageCollector

    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        repository._pack_writer.max_count = 4
        repository.put(H(0), fchunk(b"DATA", chunk_id=H(0)))
        repository.flush()
        pack = repository.chunks[H(0)].pack_id
        entry = repository.chunks[H(0)]
        repository.chunks[H(0)] = entry._replace(flags=ChunkIndex.F_USED, obj_size=entry.obj_size + 10000)

        gc = ArchiveGarbageCollector(repository, gc_manifest(repository), stats=False, threshold=10)
        gc.chunks = repository.chunks
        gc.compact_packs()

        assert bin_to_hex(pack) in [info.name for info in repository.store_list("packs")]  # left untouched
        assert pdchunk(repository.get(H(0))) == b"DATA"


def test_compact_packs_merges_tiny_packs(tmp_path, monkeypatch):
    # Incremental backups leave many tiny, fully-used packs behind (issue #9816): the current
    # unused-bytes policy never touches them, so they pile up. Once their combined size reaches a
    # full pack, compact merges them into fewer, larger packs while keeping every object readable.
    # BORG_PACK_MAX_SIZE is set small here so a handful of tiny packs already cross that threshold.
    monkeypatch.setenv("BORG_PACK_MAX_SIZE", "300")

    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        num = 10
        for i in range(num):
            repository.put(H(i), fchunk(f"DATA{i}".encode(), chunk_id=H(i)))
            repository.flush()  # flush after each put -> one object per pack -> many tiny packs

        # mark every object used, so no pack qualifies for drop/rewrite; they only qualify for merging
        for i in range(num):
            entry = repository.chunks[H(i)]
            repository.chunks[H(i)] = entry._replace(flags=ChunkIndex.F_USED)

        packs_before = {info.name for info in repository.store_list("packs")}
        assert len(packs_before) == num  # one tiny pack per object
        total_bytes = sum(repository.store.info("packs/" + name).size for name in packs_before)
        assert total_bytes >= repository.pack_max_size  # combined size crosses the merge threshold

        gc = ArchiveGarbageCollector(repository, gc_manifest(repository), stats=False, threshold=10)
        gc.chunks = repository.chunks
        gc.compact_packs()
        assert gc.store_changed is True  # the merge changed the store

        # the tiny packs collapse into fewer, larger packs (each up to pack_max_size)
        packs_after = {info.name for info in repository.store_list("packs")}
        assert len(packs_after) < len(packs_before)
        assert packs_after - packs_before  # at least one genuinely new merged pack
        # every object still reads back correctly from wherever it now lives
        for i in range(num):
            assert pdchunk(repository.get(H(i))) == f"DATA{i}".encode()
        # the (rebuilt) chunk index only references packs that still exist
        for id, entry in repository.chunks.iteritems():
            assert bin_to_hex(entry.pack_id) in packs_after

        # a merged full-size pack is no longer tiny (the tiny limit is pack_max_size // 2 here), so a
        # second compact finds nothing to merge and leaves the store unchanged.
        gc2 = ArchiveGarbageCollector(repository, gc_manifest(repository), stats=False, threshold=10)
        gc2.chunks = repository.chunks
        gc2.compact_packs()
        assert gc2.store_changed is False
        assert {info.name for info in repository.store_list("packs")} == packs_after


def test_compact_packs_below_merge_size_gate_leaves_tiny_packs(tmp_path, monkeypatch):
    # Guards against the count-based trigger this replaced (#9816 review feedback): merging must not
    # fire just because several tiny packs exist, only once their combined size could produce a full
    # pack. Otherwise a small repack would invalidate the chunk index for every client for no lasting
    # reduction in tiny-pack count (Thomas's "10 packs of 1 kB merge into a still-tiny 10 kB pack"
    # scenario).
    monkeypatch.setenv("BORG_PACK_MAX_SIZE", "100000")  # far above what these tiny packs total

    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        for i in range(3):
            repository.put(H(i), fchunk(f"DATA{i}".encode(), chunk_id=H(i)))
            repository.flush()
        for i in range(3):
            entry = repository.chunks[H(i)]
            repository.chunks[H(i)] = entry._replace(flags=ChunkIndex.F_USED)

        packs_before = {info.name for info in repository.store_list("packs")}
        assert len(packs_before) == 3

        gc = ArchiveGarbageCollector(repository, gc_manifest(repository), stats=False, threshold=10)
        gc.chunks = repository.chunks
        gc.compact_packs()
        assert gc.store_changed is False  # combined tiny bytes stay far below one full pack: leave them alone

        assert {info.name for info in repository.store_list("packs")} == packs_before


def test_compact_packs_below_all_packs_gate_changes_nothing(tmp_path):
    # A tiny unused pack alongside a large used one: reclaiming it would free far less than the
    # all-packs threshold (threshold/5, i.e. 2% at the default). Any compaction forces a full
    # chunk-index rewrite that invalidates every client's cached index (#9817), so below the gate
    # compact must leave the repo untouched rather than pay that cost for so little.

    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        # one big, fully-used pack (well above MIN_PACK_SIZE, so it is not a merge candidate) ...
        repository.put(H(0), fchunk(b"U" * 2_000_000, chunk_id=H(0)))
        repository.flush()
        # ... and one tiny pack we would otherwise drop entirely (all its bytes unused)
        repository.put(H(1), fchunk(b"x", chunk_id=H(1)))
        repository.flush()

        repository.chunks[H(0)] = repository.chunks[H(0)]._replace(flags=ChunkIndex.F_USED)
        repository.chunks[H(1)] = repository.chunks[H(1)]._replace(flags=ChunkIndex.F_NONE)

        packs_before = {info.name for info in repository.store_list("packs")}
        assert len(packs_before) == 2

        gc = ArchiveGarbageCollector(repository, gc_manifest(repository), stats=False, threshold=10)
        gc.chunks = repository.chunks
        gc.compact_packs()
        assert gc.store_changed is False  # below the all-packs gate: nothing was touched

        # both packs (including the fully-unused tiny one) still exist, and both objects read back
        assert {info.name for info in repository.store_list("packs")} == packs_before
        assert pdchunk(repository.get(H(0))) == b"U" * 2_000_000
        assert pdchunk(repository.get(H(1))) == b"x"


def record_corrupt(repository, pack_id):
    """Record pack_id as corrupt in PackTracker."""
    tracker = PackTracker.load(repository)
    tracker.record(pack_id, False)
    tracker.save()


@pytest.mark.parametrize("dry_run", (False, True))
def test_compact_packs_does_not_rewrite_corrupt_pack(tmp_path, caplog, dry_run):
    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        manifest = gc_manifest(repository)
        repository._pack_writer.max_count = 4
        for i in range(3):
            repository.put(H(i), fchunk(f"DATA{i}".encode(), chunk_id=H(i)))
        repository.flush()
        pack_id = repository.chunks[H(0)].pack_id
        for i in range(3):  # H0 used, H1 and H2 unused
            flags = ChunkIndex.F_USED if i == 0 else ChunkIndex.F_NONE
            repository.chunks[H(i)] = repository.chunks[H(i)]._replace(flags=flags)
        record_corrupt(repository, pack_id)

        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=0, dry_run=dry_run)
        gc.chunks = repository.chunks
        with caplog.at_level(logging.WARNING):
            gc.compact_packs()

        assert '1 pack(s) recorded corrupt by "borg check" are not rewritten or merged.' in caplog.text
        assert gc.store_changed is False
        assert [info.name for info in repository.store_list("packs")] == [bin_to_hex(pack_id)]
        for i in range(3):
            assert repository.chunks[H(i)].pack_id == pack_id


def test_compact_packs_does_not_merge_corrupt_pack(tmp_path, caplog, monkeypatch):
    monkeypatch.setenv("BORG_PACK_MAX_SIZE", "300")

    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        manifest = gc_manifest(repository)
        num = 10
        for i in range(num):
            repository.put(H(i), fchunk(f"DATA{i}".encode(), chunk_id=H(i)))
            repository.flush()  # one tiny pack per object
        for i in range(num):
            repository.chunks[H(i)] = repository.chunks[H(i)]._replace(flags=ChunkIndex.F_USED)
        corrupt_pack = repository.chunks[H(0)].pack_id
        record_corrupt(repository, corrupt_pack)

        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=10)
        gc.chunks = repository.chunks
        with caplog.at_level(logging.WARNING):
            gc.compact_packs()

        assert gc.store_changed is True  # the other tiny packs were merged
        assert "recorded corrupt" in caplog.text
        assert bin_to_hex(corrupt_pack) in {info.name for info in repository.store_list("packs")}
        assert repository.chunks[H(0)].pack_id == corrupt_pack
        for i in range(1, num):
            assert repository.chunks[H(i)].pack_id != corrupt_pack


def test_compact_packs_corrupt_pack_does_not_count_toward_merge_gate(tmp_path, monkeypatch):
    # the tiny packs reach a full pack only together with the corrupt one, so nothing is merged.
    monkeypatch.setenv("BORG_PACK_MAX_SIZE", "300")

    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        manifest = gc_manifest(repository)
        num = 0
        total = 0
        while total < repository.pack_max_size:
            repository.put(H(num), fchunk(f"DATA{num}".encode(), chunk_id=H(num)))
            repository.flush()  # one tiny pack per object
            repository.chunks[H(num)] = repository.chunks[H(num)]._replace(flags=ChunkIndex.F_USED)
            total += repository.store.info("packs/" + bin_to_hex(repository.chunks[H(num)].pack_id)).size
            num += 1
        record_corrupt(repository, repository.chunks[H(num - 1)].pack_id)
        packs_before = {info.name for info in repository.store_list("packs")}

        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=10)
        gc.chunks = repository.chunks
        gc.compact_packs()

        assert gc.store_changed is False
        assert {info.name for info in repository.store_list("packs")} == packs_before


def test_compact_packs_drops_unused_corrupt_pack(tmp_path, caplog):
    # a corrupt pack whose bytes are all indexed and unused is dropped.
    location = os.fspath(tmp_path / "repo")
    with Repository(location, exclusive=True, create=True, key_loader=make_test_key) as repository:
        manifest = gc_manifest(repository)
        repository.put(H(0), fchunk(b"DATA0", chunk_id=H(0)))
        repository.flush()
        pack_id = repository.chunks[H(0)].pack_id
        repository.chunks[H(0)] = repository.chunks[H(0)]._replace(flags=ChunkIndex.F_NONE)
        record_corrupt(repository, pack_id)

        gc = ArchiveGarbageCollector(repository, manifest, stats=False, threshold=10)
        gc.chunks = repository.chunks
        with caplog.at_level(logging.WARNING):
            gc.compact_packs()

        assert "recorded corrupt" not in caplog.text
        assert gc.store_changed is True
        assert list(repository.store_list("packs")) == []
        assert H(0) not in gc.chunks


def test_compact_gc_after_index_loss(archivers, request):
    """When no chunk index exists (e.g. after an interrupted compact, #9748), compact
    rebuilds the index from the packs. The rebuilt entries must start unused (init_flags=F_NONE),
    otherwise every object looks used and this compact run frees nothing."""
    archiver = request.getfixturevalue(archivers)

    cmd(archiver, "repo-create", RK_ENCRYPTION)
    create_src_archive(archiver, "archive")
    cmd(archiver, "delete", "-a", "archive")

    # drop all chunk indexes, like an interrupted compact leaves the repo
    repository = open_repository(archiver)
    with repository:
        delete_chunkindex_from_repo(repository)

    output = cmd(archiver, "compact", "-v", "--stats", exit_code=0)
    assert "Repository size is 0 B in 0 objects." in output


def test_compact_pack_rewrite_updates_persisted_index(archivers, request, monkeypatch):
    """Regression test for issue #9850.

    When compact rewrites a mixed pack (still-used objects are copied into a new pack, the old
    pack is deleted), the persisted chunk index must point at the new pack. A stale index makes
    extract fail on the kept chunks and makes the next delete + compact crash with ObjectNotFound
    when it tries to delete the already gone old pack.
    """
    archiver = request.getfixturevalue(archivers)
    # one big pack per create run: all of archive1's chunks land in a single pack, so that pack
    # is mixed (used + unused objects) once archive1 is deleted below.
    monkeypatch.setenv("BORG_PACK_MAX_COUNT", "1000")

    contents_kept = os.urandom(1024)  # unique contents -> own chunk
    contents_dropped = os.urandom(1024)
    create_regular_file(archiver.input_path, "file_kept", contents=contents_kept)
    create_regular_file(archiver.input_path, "file_dropped", contents=contents_dropped)

    cmd(archiver, "repo-create", RK_ENCRYPTION)
    cmd(archiver, "create", "archive1", "input")
    # archive2 references only file_kept's chunk, which deduplicates against archive1's pack.
    os.remove(os.path.join(archiver.input_path, "file_dropped"))
    cmd(archiver, "create", "archive2", "input")

    cmd(archiver, "delete", "-a", "archive1")
    # threshold 0: every pack with any unused bytes is rewritten
    cmd(archiver, "compact", "-v", "--threshold", "0", exit_code=0)

    # the persisted chunk index may only reference packs that still exist
    repository = open_repository(archiver)
    with repository:
        pack_names = {info.name for info in repository.store_list("packs")}
        for id, entry in repository.chunks.iteritems():
            assert bin_to_hex(entry.pack_id) in pack_names, f"chunk {bin_to_hex(id)} points at a deleted pack"

    # the kept chunk moved into a new pack; extracting must read it from there
    with changedir("output"):
        cmd(archiver, "extract", "archive2")
        with open(os.path.join("input", "file_kept"), "rb") as fd:
            assert fd.read() == contents_kept

    # 9850: delete the remaining archive and compact again - must not crash with ObjectNotFound
    cmd(archiver, "delete", "-a", "archive2")
    output = cmd(archiver, "compact", "-v", exit_code=0)
    assert "Finished compaction" in output


def test_compact_dry_run_reports_and_changes_nothing(archivers, request):
    # --dry-run prints the would-free estimate (issue #9379) and must not touch the repository.
    archiver = request.getfixturevalue(archivers)
    cmd(archiver, "repo-create", RK_ENCRYPTION)
    create_src_archive(archiver, "archive")
    cmd(archiver, "delete", "-a", "archive")

    out = cmd(archiver, "compact", "--dry-run", "-v", exit_code=0)
    assert "Would free" in out  # the estimate is reported

    # proof nothing was removed: a real compact afterwards still finds the unused objects to delete
    out2 = cmd(archiver, "compact", "-v", exit_code=0)
    assert "Deleting 0 unused objects" not in out2


def test_compact_archive_reference_cache(archivers, request):
    """compact caches each archive's referenced objects and drops caches of archives that are gone."""
    archiver = request.getfixturevalue(archivers)

    cmd(archiver, "repo-create", RK_ENCRYPTION)
    create_src_archive(archiver, "archive1")
    create_src_archive(archiver, "archive2")

    prefix = "referenced-by-archive."

    def cached_archive_ids():
        repository = open_repository(archiver)
        with repository:
            return {info.name[len(prefix) :] for info in repository.store_list("cache") if info.name.startswith(prefix)}

    def archive_ids():
        repository = open_repository(archiver)
        with repository:
            manifest = Manifest.load(repository)
            return {bin_to_hex(info.id) for info in manifest.archives.list(sort_by=["ts"])}

    # no reference caches exist before the first compact
    assert cached_archive_ids() == set()

    # the first compact builds one reference cache per archive
    cmd(archiver, "compact", "-v", exit_code=0)
    assert cached_archive_ids() == archive_ids()

    # a second compact reuses the caches and the garbage collection stays correct (no missing objects)
    output = cmd(archiver, "compact", "-v", "--stats", exit_code=0)
    assert "missing objects" not in output
    assert cached_archive_ids() == archive_ids()

    # deleting an archive drops its reference cache on the next compact
    ids_before = archive_ids()
    cmd(archiver, "delete", "-a", "archive1", exit_code=0)
    cmd(archiver, "compact", "-v", exit_code=0)
    remaining = archive_ids()
    assert remaining < ids_before  # archive1 is gone
    assert cached_archive_ids() == remaining


def test_compact_files_cache_cleanup(archivers, request):
    """Test that files cache files for deleted archives are removed during compact."""
    archiver = request.getfixturevalue(archivers)

    # Create repository and archives
    cmd(archiver, "repo-create", RK_ENCRYPTION)
    create_src_archive(archiver, "archive1")
    create_src_archive(archiver, "archive2")
    create_src_archive(archiver, "archive3")

    # Get repository ID
    output = cmd(archiver, "repo-info")
    for line in output.splitlines():
        if "Repository ID:" in line:
            repo_id = line.split(":", 1)[1].strip()
            break
    else:
        pytest.fail("Could not find repository ID in info output")

    # Check cache directory for files cache files
    cache_dir = Path(get_cache_dir(repo_id, create=False))
    if not cache_dir.exists():
        pytest.skip("Cache directory does not exist, skipping test")

    # Get initial files cache files
    try:
        initial_cache_files = set(discover_files_cache_names(cache_dir))
    except (FileNotFoundError, PermissionError):
        pytest.skip("Could not access cache directory, skipping test")

    # Get expected cache files for remaining archives
    expected_cache_files = {files_cache_name(name) for name in ["archive1", "archive2", "archive3"]}
    assert expected_cache_files == initial_cache_files, "Unexpected cache files found"

    # Delete one archive
    cmd(archiver, "delete", "-a", "archive2")

    # Run compact
    output = cmd(archiver, "compact", "-v")
    assert "Cleaning up files cache" in output

    # Check that files cache for deleted archive is removed
    try:
        remaining_cache_files = set(discover_files_cache_names(cache_dir))
    except (FileNotFoundError, PermissionError):
        pytest.fail("Could not access cache directory after compact")

    # Get expected cache files for remaining archives
    expected_cache_files = {files_cache_name(name) for name in ["archive1", "archive3"]}
    assert expected_cache_files == remaining_cache_files, "Unexpected cache files found"


@pytest.mark.parametrize("scenario", ("rewrite", "dry_run", "slow_rebuild", "merge"))
def test_compact_builds_the_chunk_index_only_once(archivers, request, monkeypatch, scenario):
    """The chunk index is the biggest structure borg keeps in memory, so compact must build one, not
    several copies of it.

    Compact builds its own index (it needs the usage flags) and hands it to the repository, so reading
    the archives resolves pack locations through that same index instead of lazily building a second,
    identical one. Every path through compact_packs() must keep it at one build: a pack rewrite, a dry
    run (nothing is invalidated, the shared index lives until close()), a slow rebuild from the packs
    when the repo has no index fragments, and a merge of tiny packs.
    """
    archiver = request.getfixturevalue(archivers)

    cmd(archiver, "repo-create", RK_ENCRYPTION)
    if scenario == "merge":
        # many tiny, fully used packs: nothing to reclaim, but their combined size reaches a full pack,
        # so compact_packs() takes the merge path (see test_compact_packs_merges_tiny_packs).
        monkeypatch.setenv("BORG_PACK_MAX_SIZE", "100000")
        for i in range(12):
            create_regular_file(archiver.input_path, "file", contents=os.urandom(12 * 1024))
            cmd(archiver, "create", f"archive{i}", "input")
        survivor = "archive11"
    else:
        # file_a only ever belongs to archive1, file_b to both: deleting archive1 leaves file_a's chunks
        # unused next to still-used objects in the same pack, so compaction rewrites that pack.
        create_regular_file(archiver.input_path, "file_a", contents=os.urandom(1024 * 1024))
        create_regular_file(archiver.input_path, "file_b", contents=os.urandom(1024 * 1024))
        cmd(archiver, "create", "archive1", "input")
        os.remove(os.path.join(archiver.input_path, "file_a"))
        cmd(archiver, "create", "archive2", "input")
        cmd(archiver, "delete", "-a", "archive1")
        survivor = "archive2"
    if scenario == "slow_rebuild":
        # no index/* left: the only way to get an index is the slow walk over the pack headers.
        with open_repository(archiver) as repository:
            delete_chunkindex_from_repo(repository)

    builds = 0
    original_build = cache.build_chunkindex_from_repo

    def counting_build(repository, **kwargs):
        nonlocal builds
        builds += 1
        return original_build(repository, **kwargs)

    # the repository imports the function inside its .chunks property, compact_cmd at module level:
    monkeypatch.setattr(cache, "build_chunkindex_from_repo", counting_build)
    monkeypatch.setattr(compact_cmd, "build_chunkindex_from_repo", counting_build)

    dry_run = scenario == "dry_run"
    repository = open_repository(archiver)
    with repository:
        manifest = Manifest.load(repository)
        gc = ArchiveGarbageCollector(repository, manifest, stats=True, threshold=0.0, dry_run=dry_run)
        gc.garbage_collect()
        # the store must really change (or, on the dry run, really not), or the test proves nothing
        assert gc.store_changed is (not dry_run)

    assert builds == 1

    # the repository is still intact and the surviving archive still reads back
    cmd(archiver, "check")
    cmd(archiver, "list", survivor)


def test_compact_below_gate_keeps_soft_deleted_archives(archivers, request):
    # compact.rst promises that below the all-packs gate the repository is left untouched: no pack
    # is dropped or rewritten, so nothing is reclaimed - and a soft-deleted archive must stay
    # recoverable with "borg undelete" then. Nuking it would be irreversible data loss for zero gain.
    archiver = request.getfixturevalue(archivers)

    cmd(archiver, "repo-create", RK_ENCRYPTION)
    # ~8 MB in one pack, so reclaiming the ~40 kB of the deleted archive stays below the gate floor (2%).
    create_regular_file(archiver.input_path, "big_dir/blob", contents=os.urandom(8 * 1024 * 1024))
    create_regular_file(archiver.input_path, "gone_dir/gone_file", contents=b"G" * (40 * 1024))
    cmd(archiver, "create", "--compression", "none", "big", "input/big_dir")
    cmd(archiver, "create", "--compression", "none", "gone", "input/gone_dir")
    cmd(archiver, "delete", "gone")  # soft-delete

    output = cmd(archiver, "compact", "-v")
    assert "freeing 0 B" in output  # the all-packs gate let nothing through ...
    assert "Cleaning archives directory" not in output  # ... so the soft-deleted archive is kept
    assert "Would undelete: gone" in cmd(archiver, "undelete", "--dry-run", "--list", "-a", "sh:*")
    cmd(archiver, "undelete", "gone")  # and it can be recovered again

    # once compaction does act, the soft-deleted archive is gone for good, as documented.
    cmd(archiver, "delete", "gone")
    output = cmd(archiver, "compact", "--threshold", "0", "-v")
    assert "Cleaning archives directory" in output
    assert "Would undelete" not in cmd(archiver, "undelete", "--dry-run", "--list", "-a", "sh:*")


def test_compact_dry_run_reports_soft_deleted_archives(archivers, request):
    # A dry run must say what it would do, including the irreversible part: the soft-deleted
    # archives that a real run would nuke (and that "borg undelete" could recover until then).
    archiver = request.getfixturevalue(archivers)

    cmd(archiver, "repo-create", RK_ENCRYPTION)
    create_regular_file(archiver.input_path, "gone_dir/gone_file", contents=b"G" * (40 * 1024))
    cmd(archiver, "create", "--compression", "none", "gone", "input/gone_dir")
    cmd(archiver, "delete", "gone")

    output = cmd(archiver, "compact", "--dry-run", "-v", "--threshold", "0")
    assert "Would delete 1 soft-deleted archive(s)" in output
    # the dry run changed nothing, so the archive is still recoverable
    assert "Would undelete: gone" in cmd(archiver, "undelete", "--dry-run", "--list", "-a", "sh:*")
