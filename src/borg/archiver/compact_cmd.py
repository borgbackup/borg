from array import array
from collections import defaultdict
from pathlib import Path

from borgstore.store import ItemInfo, ObjectNotFound as StoreObjectNotFound

from ._common import with_repository
from ..archive import Archive
from ..cache import write_chunkindex_to_repo, build_chunkindex_from_repo, delete_chunkindex_from_repo
from ..cache import files_cache_name, discover_files_cache_names
from ..cache import get_archive_references, list_archive_reference_caches, cleanup_archive_reference_caches
from ..helpers import get_cache_dir
from ..helpers.argparsing import ArgumentParser
from ..constants import *  # NOQA
from ..hashindex import ChunkIndex
from ..helpers import set_ec, EXIT_ERROR, EXIT_WARNING, Error, sig_int, format_file_size, bin_to_hex, hex_to_bin
from ..helpers import IntegrityError, ProgressIndicatorPercent
from ..repoobj import object_validator
from ..repository import Repository, PackReader, PackTracker
from ..repository import check_pack_objects, decode_ranges, superseded_gap_ranges

from ..logger import create_logger

logger = create_logger()


class ArchiveGarbageCollector:
    def __init__(self, repository, manifest, *, stats, threshold, dry_run=False):
        self.repository = repository
        assert isinstance(repository, Repository)
        self.manifest = manifest
        self.chunks = None  # a ChunkIndex, here used for: id -> (is_used, stored_size)
        self.missing_chunks = set()  # chunk ids referenced by archives but missing from the index
        self.total_files = None  # overall number of source files written to all archives in this repo
        self.total_size = None  # overall size of source file content data written to all archives
        self.archives_count = None  # number of archives
        self.archive_series_names = None  # names of the existing archives, set by analyze_archives()
        self.stats = stats  # compute repo space usage before/after - lists all repo objects, can be slow.
        self.threshold = threshold  # rewrite a mixed pack only when its wasted-bytes fraction reaches this percent
        self.worth_reclaiming = False  # set by compact_packs(): did the all-packs gate let compaction act?
        self.dry_run = dry_run
        self.store_changed = False  # True once compact_packs() has changed the store (and its index)

    def garbage_collect(self):
        """Removes unused chunks from a repository."""
        logger.info("Starting compaction / garbage collection...")
        self.chunks = self.get_repository_chunks()
        logger.info("Computing object IDs used by archives...")
        (self.missing_chunks, self.total_files, self.total_size, self.archives_count) = self.analyze_archives()
        self.report_and_delete()
        if not self.dry_run:
            if self.store_changed:
                self.save_chunk_index()
            if sig_int:  # raise after saving, so a Ctrl-C still leaves a valid index
                raise Error("Got Ctrl-C / SIGINT.")
            self.cleanup_files_cache()
        logger.info("Finished compaction / garbage collection...")

    def get_repository_chunks(self) -> ChunkIndex:
        """return a chunks index"""
        # Entries must start as unused (F_NONE); analyze_archives() marks the used ones afterwards.
        # The index loads entries with F_NONE flags and each object's obj_size (used by --stats).
        # init_flags applies when there is no index and the entries are read from the pack headers.
        logger.info("Getting object IDs from the index...")
        chunks = build_chunkindex_from_repo(
            self.repository, write_immediately=not self.dry_run, init_flags=ChunkIndex.F_NONE
        )
        # Hand this index to the repository as well, so reading the archives below does not lazily
        # build a second, identical copy of the biggest structure borg keeps in memory (see the
        # .chunks property). The repository only reads pack locations and F_PENDING from it, never
        # the F_USED flags or sizes this index tracks for compaction and --stats. It stays shared
        # until compact_packs() invalidates the chunk index before its first store change - or, on
        # a dry run or when there is nothing to compact, until close(), which then persists only
        # what the build flagged F_NEW: nothing after reading the fragments, everything after a
        # slow rebuild from the packs (exactly what the lazy .chunks build would have done).
        self.repository.chunks = chunks
        return chunks

    def save_chunk_index(self):
        # as we may have deleted some chunks, we must write a full updated chunkindex to the repo
        # and also remove all older chunk indexes.
        # write_chunkindex_to_repo now removes all flags and size infos.
        # we need this, as we put the wrong size in there to support --stats computations.
        # clear=True empties the index in place: safe, the repository dropped its reference to it in
        # compact_packs() before the first store change, so it cannot see an empty index here.
        write_chunkindex_to_repo(
            self.repository, self.chunks, incremental=False, clear=True, force_write=True, delete_other=True
        )
        self.chunks = None  # nothing there (cleared!)

    def cleanup_files_cache(self):
        """
        Clean up files cache files for archive series names that no longer exist in the repository.

        Works from the archive names analyze_archives() collected, so this needs no repository access:
        it may run after save_chunk_index() has cleared the chunk index (it does whenever the store
        changed), and the archive set does not change in between (compaction only removes
        soft-deleted archives, which were never in it).

        Note: this only works perfectly if the files cache filename suffixes are automatically generated
        and the user does not manually control them via more than one BORG_FILES_CACHE_SUFFIX env var value.
        """
        assert self.archive_series_names is not None, "analyze_archives() must run first"
        logger.info("Cleaning up files cache...")

        cache_dir = Path(get_cache_dir(self.repository.id_str, create=False))
        if not cache_dir.exists():
            logger.debug("Cache directory does not exist, skipping files cache cleanup")
            return

        # Get all existing archive series names
        existing_series = self.archive_series_names
        logger.debug(f"Found {len(existing_series)} existing archive series.")

        # Get the set of all existing files cache file names.
        try:
            files_cache_names = set(discover_files_cache_names(cache_dir))
            logger.debug(f"Found {len(files_cache_names)} files cache files.")
        except (FileNotFoundError, PermissionError) as e:
            logger.warning(f"Could not access cache directory: {e}")
            return

        used_files_cache_names = {files_cache_name(series_name) for series_name in existing_series}
        unused_files_cache_names = files_cache_names - used_files_cache_names

        for cache_filename in unused_files_cache_names:
            cache_path = cache_dir / cache_filename
            try:
                cache_path.unlink()
            except (FileNotFoundError, PermissionError) as e:
                logger.warning(f"Could not access cache file: {e}")
        logger.info(f"Removed {len(unused_files_cache_names)} unused files cache files.")

    def _mark_object_used(self, id, size=0) -> bool:
        """Mark object <id> used in the chunks index, updating its stored size. Return False if <id>
        is not in the index."""
        entry = self.chunks.get(id)
        if entry is None:
            return False
        new_size = size if entry.size == 0 and size != 0 else entry.size
        self.chunks[id] = entry._replace(flags=entry.flags | ChunkIndex.F_USED, size=new_size)
        return True

    def _archive_object_ids(self, archive):
        """Yield every object id an archive references: its metadata object, item metadata, and the
        content chunks of its items."""
        yield archive.id
        yield from archive.metadata.item_ptrs
        yield from archive.item_ids
        for item in archive.iter_items():
            if "chunks" in item:
                for id, _ in item.chunks:
                    yield id

    def analyze_archives(self) -> tuple[set, int, int, int]:
        """Iterate over all archives, mark used chunks and add up the source files count and size.

        Each archive's referenced objects (and its file count / content size) are cached in the repo
        (see get_archive_references), so an unchanged archive is not scanned again next time.
        """
        missing_chunks: set[bytes] = set()
        archive_infos = self.manifest.archives.list(sort_by=["ts"])
        num_archives = len(archive_infos)
        # an archive's name is its series name; cleanup_files_cache() needs these later, and reading
        # every archive's metadata a second time just to get them again would be wasteful.
        self.archive_series_names = {info.name for info in archive_infos}
        cached_hex_ids = list_archive_reference_caches(self.repository)
        if not self.dry_run:
            # drop the reference caches of archives that do not exist anymore.
            valid_hex_ids = {bin_to_hex(info.id) for info in archive_infos}
            cleanup_archive_reference_caches(self.repository, cached_hex_ids - valid_hex_ids)
        pi = ProgressIndicatorPercent(
            total=num_archives, msg="Computing used chunks %3.1f%%", step=0.1, msgid="compact.analyze_archives"
        )
        total_size, total_files = 0, 0
        for i, info in enumerate(archive_infos):
            logger.info(
                f"Analyzing archive {info.name} {info.ts.astimezone()} {bin_to_hex(info.id)} ({i + 1}/{num_archives})"
            )
            references = get_archive_references(
                self.repository,
                self.manifest,
                info.id,
                cached=bin_to_hex(info.id) in cached_hex_ids,
                store=not self.dry_run,
            )
            total_files += references.file_count  # every fs object counts, not just regular files
            total_size += references.content_size  # original, uncompressed file content size
            for id, entry in references.ids.items():
                if not self._mark_object_used(id, entry.size):
                    missing_chunks.add(id)  # we do NOT have this chunk in the repository!
            pi.show(i + 1)  # report after each archive, so the last one lands on 100%
        pi.finish()
        return missing_chunks, total_files, total_size, num_archives

    def report_and_delete(self):
        if self.missing_chunks:
            logger.error(f"Repository has {len(self.missing_chunks)} missing objects!")
            for id in sorted(self.missing_chunks):
                logger.debug(f"Missing object {bin_to_hex(id)}")
            set_ec(EXIT_ERROR)
            # the repo is damaged: keep the soft-deleted archives so "borg undelete" stays possible
            # until "borg check --repair" has run.
            self.mark_soft_deleted_used()

        # collect the soft-deleted archives while the chunk index is loaded (listing them needs it),
        # but only delete them once compaction decided whether it is worth acting at all.
        soft_deleted = [] if self.missing_chunks else self.manifest.archives.list(sort_by=["ts"], deleted=True)
        repo_size_before, repo_size_after = self.compact_packs()
        self.cleanup_soft_deleted_archives(soft_deleted)

        if self.stats:
            deduplicated_size = sum(
                entry.size for id, entry in self.chunks.iteritems() if entry.flags & ChunkIndex.F_USED
            )
            count = len(self.chunks)
            logger.info(f"Overall statistics, considering all {self.archives_count} archives in this repository:")
            logger.info(
                f"Source data size was {format_file_size(self.total_size, precision=0)} "
                f"in {self.total_files} files."
            )
            logger.info(f"Deduplicated size is {format_file_size(deduplicated_size, precision=0)}.")
            dedup_factor = deduplicated_size / self.total_size if self.total_size else 1.0
            logger.info(f"Deduplication factor is {dedup_factor:.2f}.")
            logger.info(f"Repository size is {format_file_size(repo_size_after, precision=0)} " f"in {count} objects.")
            comp_factor = repo_size_after / deduplicated_size if deduplicated_size else 1.0
            logger.info(f"Compression factor is {comp_factor:.2f}.")
            if not self.dry_run:  # nothing was deleted on a dry run, so before == after
                logger.info(
                    f"Compaction saved " f"{format_file_size(repo_size_before - repo_size_after, precision=0)}."
                )

    def cleanup_soft_deleted_archives(self, archive_infos):
        """Really delete the soft-deleted archives, unless compaction is not worth its cost.

        Below the all-packs gate nothing is reclaimed from the packs, so keeping the
        soft-deleted archives recoverable with "borg undelete" costs no space - and the
        gate promises to leave the repository untouched, so it must not destroy that.
        """
        if self.missing_chunks or not self.worth_reclaiming or not archive_infos:
            return  # keep them, so "borg undelete" stays possible
        if self.dry_run:
            logger.info(
                f"Would delete {len(archive_infos)} soft-deleted archive(s), "
                'so "borg undelete" would no longer be possible.'
            )
            return
        logger.info("Cleaning archives directory from soft-deleted archives...")
        for archive_info in archive_infos:
            name, id, hex_id = archive_info.name, archive_info.id, bin_to_hex(archive_info.id)
            try:
                self.manifest.archives.nuke_by_id(id)
            except self.repository.ObjectNotFound:
                logger.warning(f"Soft-deleted archive {name} {hex_id} not found.")

    def mark_soft_deleted_used(self):
        """Flag every chunk of the soft-deleted archives F_USED, so compaction keeps them.

        Keeps each soft-deleted archive's metadata object, item metadata and file content, so
        "borg undelete" can still recover it. An archive whose metadata object is itself already
        gone is skipped with a warning.
        """
        for archive_info in self.manifest.archives.list(sort_by=["ts"], deleted=True):
            name, hex_id = archive_info.name, bin_to_hex(archive_info.id)
            try:
                archive = Archive(self.manifest, archive_info, deleted=True)
                missing = sum(not self._mark_object_used(id) for id in self._archive_object_ids(archive))
                if missing:
                    logger.warning(
                        f"Soft-deleted archive {name} {hex_id}: {missing} objects missing from the index; "
                        f'"borg undelete" may not fully recover it.'
                    )
            except (Archive.DoesNotExist, Repository.ObjectNotFound, IntegrityError) as e:
                logger.warning(f"Soft-deleted archive {name} {hex_id} cannot be fully preserved: {e}")

    def superseded_duplicates(self, gap_ranges, pack_total, validate, untrusted_pack_ids):
        """Return pack_id -> the ranges of the superseded duplicates in that pack, for the packs holding any.

        gap_ranges: pack_id -> the offset-ordered ranges of the pack's index entries, for the packs to walk.
        pack_total: pack_id -> file size in the store.
        validate, untrusted_pack_ids: passed to superseded_gap_ranges, which defines gaps and superseded
            duplicates.

        The ranges are arrays of encoded byte ranges, see decode_ranges.

        Ctrl-C stops the walk at a pack boundary.
        """
        superseded = {}
        pi = ProgressIndicatorPercent(
            total=len(gap_ranges), msg="Reading unindexed pack data %3.0f%%", msgid="compact.superseded_duplicates"
        )
        for pid, ranges in gap_ranges.items():
            if sig_int:
                break
            pi.show()
            # PackReader reads from the store, which does not refresh the repository lock.
            self.repository._lock_refresh()
            reader = PackReader(store=self.repository.store, pack_id=pid)
            drop_ranges = superseded_gap_ranges(
                reader,
                self.chunks,
                pid,
                decode_ranges(ranges),
                pack_total[pid],
                validate=validate,
                untrusted_pack_ids=untrusted_pack_ids,
            )
            if drop_ranges:
                superseded[pid] = array("Q", (offset << 32 | size for offset, size in drop_ranges))
        pi.finish()
        return superseded

    def compact_packs(self):
        """Free space one pack at a time (the store can only delete whole packs).

        analyze_archives() has flagged the used objects F_USED. A pack's reclaimable bytes are its
        indexed-but-unused bytes plus its superseded duplicates (see superseded_gap_ranges); other bytes
        no index entry covers are preserved (see below). Per pack:

        - no indexed objects used, all bytes reclaimable -> delete the pack.
        - some bytes reclaimable                         -> rewrite if the reclaimable bytes reach
                                --threshold percent: copy the used objects (and the other unindexed
                                bytes) into a new pack via compact_pack and drop the old one. Below the
                                threshold keep the pack, so we don't rewrite a large pack to reclaim
                                little.
        - no bytes reclaimable                           -> keep it, unless it is a tiny pack we
                                merge (see below).

        A tiny pack without unused indexed objects is also a merge candidate when its superseded
        duplicates make it a delete or rewrite candidate, but the all-packs gate cancels that.

        A pack in which the index lists overlapping objects or an object past the end of the pack is
        logged as an error and kept unchanged.

        A pack recorded corrupt in PackTracker is dropped if all its bytes are indexed and unused,
        otherwise kept unchanged: a pack's id is the hash of its content, so a rewritten or merged copy
        of the corrupt bytes would get a new id that passes "borg check".

        A pack can hold bytes no index entry covers (a chunk copy stored again elsewhere, or objects
        from a backup that crashed before writing its index). Except for the superseded duplicates,
        compact keeps those; recovering or dropping them is "borg check --repair"'s job. See issue #9868.

        Compacting anything rewrites the whole chunk index and invalidates every client's cached
        copy, so compact only when the reclaimable space or the combined size of tiny packs is worth
        that cost.

        Two passes bound the memory use: the first keeps per-pack byte counts and the byte range of
        each index entry as one int (see decode_ranges) to pick the packs to change, the second collects
        object ids for just those packs, not the whole index. The first pass also walks the gaps of the
        packs that have any (superseded_duplicates). The rewrites drop the superseded duplicates that
        walk found.

        A pack's size is the file size the store reports, so it also counts bytes no index entry covers.

        Returns (repo_size_before, repo_size_after), the on-disk pack size before and after this run.
        Also sets self.store_changed True if the store (and thus the chunk index) was modified.
        """
        # Pass 1: list the pack files and their sizes; these are the packs we consider.
        pack_total = {}  # pack_id -> file size in the store
        for info in self.repository.store_list("packs"):
            info = ItemInfo(*info)
            pack_total[hex_to_bin(info.name)] = info.size
        repo_size_before = sum(pack_total.values())  # on-disk pack size before compaction (for --stats)

        # sum the used bytes per pack from the index; also sum every entry's bytes (used or not) to
        # detect which packs hold unindexed bytes. collect index entries whose pack is not in the store.
        pack_used = defaultdict(int)
        pack_indexed = defaultdict(int)  # pack_id -> bytes of all its index entries, used or not
        pack_ranges = {pid: array("Q") for pid in pack_total}  # pack_id -> byte ranges of all its index entries
        stale_ids = []  # index entries referencing a pack file that is not in the store
        stale_packs = set()  # ids of the pack files that are not in the store
        stale_used = 0  # how many of those were still flagged used (lost data)
        for id, entry in self.chunks.iteritems():
            pid = entry.pack_id
            if pid not in pack_total:
                stale_ids.append(id)
                stale_packs.add(pid)
                if entry.flags & ChunkIndex.F_USED:
                    stale_used += 1
            else:
                pack_indexed[pid] += entry.obj_size
                pack_ranges[pid].append(entry.obj_offset << 32 | entry.obj_size)
                if entry.flags & ChunkIndex.F_USED:
                    pack_used[pid] += entry.obj_size

        if stale_ids:
            # stale entries reference a pack absent from the store. they are kept, borg check --repair removes them.
            n = len(stale_ids)
            logger.warning(
                f'index entries referencing a missing pack file: {n}. Run "borg check --repair" to remove them.'
            )
            if stale_used:
                logger.error(f"{stale_used} of them are still in use: repository data is missing!")
                set_ec(EXIT_ERROR)

        # packs recorded corrupt in PackTracker that are still in the store
        corrupt_packs = set(PackTracker.load(self.repository).corrupt_ids()) & pack_total.keys()

        # check the index entries of each pack against its file size.
        inconsistent_packs = set()  # ids of the packs whose index entries overlap or reach past the end of the file
        gap_ranges = {}  # pack_id -> offset-ordered byte ranges of its index entries, for the packs to walk
        for pid, total in pack_total.items():
            ranges = array("Q", sorted(pack_ranges.pop(pid)))
            try:
                check_pack_objects(bin_to_hex(pid), decode_ranges(ranges), total)
            except IntegrityError as err:
                logger.error(str(err))
                set_ec(EXIT_ERROR)
                inconsistent_packs.add(pid)
            else:
                # corrupt packs are not rewritten or merged, so their gaps are not walked.
                if total > pack_indexed[pid] and pid not in corrupt_packs:
                    gap_ranges[pid] = ranges

        validate = object_validator(self.manifest.repo_objs)
        untrusted_pack_ids = stale_packs | corrupt_packs | inconsistent_packs
        # pack_id -> byte ranges of its superseded duplicates
        pack_superseded = self.superseded_duplicates(gap_ranges, pack_total, validate, untrusted_pack_ids)
        del gap_ranges
        if sig_int:
            return repo_size_before, repo_size_before  # Ctrl-C during the walk, nothing was changed
        superseded_bytes = {pid: sum(r & 0xFFFFFFFF for r in ranges) for pid, ranges in pack_superseded.items()}

        # unindexed bytes: pack bytes no index entry covers, e.g. the objects of an interrupted borg create.
        # compact reclaims the superseded duplicates among them and keeps the other unindexed objects, as
        # "borg check --repair" can recover them (#9868). A full check --repair (--repository-only rebuilds
        # the index only if it is corrupt) indexes one copy per chunk id, so objects whose chunk id had no
        # index entry become reclaimable once unused, and the other copies become superseded duplicates.
        unindexed = sum(total - pack_indexed[pid] for pid, total in pack_total.items() if total > pack_indexed[pid])
        unindexed -= sum(superseded_bytes.values())
        if unindexed:
            logger.info(
                f"{format_file_size(unindexed)} in pack files is not covered by the index. "
                '"borg check --repair" (without --repository-only) indexes the objects whose chunk id has no '
                'index entry, so "borg compact" reclaims them once unused.'
            )

        # decide each pack's fate.
        # a merge fills packs up to pack_max_size, so cap "tiny" at half of that: a merged full pack
        # is then at least twice tiny_limit and no longer a merge candidate.
        tiny_limit = min(MIN_PACK_SIZE, self.repository.pack_max_size // 2)
        drop_packs, rewrite_packs, merge_packs = set(), set(), set()
        tiny_reclaim_packs = set()  # tiny drop or rewrite candidates without unused indexed bytes
        pack_reclaim = {}  # pack_id -> reclaimable bytes, for the packs we act on (drop or rewrite)
        for pid, total in pack_total.items():
            indexed = pack_indexed[pid]
            used = pack_used[pid]
            if pid in inconsistent_packs:
                continue  # leave this pack untouched
            unused = indexed - used  # unused indexed bytes
            superseded = superseded_bytes.get(pid, 0)
            reclaimable = unused + superseded  # the only bytes compact removes
            if reclaimable and used == 0 and indexed + superseded == total:
                drop_packs.add(pid)  # whole file is unused indexed bytes and superseded duplicates -> drop it
                pack_reclaim[pid] = reclaimable
            elif reclaimable and 100 * reclaimable / total >= self.threshold and pid not in corrupt_packs:
                rewrite_packs.add(pid)  # wasteful enough -> copy used objects (and other unindexed bytes) forward
                pack_reclaim[pid] = reclaimable
            elif unused == 0 and total < tiny_limit and pid not in corrupt_packs:
                merge_packs.add(pid)  # fully-used but tiny -> merge candidate
            # else: below threshold -> leave alone
            if pid in pack_reclaim and unused == 0 and total < tiny_limit and pid not in corrupt_packs:
                tiny_reclaim_packs.add(pid)

        # all-packs gate: drop/rewrite only when the space they free reaches threshold/5 percent of
        # all pack bytes; freeing less does not justify the whole-index rewrite.
        reclaimable_total = sum(pack_reclaim.values())
        worth_reclaiming = repo_size_before > 0 and 100 * reclaimable_total / repo_size_before >= self.threshold / 5
        self.worth_reclaiming = worth_reclaiming
        if not worth_reclaiming:
            # the tiny packs that are not dropped or rewritten for their superseded duplicates are merge candidates.
            drop_packs, rewrite_packs, pack_reclaim = set(), set(), {}
            merge_packs |= tiny_reclaim_packs
        # merge only once the tiny packs' combined size reaches a full pack, so every merge produces
        # at least one pack too large to ever be a merge candidate again. merging smaller amounts
        # would just repack a still-tiny pile into a slightly-bigger-but-still-tiny pack, and each
        # such repack invalidates the chunk index for every client for no lasting gain.
        tiny_total = sum(pack_total[pid] for pid in merge_packs)
        worth_merging = tiny_total >= self.repository.pack_max_size

        if not worth_merging:
            merge_packs = set()

        kept_corrupt = corrupt_packs - drop_packs
        if kept_corrupt:
            logger.warning(
                f'{len(kept_corrupt)} pack(s) recorded corrupt by "borg check" are not rewritten or merged. '
                'Run "borg check --repair" to salvage them.'
            )
            for pid in sorted(kept_corrupt):
                logger.debug(f"Corrupt pack: {bin_to_hex(pid)}")
            set_ec(EXIT_WARNING)

        if self.dry_run:
            freed = sum(pack_reclaim.values())
            logger.info(
                f"Would free {format_file_size(freed)} by dropping {len(drop_packs)} "
                f"packs, rewriting {len(rewrite_packs)} packs and merging {len(merge_packs)} tiny packs."
            )
            return repo_size_before, repo_size_before  # dry run: report only, change nothing

        if not drop_packs and not rewrite_packs and not merge_packs:
            logger.info(f"Deleting 0 unused objects and 0 superseded duplicates, freeing {format_file_size(0)}...")
            return repo_size_before, repo_size_before  # nothing worth doing; chunk indexes stay valid

        # crash-safety (#9748): invalidate chunk indexes before the first store change. This also
        # drops the repository's reference to self.chunks (shared since get_repository_chunks()).
        # Do not hand it back: until save_chunk_index() has written the updated index, the repo
        # must hold no in-memory index that close() could persist on an aborted run. Nothing below
        # needs one, compact_pack() and merge_packs() work on chunks=self.chunks.
        delete_chunkindex_from_repo(self.repository)
        self.store_changed = True

        # Pass 2: collect object ids only for the affected packs (a subset, not the whole index)
        keep = defaultdict(set)  # rewrite pack_id -> its used objects, kept in the new pack
        drop = defaultdict(set)  # rewrite pack_id -> unused objects in that pack
        forget = defaultdict(set)  # drop pack_id -> objects to remove from the index
        for id, entry in self.chunks.iteritems():
            pid = entry.pack_id
            if pid in rewrite_packs:
                (keep if entry.flags & ChunkIndex.F_USED else drop)[pid].add(id)
            elif pid in drop_packs:
                forget[pid].add(id)

        # deleted counts index objects removed: every object of a dropped pack, plus the unused
        # objects cut from rewritten packs. superseded counts the superseded duplicates in the dropped
        # and rewritten packs. reclaimed counts the bytes freed.
        deleted = sum(len(ids) for ids in forget.values()) + sum(len(ids) for ids in drop.values())
        superseded = sum(len(pack_superseded.get(pid, ())) for pid in pack_reclaim)
        reclaimed = sum(pack_reclaim.values())
        logger.info(
            f"Deleting {deleted} unused objects and {superseded} superseded duplicates, "
            f"freeing {format_file_size(reclaimed)}..."
        )
        pi = ProgressIndicatorPercent(
            total=len(drop_packs) + len(rewrite_packs) + (1 if merge_packs else 0),
            msg="Compacting packs %3.1f%%",
            step=0.1,
            msgid="compact.compact_packs",
        )
        progress = 0
        freed = 0  # bytes removed from disk this run, for --stats
        # self.chunks stays consistent with the store after each pack, so Ctrl-C can stop between packs
        for pid in drop_packs:
            if sig_int:
                break
            try:
                self.repository.store_delete("packs/" + bin_to_hex(pid))
            except StoreObjectNotFound:
                # happens when a stale chunk index references an already deleted pack (#9850)
                logger.warning(f"Pack {bin_to_hex(pid)} to delete was already gone.")
            else:
                freed += pack_total[pid]  # whole pack removed
            for id in forget[pid]:  # drop the deleted pack's index entries
                del self.chunks[id]
            progress += 1
            pi.show(progress)  # report after the work, so the final pack lands on 100%
        for pid in rewrite_packs:
            if sig_int:
                break
            # chunks=self.chunks: the index updates (repoint kept objects, remove dropped ones)
            # must land in the index that save_chunk_index() persists (#9850).
            _, dropped = self.repository.compact_pack(
                pid,
                keep_ids=keep[pid],
                drop_ids=drop[pid],
                chunks=self.chunks,
                validate=validate,
                superseded_ranges=decode_ranges(pack_superseded.get(pid, ())),
            )
            freed += dropped  # unused indexed objects plus superseded duplicates
            progress += 1
            pi.show(progress)
        if merge_packs and not sig_int:
            # merge the tiny packs into fewer, larger ones
            self.repository.merge_packs(merge_packs, chunks=self.chunks)
            progress += 1
            pi.show(progress)
        pi.finish()

        return repo_size_before, repo_size_before - freed


class CompactMixIn:
    @with_repository(exclusive=True)
    def do_compact(self, args, repository, manifest):
        """Collects garbage in the repository."""
        if not args.dry_run:
            # refuse up front on a repo opened read-only, before the reclaim gate can decide there
            # is nothing to do and make compaction a silent no-op.
            repository.assert_writable()
        ArchiveGarbageCollector(
            repository, manifest, stats=args.stats, threshold=args.threshold, dry_run=args.dry_run
        ).garbage_collect()

    def build_parser_compact(self, subparsers, common_parser, mid_common_parser):
        from ._common import process_epilog

        compact_epilog = process_epilog(
            """
            Free repository space by deleting unused chunks.

            ``borg compact`` analyzes all existing archives to determine which repository
            objects are actually used (referenced). It then deletes all unused objects
            from the repository to free space.

            Unused objects may result from:

            - use of ``borg delete`` or ``borg prune``
            - interrupted backups (consider retrying the backup before running compact)
            - backups of source files that encountered an I/O error mid-transfer and were skipped
            - corruption of the repository (e.g., the archives directory lost entries; see notes below)

            ``borg compact`` reclaims unused objects the chunk index knows about, plus copies of
            chunks the index records at another location (e.g. written by concurrent backups, or by a
            crashed backup that was re-run). Other bytes no index entry covers, such as packs left
            behind by a backup that crashed before recording its objects, are kept.
            ``borg check --repair`` (without ``--repository-only``) indexes one copy per chunk id,
            so ``borg compact`` reclaims the objects whose chunk id had no index entry once they are
            unused.

            ``borg compact`` does not rewrite or merge packs that ``borg check`` recorded as corrupt
            and warns about them. ``borg check --repair`` salvages such a pack: it replaces it by a pack
            holding only the objects that authenticate with the key, which drops the corrupt chunks and
            any damage outside a chunk (e.g. bytes appended to the pack). A pack in which no object
            authenticates stays recorded corrupt and ``borg compact`` warns about it on every run.

            You usually do not want to run ``borg compact`` after every write operation, but
            either regularly (e.g., once a month, possibly together with ``borg check``) or
            when disk space needs to be freed.

            Compacting anything rewrites the whole chunk index and invalidates every client's
            cached copy of it, so ``borg compact`` only acts when the gain is worth that cost:

            - All-packs gate: it drops or rewrites packs only when the space they would free
              reaches ``--threshold`` divided by 5 percent (2% at the default threshold) of the
              total pack size. Below that floor it leaves the repository (and the chunk index)
              untouched - soft-deleted archives included, so they stay recoverable with
              ``borg undelete``. Use ``--threshold 0`` to disable the gate and always compact.
            - Tiny-pack merging: incremental backups tend to leave one small, fully-used pack per
              run. ``borg compact`` combines such tiny packs into larger ones, but only once their
              combined size is large enough to fill at least one full-size pack, so a merge always
              produces a pack that will not be a merge candidate again.

            **Important:**

            After compacting, it is no longer possible to use ``borg undelete`` to recover
            previously soft-deleted archives.

            ``borg compact`` might also delete data from archives that were "lost" due to
            archives directory corruption. Such archives could potentially be restored with
            ``borg check --find-lost-archives [--repair]``, which is slow. You therefore
            might not want to do that unless there are signs of lost archives (e.g., when
            seeing fatal errors when creating backups or when archives are missing in
            ``borg repo-list``).

            With ``--stats``, borg additionally reports the on-disk size of the pack files
            before and after compaction (the reported compression factor is based on that size).
            """
        )
        subparser = ArgumentParser(parents=[common_parser], description=self.do_compact.__doc__, epilog=compact_epilog)
        subparsers.add_subcommand("compact", subparser, help="compact the repository")
        subparser.add_argument(
            "-n",
            "--dry-run",
            dest="dry_run",
            action="store_true",
            help="do not change the repository, just show what compact would free",
        )
        subparser.add_argument(
            "-s", "--stats", dest="stats", action="store_true", help="print repository size statistics"
        )
        subparser.add_argument(
            "--threshold",
            metavar="PERCENT",
            dest="threshold",
            type=int,
            default=10,
            help="rewrite a pack when at least PERCENT of its bytes are unused objects or copies of chunks "
            "indexed at another location; also gates whether to compact at all (see the all-packs gate above), "
            "0 disables that gate (default: 10)",
        )
