import textwrap

from ._common import with_repository, default_compression, default_chunker_params
from ..constants import *  # NOQA
from ..helpers import bin_to_hex, format_file_size, json_print, basic_json_data
from ..helpers.argparsing import ArgumentParser

from ..logger import create_logger

logger = create_logger()


class RepoInfoMixIn:
    @with_repository(cache=True)
    def do_repo_info(self, args, repository, manifest, cache):
        """Show repository information."""
        key = manifest.key
        info = basic_json_data(manifest, cache=cache, extra={"security_dir": cache.security_manager.dir})
        info["defaults"] = {
            "compression": str(default_compression(repository)),
            "chunker_params": ",".join(str(p) for p in default_chunker_params(repository)),
        }
        if args.stats:
            repository_size, object_count = repository.stats()
            info["stats"] = {"repository_size": repository_size, "object_count": object_count}

        if args.json:
            json_print(info)
        else:
            encryption = "Encrypted: "
            # storage (keyfile/repokey) is a per-key property now; the crypto suite is described by
            # the two dimensions: cipher / AE algorithm (ENC_NAME) and id hash function (IDHASH_NAME).
            storage = getattr(key, "storage", None)
            mode = {KeyBlobStorage.KEYFILE: "keyfile", KeyBlobStorage.REPO: "repokey"}.get(storage)
            # the "authenticated-*" modes name their id hash in ENC_NAME already.
            suite = key.ENC_NAME if key.IDHASH_IN_ENC_NAME else "%s, %s" % (key.ENC_NAME, key.IDHASH_NAME)
            if key.encrypts and key.empty_passphrase:
                # the key is not protected by a passphrase: with repokey storage, this is as good as
                # no encryption at all, so make it visible here, see #9072.
                suite += ", empty passphrase"
            if not key.encrypts:
                # the "authenticated-*" modes do not encrypt data, but they have a key stored as a
                # keyfile or repokey, so show that location if there is one.
                encryption += "No (%s, %s)" % (mode, suite) if mode else "No (%s)" % suite
            else:
                encryption += "Yes (%s, %s)" % (mode, suite) if mode else "Yes (%s)" % suite
            if storage == KeyBlobStorage.KEYFILE:
                encryption += "\nKey file: %s" % key.find_key()
            info["encryption"] = encryption
            defaults = dict(info["defaults"])
            for name in defaults:
                if name not in repository.load_defaults():
                    defaults[name] += " (built-in)"

            output = (
                textwrap.dedent(
                    """
            Repository ID: {id}
            Location: {location}
            Repository version: {version}
            {encryption}
            Security directory: {security_dir}
            Default compression: {compression}
            Default chunker params: {chunker_params}
            """
                )
                .strip()
                .format(
                    id=bin_to_hex(repository.id),
                    location=repository._location.canonical_path(),
                    version=repository.version,
                    encryption=info["encryption"],
                    security_dir=info["security_dir"],
                    compression=defaults["compression"],
                    chunker_params=defaults["chunker_params"],
                )
            )

            if hasattr(info["cache"], "path"):
                output += "\nCache: {cache.path}\n".format(**info)
            if args.stats:
                stats = info["stats"]
                repo_size = format_file_size(stats["repository_size"])
                count = stats["object_count"]
                objects_label = "object" if count == 1 else "objects"
                output = output.rstrip("\n") + f"\nRepository size: {repo_size} in {count} {objects_label}"

            print(output)

    def build_parser_repo_info(self, subparsers, common_parser, mid_common_parser):
        from ._common import process_epilog

        repo_info_epilog = process_epilog(
            """
        This command displays detailed information about the repository.

        When ``--stats`` is given, it reads the repository chunk index (under a
        shared lock) to report the total size and count of indexed objects.
        Objects only referenced by deleted archives remain in the chunk index
        and are counted until ``borg compact`` runs. Pack file overhead and
        bytes of superseded objects that are no longer indexed are not counted.
        On remote repositories, computing ``--stats`` requires downloading and
        merging the repository index, which can add noticeable latency.
        """
        )
        subparser = ArgumentParser(
            parents=[common_parser], description=self.do_repo_info.__doc__, epilog=repo_info_epilog
        )
        subparsers.add_subcommand("repo-info", subparser, help="show repository information")
        subparser.add_argument("--json", action="store_true", help="format output as JSON")
        subparser.add_argument("--stats", action="store_true", help="show repository size and object count")
