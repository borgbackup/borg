.. include:: global.rst.inc
.. highlight:: bash
.. _quickstart:

Quick Start
===========

This chapter will get you started with Borg and covers various use cases.

A step-by-step example
----------------------

.. include:: quickstart_example.rst.inc

Archives and repositories
-------------------------

A *Borg archive* is the result of a single backup (``borg create``). An archive
stores a snapshot of the data of the files "inside" it. One can later extract or
mount an archive to restore from a backup.

*Repositories* are self-contained stores of archives. A repository can be a local
directory or remote storage (see :ref:`remote_repos`). Under the hood, a repository
is a plain store of encrypted objects, keyed by object ID: it holds the data chunks,
the archive metadata (which lists, per file, the IDs of the chunks it consists of)
and the list of archives. If some data hasn't changed between backups, Borg simply
references an already-uploaded data chunk (deduplication).

.. _about_free_space:

Important note about free space
-------------------------------

Before you start creating backups, ensure that there is *always* plenty
of free space on the destination filesystem that has your backup repository
(and also on ~/.cache). A few GB should suffice for most hard-drive sized
repositories. See also :ref:`cache-memory-usage`.

If you do run out of disk space, it can be hard or impossible to free space,
because Borg needs free space to operate - even to delete backup archives.

You can use some monitoring process or just include the free space information
in your backup log files (you check them regularly anyway, right?).

Also helpful:

- use `borg repo-space` to reserve some disk space that can be freed when the filesystem
  does not have free space any more.
- if you use LVM: use a LV + a filesystem that you can resize later and have
  some unallocated PEs you can add to the LV.
- consider using quotas (e.g. fs quota, quota settings of storage provider)
- use `prune` and `compact` regularly


Important note about permissions
--------------------------------

To avoid permission issues (in your borg repository or borg cache), **always
access the repository using the same user account**.

If you want to back up files of other users or the operating system, running
borg as root likely will be required (otherwise you get `Permission denied`
errors).
If you only back up your own files, run it as your normal user (i.e. not root).

For a local repository always use the same user to invoke borg.

For a remote repository: always use e.g., ssh://borg@remote_host/path/to/repo
(Borg connects via ssh and runs ``borg serve --rest`` on the remote). You can use
this from different local users; the remote user running borg and accessing the
repo will always be `borg`.

If you need to access a local repository from different users, you can use the
same method by using ssh to borg@localhost.

Important note about files changing during the backup process
-------------------------------------------------------------

Borg does not do anything about the internal consistency of the data
it backs up.  It just reads and backs up each file in whatever state
that file is when Borg gets to it.  On an active system, this can lead
to two kinds of inconsistency:

- By the time Borg backs up a file, it might have changed since the backup process was initiated
- A file could change while Borg is backing it up, making the file internally inconsistent

If you have a set of files and want to ensure that they are backed up
in a specific or consistent state, you must take steps to prevent
changes to those files during the backup process.  There are a few
common techniques to achieve this.

- Avoid running any programs that might change the files.

- Snapshot files, filesystems, container storage volumes, or logical volumes.
  LVM or ZFS might be useful here.

- Dump databases or stop the database servers.

- Shut down virtual machines before backing up their disk image files.

- Shut down containers before backing up their storage volumes.

For some systems, Borg might work well enough without these
precautions.  If you are simply backing up the files on a system that
isn't very active (e.g. in a typical home directory), Borg usually
works well enough without further care for consistency.  Log files and
caches might not be in a perfect state, but this is rarely a problem.

For databases, virtual machines, and containers, there are specific
techniques for backing them up that do not simply use Borg to back up
the underlying filesystem.  For databases, check your database
documentation for techniques that will save the database state between
transactions.  For virtual machines, consider running the backup on
the VM itself or mounting the filesystem while the VM is shut down.
For Docker containers, perhaps docker's "save" command can help.

Automating backups
------------------

The following example script is meant to be run daily by the ``root`` user on
different local machines. It backs up a machine's important files (but not the
complete operating system) to a repository ``~/backup/main`` in the home directory
of the login user on a remote server.
Some files which aren't necessarily needed in this backup are excluded. See
:ref:`borg_patterns` on how to add more exclude options.

After the backup, this script also uses the :ref:`borg_prune` subcommand to keep
a certain number of old archives and deletes the others.

Finally, it uses the :ref:`borg_compact` subcommand to free disk space in the
repository by removing objects that are not referenced by any archive any more.

Before running, make sure that the repository is initialized as documented in
:ref:`remote_repos` and that the script has the correct permissions to be executable
by the root user, but not executable or readable by anyone else, i.e. root:root 0700.

You can use this script as a starting point and modify it where it's necessary to fit
your setup.

Do not forget to test your created backups to make sure everything you need is
backed up and that the ``prune`` command keeps and deletes the correct backups.

::

    #!/bin/sh

    # Setting this, so the repo does not need to be given on the commandline.
    # One slash after the host means: relative to the remote login directory,
    # so this is ~/backup/main of the remote "username" user:
    export BORG_REPO=ssh://username@example.com:2022/backup/main

    # See the section "Passphrase notes" for more infos.
    export BORG_PASSPHRASE='XYZl0ngandsecurepa_55_phrasea&&123'

    # some helpers and error handling:
    info() { printf "\n%s %s\n\n" "$( date )" "$*" >&2; }
    trap 'echo $( date ) Backup interrupted >&2; exit 2' INT TERM

    # Classify a borg return code into a severity, so we can report the worst
    # one at the end. Borg 2 uses specific return codes by default, see the
    # "Return codes" section of the docs:
    #   0 == success, 1 and 100..127 == warning,
    #   2 and 3..99 == error, 128+N == killed by signal N.
    severity() {
        if   [ "$1" -eq 0   ]; then echo 0  # success
        elif [ "$1" -eq 1   ]; then echo 1  # generic warning
        elif [ "$1" -ge 128 ]; then echo 3  # killed by a signal
        elif [ "$1" -ge 100 ]; then echo 1  # specific warning
        else                        echo 2  # error
        fi
    }

    info "Starting backup"

    # Back up the most important directories into an archive of the
    # "backup-sys-home" series. The archive name describes the archive content;
    # borg records the host, user and time of the backup in the archive metadata:

    borg create                         \
        --verbose                       \
        --filter AME                    \
        --list                          \
        --stats                         \
        --show-rc                       \
        --compression lz4               \
        --exclude-caches                \
        --exclude 'home/*/.cache/*'     \
        --exclude 'var/tmp/*'           \
                                        \
        backup-sys-home                 \
        /etc                            \
        /home                           \
        /root                           \
        /var

    backup_exit=$?

    info "Pruning repository"

    # Use the `prune` subcommand to maintain 7 daily, 4 weekly and 6 monthly
    # archives of the "backup-sys-home" series. Giving the series name is very
    # important to limit prune's operation to archives with exactly that name and
    # not apply to archives with other names also. By default, prune applies the
    # retention rules separately per archive name and host, so if several machines
    # back up to the same repository, each machine's archives get their own
    # retention and do not push out the archives of other machines:

    borg prune               \
        backup-sys-home      \
        --list               \
        --show-rc            \
        --keep-daily    7    \
        --keep-weekly   4    \
        --keep-monthly  6

    prune_exit=$?

    # actually free repo disk space by removing unreferenced objects

    info "Compacting repository"

    borg compact -v

    compact_exit=$?

    # exit with the return code of the most severe outcome. Note that comparing
    # the return codes numerically would be wrong: a specific warning (e.g. 107)
    # is numerically larger, but less severe, than a specific error (e.g. 13).

    global_exit=0
    global_severity=0
    for rc in ${backup_exit} ${prune_exit} ${compact_exit}; do
        rc_severity=$( severity ${rc} )
        if [ ${rc_severity} -gt ${global_severity} ]; then
            global_severity=${rc_severity}
            global_exit=${rc}
        fi
    done

    if [ ${global_severity} -eq 0 ]; then
        info "Backup, Prune, and Compact finished successfully"
    elif [ ${global_severity} -eq 1 ]; then
        info "Backup, Prune, and/or Compact finished with warnings (rc ${global_exit})"
    else
        info "Backup, Prune, and/or Compact finished with errors (rc ${global_exit})"
    fi

    exit ${global_exit}

Pitfalls with shell variables and environment variables
-------------------------------------------------------

This applies to all environment variables you want Borg to see, not just
``BORG_PASSPHRASE``. TL;DR: always ``export`` your variable,
and use single quotes if you're unsure of the details of your shell's expansion
behavior. E.g.::

    export BORG_PASSPHRASE='complicated & long'

This is because ``export`` exposes variables to subprocesses, which Borg may be
one of. More on ``export`` can be found in the "ENVIRONMENT" section of the
bash(1) man page.

Beware of how ``sudo`` interacts with environment variables. For example, you
may be surprised that the following ``export`` has no effect on your command::

   export BORG_PASSPHRASE='complicated & long'
   sudo ./yourborgwrapper.sh  # still prompts for password

For more information, refer to the sudo(8) man page and ``env_keep`` in
the sudoers(5) man page.

.. Tip::
    To debug what your borg process sees, inspect the environment of the shell or script
    that starts borg. At startup, borg removes passphrase-related variables from its own
    process environment and overwrites their bytes in the process environment block, so
    they do not show up in ``/proc/<PID>/environ`` or ``ps`` output.

.. passphrase_notes:

Passphrase notes
----------------

If you use encryption (or authentication), Borg will ask you interactively
for a passphrase to encrypt/decrypt the keyfile / repokey.

A passphrase should be a single line of text. Any trailing linefeed will be
stripped.

Do not use empty passphrases, as these can be trivially guessed, which does not
leave any encrypted data secure. Borg accepts an empty passphrase nevertheless
(e.g. for a keyfile-mode repository on a client with an encrypted disk); such a
repository is still encrypted with a random key and you can add a passphrase
later with ``borg key change-passphrase``. ``borg repo-info`` shows whether the
key has an empty passphrase.

Avoid passphrases containing non-ASCII characters.
Borg can process any unicode text, but problems may arise at input due to text
encoding or differing keyboard layouts, so best just avoid non-ASCII stuff.

See: https://xkcd.com/936/

If you want to automate, you can supply the passphrase
directly or indirectly with the use of environment variables.

Supply a passphrase directly::

    # use this passphrase (use safe permissions on the script!):
    export BORG_PASSPHRASE='my super secret passphrase'

Or delegate to an external program to supply the passphrase::

    # use the "pass" password manager to get the passphrase:
    export BORG_PASSCOMMAND='pass show backup'

    # use GPG to get the passphrase contained in a gpg-encrypted file:
    export BORG_PASSCOMMAND='gpg --decrypt borg-passphrase.gpg'

Or read the passphrase from an open file descriptor::

    export BORG_PASSPHRASE_FD=42

Using hardware crypto devices (like Nitrokey, Yubikey and others) is not
directly supported by borg, but you can use these indirectly.
E.g. if your crypto device supports GPG and borg calls ``gpg`` via
``BORG_PASSCOMMAND``, it should just work.

.. backup_compression:

Backup compression
------------------

The default is lz4 (very fast, but low compression ratio), but other methods are
supported for different situations. Compression not only helps you save disk space,
but will especially speed up remote backups since less data needs to be transferred.

zstd is a modern compression algorithm which can be parametrized to anything between
N=1 for highest speed (and relatively low compression) to N=22 for highest compression
(and lower speed)::

    $ borg create --compression zstd,N arch ~

If you have a fast repo storage and you want minimum CPU usage you can disable
compression::

    $ borg create --compression none arch ~

You can also use zlib and lzma instead of zstd, although zstd usually provides
the best compression for a given resource consumption. Please see :ref:`borg_compression`
for all options.

An interesting alternative is ``auto``, which first checks with lz4 whether a chunk is
compressible (that check is very fast), and only if it is, compresses it with the
specified algorithm::

    $ borg create --compression auto,zstd,7 arch ~

You'll need to experiment a bit to find the best compression for your use case.
Keep an eye on CPU load and throughput.

Instead of giving ``--compression`` to every command, you can set a default compression
for the repository when creating it::

    $ borg repo-create --encryption aes256-ocb --compression zstd,3

Commands that compress data use this default when you do not give ``--compression``.
``borg repo-create --chunker-params`` sets the default chunker parameters in the same way.

.. _encrypted_repos:

Repository encryption
---------------------

You can choose the repository encryption mode at repository creation time::

    $ borg repo-create --encryption=MODE

For a list of available encryption MODEs and their descriptions, please refer
to :ref:`borg_repo-create`.

If you use encryption, all data is encrypted on the client before being written
to the repository.
This means that an attacker who manages to compromise the host containing an
encrypted repository will not be able to access any of the data, even while the
backup is being made.

Key material is stored in encrypted form and can be only decrypted by providing
the correct passphrase.

For automated backups the passphrase can be specified using the
`BORG_PASSPHRASE` environment variable.

.. note:: Be careful about how you set that environment, see
          :ref:`this note about password environments <password_env>`
          for more information.

.. warning:: The repository data is totally inaccessible without the key
    and the key passphrase.

    In any case, make a backup of the borg key, see :ref:`borg_key_export` for
    more details.


.. _remote_repos:

Remote repositories
-------------------

Borg can initialize and access repositories on remote hosts if the
host is accessible using SSH.  This is fastest and easiest when Borg
is installed on the remote host, in which case an ``ssh://`` repository URL is
used. Borg connects via SSH and runs ``borg serve --rest`` on the remote host,
which serves the repository talking HTTP over stdio::

  $ borg -r ssh://user@hostname:port/path/to/repo repo-create ...

Note: Please see the usage chapter for a full documentation of repo URLs. Also
see :ref:`ssh_configuration` for recommended settings to avoid disconnects and hangs.

.. note::

   An ``ssh://`` repository URL is also used to access legacy borg 1.x (v1)
   repositories on a remote host, e.g. via
   ``borg transfer --from-borg1 --other-repo ssh://...``. Due to ``--from-borg1``,
   Borg then talks the legacy borg 1.x protocol to ``borg serve`` on the remote
   host, which may also be a borg 1.x ``borg serve``.

If it is not possible to install Borg on the remote host,
it is still possible to use the remote host to store a repository by
mounting the remote filesystem, for example, using sshfs::

  $ sshfs user@hostname:/path/to /path/to
  $ borg -r /path/to/repo repo-create ...
  $ fusermount -u /path/to

You can also use other remote filesystems in a similar way. Just be careful,
not all filesystems out there are really stable and working good enough to
be acceptable for backup usage.

Other kinds of repositories
---------------------------

Due to using the `borgstore` project, borg also supports other kinds of
(remote) repositories besides `file:` and `ssh:`:

- sftp: the borg client will directly talk to an sftp server.
  This does not require borg being installed on the sftp server.
- rclone: the borg client will talk via rclone to cloud storage.
- s3 / b2: the borg client will directly talk to S3-compatible object storage
  (e.g. Amazon S3, Backblaze B2).
- Others may come in the future, adding backends to `borgstore` is rather simple.

See the "Repository URLs" section in the usage chapter for the URL syntax of
each of these backends.

Restoring a backup
------------------

Please note that we describe only the most basic commands and options
here. Refer to the command reference to see more.

To restore, work **on the same machine as the same user**
that was used to create the backups of the wanted files. Doing so
avoids issues such as:

- confusion relating to paths
- mapping of user/group names to user/group IDs
- permissions

You likely already have a working borg setup there, including perhaps:

  - an environment variable for the key passphrase (for encrypted repos),
  - a keyfile for the repo (not needed for repokey mode),
  - a ssh key for the repo server (not needed for locally mounted repos),
  - a valid borg cache for that repo (quicker than cache rebuild).

The **user** might be:

- root (if full backups, backups including system stuff or multiple
  users' files were made)
- some specific user using sudo to execute borg as root
- some specific user (if backups of that user's files were made)

A borg **backup repository** can be either:

- in a local directory (like e.g. a locally mounted USB disk)
- on a remote backup server machine that is reachable via ssh (client/server)

If the repository is encrypted, you will also need the **key** and the **passphrase**
(which is protecting the key).

The **key** can be located:

- in the repository (**repokey** mode).

  Easy, this will usually "just work".
- in the home directory of the user who made the backup (**keyfile** mode).

  This may cause a bit more effort:

  - if you have just lost that home directory and you first need to restore the
    borg key (e.g. from the separate backup you made of it or from another
    user or machine accessing the same repository).
  - if you first must find out the correct machine / user / home directory
    (where the borg client was run to make the backups).

The **passphrase** for the key has been either:

- entered interactively at backup time
  (not practical if backup is automated / unattended).
- acquired via some environment variable driven mechanism in the backup script
  (look there for BORG_PASSPHRASE, BORG_PASSCOMMAND, etc. and just do it like
  that).

There are **2 ways to restore** files from a borg backup repository:

- **borg mount** - use this if:

  - you don't know exactly which files you want to restore
  - you don't know which archive contains the files (in the state) you want
  - you need to look into files / directories before deciding what you want
  - you need a relatively low volume of data restored
  - you don't care for restoring stuff that FUSE mount does not implement yet
    (like special fs flags, ACLs)
  - you have a client with good resources (RAM, CPU, temporary disk space)
  - you would rather use some filemanager to restore (copy) files than borg
    extract shell commands

- **borg extract** - use this if:

  - you know precisely what you want (repo, archive, path)
  - you need a high volume of files restored (best speed)
  - you want a as-complete-as-it-gets reproduction of file metadata
    (like special fs flags, ACLs)
  - you have a client with low resources (RAM, CPU, temp. disk space)


Example with **borg mount**:

::

    # open a new, separate terminal (this terminal will be blocked until umount)

    # now we find out the archive ID of the archive we want to mount:
    borg repo-list

    # mount one archive giving its archive ID prefix:
    borg mount -a aid:d34db33f /mnt/borg

    # alternatively, mount all archives from a borg repo (slower):
    borg mount /mnt/borg

    # it may take a while until you will see stuff in /mnt/borg.

    # now use another terminal or file browser and look into /mnt/borg.
    # when finished, umount to unlock the repo and unblock the terminal:
    borg umount /mnt/borg


Example with **borg extract**:

::

    # borg extract always extracts into the current directory and that directory
    # must be empty: extracting into a non-empty directory replaces existing files
    # and results in a mix of existing and extracted files, so borg refuses to do
    # that unless --continue is given (and borg does not support transforming a
    # non-empty dir to the state as present in your backup archive).
    mkdir borg_restore
    cd borg_restore

    # now we find out the archive ID of the archive we want to extract:
    borg repo-list

    # find out how the paths stored in the archive look like:
    borg list aid:d34db33f

    # we extract only some specific path (note: no leading / !):
    borg extract aid:d34db33f path/to/extract

    # alternatively, we could fully extract the archive:
    borg extract aid:d34db33f

    # now move the files to the correct place...


Difference when using a **remote borg backup server**:

It is basically all the same as with the local repository, but you need to
refer to the repo using an ``ssh://`` URL (Borg connects via ssh and runs
``borg serve --rest`` on the remote host).

In the given example, ``borg`` is the user name used to log into the machine
``backup.example.org`` which runs ssh on port ``2222`` and has the borg repo
in ``/path/to/repo``.

Instead of giving a FQDN or a hostname, you can also give an IP address.

As usual, you either need a password to log in or the backup server might
have authentication set up via ssh ``authorized_keys`` (which is likely the
case if unattended, automated backups were done).

::

    borg -r ssh://borg@backup.example.org:2222/path/to/repo mount /mnt/borg
    # or
    borg -r ssh://borg@backup.example.org:2222/path/to/repo extract archive
