.. _support:

Support
=======

Support and Services
--------------------

Please see https://www.borgbackup.org/ for free and paid support and service options.


Talks and event invitations
---------------------------

If you would like to invite a Borg speaker to your event, please open an
issue in the `GitHub issue tracker <https://github.com/borgbackup/borg/issues>`_
with the date and location, the proposed topic and format (for example a
20 or 40 minute talk or a workshop), the call for papers link and deadline,
and any information on travel or accommodation funding.

Opening an issue does not commit a speaker. A maintainer or contributor
still has to agree to give the talk and submit a proposal.

For example, issue #10531 is an invitation to speak at the first Belgium
Proxmox Community Day in Ghent on 3 February 2027. No speaker has been
confirmed for that event in this repository.


.. _security-contact:

Security
--------

In case you discover a security issue, please report it on Github via a new
draft security advisory:

https://github.com/borgbackup/borg/security/advisories

Only in case Github does not work for you, use this contact for reporting it
privately and please, if possible, use encrypted email:

Thomas Waldmann <tw@waldmann-edv.de>

GPG Key Fingerprint: 6D5B EF9A DD20 7580 5747  B70F 9F88 FB52 FAF7 B393

The public key can be fetched from any GPG keyserver, but be careful: you must
use the **full fingerprint** to check that you got the correct key.

Verifying signed releases
-------------------------

`Releases <https://github.com/borgbackup/borg/releases>`_ are signed with the
same GPG key and a .asc file is provided for each binary.

To verify a signature, the public key needs to be known to GPG. It can be
imported into the local keystore from a keyserver with the fingerprint::

      gpg --recv-keys "6D5B EF9A DD20 7580 5747 B70F 9F88 FB52 FAF7 B393"

If GPG successfully imported the key, the output should include (among other things)::

      ...
      gpg: Total number processed: 1
      ...

To verify for example the signature of the borg-linux64 binary::

      gpg --verify borg-linux64.asc

GPG outputs if it finds a good signature. The output should look similar to this::

      gpg: Signature made Sat 30 Dec 2017 01:07:36 PM CET using RSA key ID 51F78E01
      gpg: Good signature from "Thomas Waldmann <email>"
      gpg: aka "Thomas Waldmann <email>"
      gpg: aka "Thomas Waldmann <email>"
      gpg: aka "Thomas Waldmann <email>"
      gpg: WARNING: This key is not certified with a trusted signature!
      gpg: There is no indication that the signature belongs to the owner.
      Primary key fingerprint: 6D5B EF9A DD20 7580 5747 B70F 9F88 FB52 FAF7 B393
      Subkey fingerprint: 2F81 AFFB AB04 E11F E8EE 65D4 243A CFA9 51F7 8E01

If you want to make absolutely sure that you have the right key, you need to
verify it via another channel and assign a trust-level to it.
