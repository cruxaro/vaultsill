# Vaultsill design

Vaultsill audits small, immutable local snapshot repositories. Operators capture a settled directory, audit shared dependency hashes, and prove recoverability by restoring and verifying a fresh isolated directory. JSON reports separate corrupt or missing dependencies, plans that have passed dependency checks, and actual verified restores.

A repository stores raw SHA-256 objects and JSON manifests. File bytes are streamed in bounded chunks. The manifest records portable paths, ordinary POSIX modes and contained relative symlinks. Each referenced digest is checked once per audit, and failures name every affected snapshot. A rehearsal reconstructs each eligible snapshot, reads back the new files, checks modes and link targets, and discards the owned rehearsal tree. A requested restore retains its uniquely created directory only after verification.

Use traversal-resistant rooted filesystem operations, private scratch directories, parent-directory validation, exclusive file creation and immutable manifest publication. Link targets stay within the tree and must resolve through its manifest. Reject unsupported file types and metadata rather than recreating them silently. A manifest describes expected bytes, while control of the manifest remains a separate trust boundary.

Verification exercises shared objects, recorded symlinks and permission bits, and checks that failed or unsafe restores never change an existing destination. The input format and local filesystem assumptions are documented in the README.

- [Restic repository integrity checks](https://restic.readthedocs.io/en/latest/045_working_with_repos.html#checking-integrity-and-consistency)
- [Go traversal-resistant file APIs](https://go.dev/blog/osroot)
