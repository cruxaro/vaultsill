# Vaultsill

Vaultsill checks local file snapshots for missing or corrupt objects. It records which snapshots share each failed dependency, then proves recoverability by reconstructing and reading back a fresh isolated tree.

## Build

For Apple Silicon macOS or x86-64 Linux, download the matching archive and
`SHA256SUMS` from the [private v0.1.0 release](https://github.com/cruxaro/vaultsill/releases/tag/v0.1.0).
Verify the archive before extracting it. These commands select the Apple Silicon
archive. Use the Linux archive name on Linux.

```sh
archive=vaultsill-0.1.0-darwin-arm64.tar.gz
grep -F "  $archive" SHA256SUMS | shasum -a 256 -c -
tar -xzf "$archive"
cd "${archive%.tar.gz}"
```

Source builds require Go 1.27.5 or newer on macOS or Linux. From a source checkout:

```sh
go build -o vaultsill .
```

Use a small, settled directory and a new vault path. This example writes only under a new temporary directory.

```sh
work=$(mktemp -d)
mkdir "$work/source"
printf 'Desk handbook\n' > "$work/source/handbook"
chmod 640 "$work/source/handbook"
ln -s handbook "$work/source/current"
./vaultsill init "$work/vault"
./vaultsill capture --vault "$work/vault" --source "$work/source" monday
./vaultsill audit --vault "$work/vault"
./vaultsill audit --vault "$work/vault" --rehearse
./vaultsill restore --vault "$work/vault" --scratch "$work" monday
```

An ordinary audit reports `plan-ready` when the manifest and its dependency bytes pass. An audit with `--rehearse` reports `restore-verified` only after reading back file hashes, ordinary permissions, tree membership, and link targets. A rehearsal discards its private scratch tree. A restore prints the path of the newly created directory after verification.

```json
{
  "snapshots": [
    {
      "id": "monday",
      "status": "restore-verified",
      "files": 1,
      "bytes": 14
    }
  ],
  "object_issues": []
}
```

Use a snapshot argument to inspect a single manifest. A normal audit exit is 0 for passing checks or 1 when any selected snapshot is blocked. Command and resource errors exit 2.

## Repository format and scope

- `snapshots/<id>.json` holds a version 1 manifest with a snapshot ID and ordered path records. Each entry specifies `kind` (`file`, `dir`, or `link`). Regular files contain a decimal POSIX `mode`, byte length `size`, and lowercase `sha256`. Directories carry a mode. Links carry a relative `target`.
- `objects/<sha256>` holds raw file bytes. Missing dependencies surface with every affected snapshot. A digest with a conflicting expected size can report a separate integrity issue.
- Paths use contained UTF-8 segments. Each non-root parent must have an explicit directory entry. Links may refer to files and directories in their own subtree. Absolute, upward, cyclic, and unresolved links are rejected. Target chains can follow up to eight links. Ordinary owner-readable file modes and owner-readable and traversable directory modes are preserved.
- A snapshot may contain 4,000 entries, 256 MiB of file data, and 2 MiB of manifest JSON. One audit accepts 100 snapshots, 30,000 entries, and a 1 GiB dependency read and separate rehearsal write budget.
- Capture examines a settled tree. Filesystem snapshots, timestamps, owners, extended attributes, hard-link identity, special mode bits, and device entries are outside the format. A failed capture can leave unreferenced content objects. The tool does not garbage-collect them.

Keep the vault and scratch parent in directories you control. Vaultsill verifies consistency against the supplied manifests. See the [security boundary](SECURITY.md) and [design notes](docs/design.md).

## Test

```sh
go test ./...
```

The test suite removes a known shared object, checks dependency fan-out, independently checks restored bytes, modes and links, and confirms a corrupt restore leaves the prior restore intact.
