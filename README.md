# nodejs-binary-hashes

A daily-updated lookup table that maps the SHA256 of official Node.js executables
to the Node.js version, platform and release metadata. It's built so EDR file hashes
(for example Falcon's `SHA256HashData`) can be turned into a Node.js version without
running anything on the endpoint.

**Download:** [`node_binary_hashes.csv`](node_binary_hashes.csv)

## How the hashes are produced

Node.js publishes SHA256 sums for its release *archives*, not for the `node` binary
inside them. The exception is Windows, where `node.exe` is published as a standalone file.

| Platform | Method |
|---|---|
| `win-x64`, `win-x86`, `win-arm64` | Read straight from each release's `SHASUMS256.txt`. Every release line ≥ 14 is covered. |
| `linux-x64`, `linux-arm64`, `darwin-x64`, `darwin-arm64` | Download the official `.tar.xz`, verify it against `SHASUMS256.txt`, then hash `bin/node` inside it. Covers releases from 2024-01-01 on. |

The `HashSource` column says which method produced each row.

## Columns

| Column | Example |
|---|---|
| `SHA256HashData` | `3f1c…` (lookup key) |
| `NodeVersion` | `22.12.0` |
| `NodeMajor` / `NodeMinor` / `NodePatch` | `22` / `12` / `0` |
| `NodePlatform` | `win-x64` |
| `NodeReleaseDate` | `2024-12-03` |
| `NodeLts` | `Jod` (empty for Current releases) |
| `HashSource` | `SHASUMS256 standalone node.exe` |

## Using it in CrowdStrike NGSIEM

Upload the CSV as a lookup file, then:

```
#event_simpleName=ProcessRollup2
| ImageFileName=/[\\\/]node(\.exe)?$/i
| match(file="node_binary_hashes.csv", field=SHA256HashData,
        include=[NodeVersion, NodeMajor, NodePlatform, NodeLts], strict=false)
| default(field=NodeVersion, value="unknown build")
| groupBy([NodeVersion, NodePlatform], function=count(aid, distinct=true, as=Hosts))
```

## What will not match

These builds are not the official binaries, so their hashes never appear here:

- `node:*-alpine` Docker images (compiled against musl)
- Distro packages (apt/dnf `nodejs`, NodeSource RPM/DEB) and Homebrew bottles
- Electron, VS Code and other apps that embed their own Node runtime

An `unknown build` result means "not an official nodejs.org binary". It doesn't mean
the binary is malicious.

## Automation

`.github/workflows/update-hashes.yml` runs daily at 06:17 UTC and can also be started
by hand (Actions → *Update Node.js binary hashes* → *Run workflow*). It:

1. Runs `scripts/node_hash_lookup.py`, reusing the committed `cache/` folder so only new
   releases are downloaded.
2. Refuses to commit if the row count dropped. That happens when nodejs.org fails
   part-way through a run.
3. Commits the CSV and cache only when something changed. The commit message lists the
   new versions.

## Running locally

Use the same arguments as the workflow, so your local CSV matches the published one:

```bash
python3 scripts/node_hash_lookup.py -o node_binary_hashes.csv --cache-dir cache \
    --archive-since 2024-01-01 \
    --platforms win-x64 win-x86 win-arm64 linux-x64 linux-arm64 darwin-x64 darwin-arm64
```

The first run downloads every Linux and macOS archive since 2024-01-01, which is many GB.
Later runs reuse `cache/` and only fetch new releases.

To change coverage, edit the arguments in the workflow. Widening is safe. Narrowing removes
rows, so the row-count guard blocks that run: regenerate the CSV locally and commit it in
the same commit as the change.
