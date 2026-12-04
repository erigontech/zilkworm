# z6m versioning

A running node reports a real release version, not a container/image name.

## Scheme

`<release>[+<branch>.<rev-count>.<sha8>[.dirty]]` (semver; the `+` part is build metadata).

| build | string |
|---|---|
| release tag commit | `0.1.0-alpha.9` |
| port1 commit | `0.1.0-alpha.8+port1.1249.cc232859` |
| uncommitted tree | `0.1.0-alpha.8+zport-version.1249.cc232859.dirty` |
| no git, no stamp | `0.1.0-alpha.8+unknown` |

- The release number's single source is `PROJECT_VERSION` in CMakeLists.txt; git supplies the metadata.
- Build metadata is precedence-ignoring in semver, so every port1 commit ranks with its release base; the rev-count orders builds for humans.
- dirty = tracked files modified (`git diff-index --quiet HEAD`); untracked scratch does not count.

## What bumps what

| event | change | who |
|---|---|---|
| release cut | bump `PROJECT_VERSION`, tag `v0.1.0-alpha.N` on that port1 commit, push the tag | owner only — agents never tag, never push |
| port1 merge | nothing manual: the metadata moves with every commit | automatic |
| local/agent build | same, plus `.dirty` on an uncommitted tree | automatic |

## Plumbing

- `cmake/version_gen.cmake` runs as the `z6m_version` custom target on every make (write-if-changed, so no rebuild cascade) and generates `<build>/generated/version_gen.h`: `Z6M_PROJECT_VERSION`, `Z6M_VERSION_STRING`, `Z6M_VERSION_GIT_SHA`.
- Tag read: `git describe --exact-match --tags HEAD`, kept only if `^v[0-9]` — the bare tag (leading `v` stripped) becomes the whole version.
- The wsbuild mirror rsyncs `--exclude /.git`, so the remote build has no git: `wsbuild.sh` runs `tools/version.sh --write` before its rsync and the build reads `.version`; absent that, `+unknown`.
- Exposed by the node:
  - `z6m_node --version` → the string, exit 0.
  - startup log line `{"zilkworm":"<version>"}` — printed right after argument parsing, before any store open, so a node that fails to open still logs its version.
  - the dashboard feed parses that line into `snapshot.version`; `index.html` shows it in `#version` under the Zilkworm logo (falls back to the build tag).

## Release cut

1. Owner commits the `PROJECT_VERSION` bump on port1.
2. Owner tags that commit `v0.1.0-alpha.9` and pushes the tag to erigontech/zilkworm (where the releases live; z6m origin has no version tags today).
3. A build at that commit reports exactly `0.1.0-alpha.9`.

One-time setup: the zilkworm alpha tags are not fetched in local clones —
`git fetch zilkworm 'refs/tags/v0.1.0-alpha.*:refs/tags/v0.1.0-alpha.*'`.
They are not ancestors of port1, so `git describe` is never used; only the exact-match at HEAD reads a tag.

## Local tags v0.1.0 .. v0.16.0

These are intx's own tags (intx 0.1.0 ... 0.16.0), inherited with the intx history; none is an
ancestor of port1 and none can match (`--exact-match` at HEAD only). Do not delete them.

## Images (mkimage.sh)

- The image tag stays `z6m-node:<HEAD sha8>`; the version inside is the binary's baked string, so the dashboard reports the real version, not the image name.
- Remote builds: run `tools/version.sh --write` in the worktree before the build. Harness follow-up (main session): one line in `wsbuild.sh` before its rsync — `"$W/tools/version.sh" --write`.
- `.version` is a snapshot: re-run `--write` after new commits. Local builds ignore it while git works.

## Open questions (owner)

- Next release number: `0.1.0-alpha.9`?
- Tag home: erigontech/zilkworm only (today's releases), or also push tags to z6m origin?
- Land the `wsbuild.sh` one-liner in the harness?