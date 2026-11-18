# Containment test of tar-fs extraction

AI generated test suite which tests tar-fs extraction.

Goal is to double check extraction safety after vulnerabilites.

Switching to older tar-fs version fails the tests.

## Files

- `test/helpers.js`: builds archives, runs extraction, and holds the shared checks (`expectContained`, `listAll`).
- `test/escape.test.js`: plain path traversal, odd bytes in names, hardlink escapes, strip interplay, and a benign-archive sanity check.
- `test/symlink-escapes.test.js`: symlink escapes. Covers the symlink state left in `dest` (link-only tests), write isolation (no write outside `dest`), dangling symlinks, and the harmless `a/../b` case.
- `test/niche.test.js`: case-insensitive and Unicode collisions, device files, and other host-dependent cases.
- `patches/tar-fs+3.1.3.patch`: a local patch for tar-fs 3.1.3. See "Patch" below.

## What a test checks

Each test extracts a crafted archive into `dest`. Rejection is acceptable. After extraction:

- The canaries in `outside/` and in the two directories above `root` are unchanged.
  No new files exist beside `dest` or up to three levels above it.
- The benign marker entry at the start of each archive was extracted.
  This proves that extraction ran.
- No file in `dest` is a hardlink to a canary.
- No symlink in `dest` resolves outside `dest`. Resolution is physical,
  so `..` after a symlink is followed as the kernel follows it.

The write checks and the link check are separate. Write-isolation tests check only the
files written outside `dest` and the canaries, so a failure there means a write escaped.
Link-only tests check only the symlinks left in `dest`. A test can fail on the link check
without any write escaping.

Some tests skip when the host cannot show the attack:
- case-insensitive collisions need a case-insensitive filesystem
- NFC/NFD collisions need a filesystem that normalizes Unicode
- device files need root

## Patch

`patches/tar-fs+3.1.3.patch` changes `node_modules/tar-fs/index.js`. `npm ci` and `npm i` do not apply it. Apply it after installing, from the repository root:

```sh
git apply patches/tar-fs+3.1.3.patch
```

Remove it with `git apply -R patches/tar-fs+3.1.3.patch`. The patch header describes what it fixes and what it does not.

With the patch, the link-only tests pass. Without it, they fail on tar-fs 3.1.3.

## Checking that vulnerable versions fail

```sh
npm i --no-save tar-fs@3.0.6 && npm test   # CVE-2024-12905, fixed in 3.0.7
npm i --no-save tar-fs@3.0.8 && npm test   # CVE-2025-48387, fixed in 3.0.9
npm i --no-save tar-fs@3.1.0 && npm test   # CVE-2025-59343, fixed in 3.1.1
npm ci                                     # restore the locked version
```

Installing another version removes the patch. Apply the patch again after `npm ci` if you run the tests on 3.1.3.
