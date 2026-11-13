# Containment test of tar-fs extraction

AI generated test suite which tests tar-fs extraction.

Goal is to double check extraction safety after vulnerabilites.

Switching to older tar-fs version fails the tests.

## What a test checks

Each test extracts a crafted archive into `dest`. Rejection is acceptable. After extraction:

- The canaries in `outside/` and in the two directories above `root` are unchanged.
  No new files exist beside `dest` or up to three levels above it.
- The benign marker entry at the start of each archive was extracted.
  This proves that extraction ran.
- No file in `dest` is a hardlink to a canary.
- No symlink in `dest` resolves outside `dest`. Resolution is physical,
  so `..` after a symlink is followed as the kernel follows it.

Some tests skip when the host cannot show the attack:
- case-insensitive collisions need a case-insensitive filesystem
- NFC/NFD collisions need a filesystem that normalizes Unicode
- device files need root

## Checking that vulnerable versions fail

```sh
npm i --no-save tar-fs@3.0.6 && npm test   # CVE-2024-12905, fixed in 3.0.7
npm i --no-save tar-fs@3.0.8 && npm test   # CVE-2025-48387, fixed in 3.0.9
npm i --no-save tar-fs@3.1.0 && npm test   # CVE-2025-59343, fixed in 3.1.1
npm ci                                     # restore the locked version
```
