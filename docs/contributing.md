# Contributing

## sunaba and machopo

sunaba was written as a crate of [machopo](https://github.com/wusyong/machopo), the browser whose renderer it sandboxes, and moved out to stand on its own; the reasons for most of its lines are in machopo's history (`git log -- crates/sunaba` there, up to the commit this repository's first one names). machopo depends on its crates.io release, which machopo's `Cargo.lock` pins, and commits only released versions.

The policies stay with the programs: machopo's renderer's is in its `shell` (`renderer_sandbox`), and so are the tests that start the real renderer under it. A change here goes:

1. Change, test and check it here (below), on every operating system it touches.
2. To try it in machopo before it is released, patch machopo's dependency to this checkout, kept next to machopo's (`<some directory>/third_party/sunaba`), in a `.cargo/config.toml` in `<some directory>/` (machopo's own is committed; a path there is from `<some directory>/`):

   ```toml
   [patch.crates-io]
   sunaba = { path = "third_party/sunaba" }
   ```

   and run machopo's tests of what uses it (`renderer_sandbox_*`, `ipc`). It patches every checkout of machopo in that directory, and changes machopo's `Cargo.lock` while it is there: don't commit that.
3. Push it to `main` and wait for CI to pass on all three.
4. Release it ([Releasing](#releasing)). In machopo, take the patch out, run `cargo update -p sunaba` (for a new second number, raise the workspace's `sunaba = "0.x"` first), and commit the lock in the same change as whatever uses the release.

## Releasing

A release is a commit on `main` that CI has passed, published by a person with their own crates.io token (`cargo login`):

1. Raise `version` in `Cargo.toml`: the third number for a change that keeps the API (0.1.0 to 0.1.1), the second for one that doesn't (0.1 to 0.2). `Cargo.lock` follows on the next build.
2. `cargo publish --dry-run`: it packages the crate and builds the package on its own, on the operating system it runs on (CI builds the other two from the repository, not from the package).
3. Push, wait for CI, then `cargo publish`; tag the commit `v<version>` and push the tag.
4. docs.rs builds the docs for the three targets in `[package.metadata.docs.rs]`: see that each module's page is there.

A release can't be taken back, only yanked (`cargo yank`). crates.io shows the README in the package, so a change to it shows there with the next release.

## Rules

- **`unsafe` only at the crate's root's say-so**: `Cargo.toml` denies `unsafe_code` and only `src/lib.rs` allows it back (`sanity.py unsafe`). Every `unsafe` block and `unsafe impl` has a `// SAFETY:` comment (clippy's `undocumented_unsafe_blocks`); every file with `unsafe` has its rows in [`soundness.md`](soundness.md)'s table (`sanity.py unsafe`), and a change to an argument changes its row. Read `soundness.md`'s "Reviewing a change" before changing what it lists.
- **The mechanism, not a policy**: the crate says what a policy can be and enters it, and holds no program's choices (Chromium's `sandbox/` and `sandbox/policy/`). What a program needs goes in that program.
- **Integration tests are modules of `tests/it/`** (a file, and a `mod` line in `main.rs`), not files right under `tests/`: each of those is a binary of its own to link (`sanity.py tests`).
- **Every text file is LF** (`.gitattributes`): tools and scripts that write files write LF (Python's `newline='\n'`).
- **New behaviour has a test**, and a **mutation test**: break the implementation, see a test fail, put it back. What no test catches gets one, or is written in [`testing.md`](testing.md): an equivalent mutation and why, or a thing the tests can't hold and what holds it instead.
- **The toolchain** is pinned in `rust-toolchain.toml`, with the crate's `rust-version`; raise both together. machopo and elise pin the same one, and the three move together.
- Comments say why, in English, as the code around them does; names follow the operating system's and Chromium's where there is one.

### Integer overflow is spelled out

`Cargo.toml` turns on clippy's `arithmetic_side_effects`, `cast_possible_truncation`, `cast_sign_loss` and `cast_possible_wrap`: `+`, `-`, `*`, `/`, `%`, `<<` and an `as` that may lose data are written in a form that says what overflow does. In debug overflow panics, and in release it wraps silently; neither is what's wanted.

| Use | Write |
| --- | --- |
| Sizes, buffers, offsets | `checked_*`, and an error when it fails |
| Counts, statistics | `saturating_*`, or `wrapping_*` where wrapping is fine |
| Integer to integer | `From` where it fits; `try_from` where it may not, and then what to do when it doesn't |
| Proved not to overflow | First try to rewrite it; what can't be is `#[expect(..., reason)]` |

- **An exception** is always `#[expect(lint, reason = "...")]`, never `#[allow]`: once the code changes and nothing overflows there any more, `expect` says so. The reason says why it can't overflow, so that a reader can check it right there (`reason = "i < items.len(), so i + 1 <= len"`).
- **Tests are exempt**: the library's and each binary's root has `#![cfg_attr(test, allow(..., reason = "tests"))]`, and each integration test root `#![allow(..., reason = "tests")]` (`sanity.py numerics`).
- **An atomic integer's `fetch_add`** is refused by `clippy.toml`'s `disallowed-methods`: a method call, which the lints don't see wrap.
- **What the lints don't see** is for you to watch: `pow`, `abs`, `Iterator::sum` and `product`, atomic `fetch_sub`, `Duration::from_secs_f64`.

## Before a change is done

```sh
cargo test
cargo test --no-default-features
cargo clippy --all-targets -- -D warnings
cargo clippy --no-default-features --all-targets -- -D warnings
cargo fmt --check
python3 scripts/sanity.py unsafe
python3 scripts/sanity.py tests
python3 scripts/sanity.py numerics
```

On each operating system the change touches: the modules are per system, so a build on one doesn't compile another's. CI runs all of them on Linux, macOS and Windows.
