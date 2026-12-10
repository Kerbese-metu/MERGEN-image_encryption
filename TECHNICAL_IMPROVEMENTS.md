# Technical improvements

This branch records technical changes worth considering before the next
release. It is a design and review list, not a statement that these changes
have been implemented.

## Security and cryptography

- Add an explicit format version to the encrypted container header. The
  current `MRGEN001` magic identifies the format, but a versioned header would
  make future KDF, cipher, metadata, or size changes safer to introduce.
- Keep KDF parameters in a versioned, authenticated part of the container.
  This would allow a future iteration-count change without making older files
  impossible to decrypt.
- Evaluate whether PBKDF2-HMAC-SHA-256 iteration count should be benchmarked
  at startup or build time. A fixed count is predictable, but it may become
  too weak or too slow as hardware changes.
- Consider a memory-hard KDF such as Argon2 for new container versions. This
  would require a compatibility path for existing `MRGEN001` files.
- Document the threat model and explicitly distinguish password security,
  file integrity, and identity/authentication claims.
- Avoid keeping passphrases in `tk.StringVar` longer than necessary. Review
  whether the UI can clear key values after operations without harming
  expected user behavior.

## Container format and file handling

- Separate container parsing, cryptography, and PNG embedding into smaller
  modules. This would make format invariants easier to review and test.
- Add a formal container specification with byte offsets, limits, and
  compatibility rules. The current constants and parsing code should be
  reviewed against that specification.
- Validate image bytes by content as well as filename extension. The app
  intentionally preserves original bytes, but a filename-only extension check
  can accept mislabeled or malformed files.
- Define a maximum decoded image dimension and decompression budget for
  Pillow previews. File-size limits alone do not prevent a valid JPEG from
  requiring excessive memory to decode.
- Decide whether `MAX_CONTAINER_BYTES` and `MAX_IMAGE_BYTES` should be
  configurable constants or a documented fixed product policy.
- Add malformed-container and malformed-PNG fuzz tests. The parser already
  rejects many invalid cases, but fuzzing would find edge cases in offsets,
  chunk sizes, and decompression.

## Preview and image support

- Move JPEG conversion into a dedicated preview service that can return an
  explicit error reason. The current fallback treats unsupported and damaged
  JPEGs as the same unavailable-preview result.
- Preserve the original JPEG orientation using Pillow's EXIF transpose behavior,
  and add tests for JPEGs with EXIF orientation metadata.
- Consider using Pillow for all preview formats instead of relying on Tkinter
  support. This would make preview behavior more consistent, but it would also
  require testing for animated GIF behavior and memory use.
- Decide whether animated GIF previews should display animation or only a
  static frame. The current Tkinter path may differ by Tk installation.
- Use a bounded preview dimension and avoid decoding full-resolution images
  solely to create a thumbnail. Pillow can create thumbnails more efficiently,
  but the current flow should be benchmarked first.

## UI architecture and reliability

- Separate UI state from encryption/decryption operations so core behavior can
  be tested without creating a Tk window.
- Replace repeated UI callbacks with a small operation/result model. This
  would reduce the risk that worker-thread results and UI state become
  inconsistent.
- Define cancellation behavior for long-running encryption and decryption.
  Worker threads currently perform the operation, but the UI should state
  whether closing the app or choosing another file cancels or waits.
- Add explicit handling for worker-thread failures so unexpected exceptions
  cannot leave buttons disabled or status values stale.
- Keep the UI responsive for large images, but benchmark the 10 MB limit and
  avoid duplicating image bytes unnecessarily in worker and callback paths.
- Add tests for file selection, save dialogs, preview fallback, and animated
  GIF behavior with a headless Tk strategy or a small UI adapter.

## Testing and release engineering

- Run the test suite in CI on supported Python versions. The README currently
  says Python 3.10 or later, while CI should confirm the actual supported
  range.
- Add tests that verify exact source-byte preservation for JPEG, PNG, GIF,
  BMP, TIFF, WebP, AVIF, HEIC, and HEIF fixtures.
- Add tests for wrong-key, tampering, truncated files, oversized files,
  malformed metadata, and unsupported filename extensions.
- Add a build smoke test that creates the Windows executable and launches it
  with a short timeout.
- Pin build dependencies more precisely or generate a lock file for
  reproducible builds. Runtime dependency ranges are useful, but portable
  builds should be reproducible enough to audit.
- Add a release checklist covering KDF compatibility, encrypted-file
  compatibility, Windows executable smoke tests, and sample-file round trips.

## Code organization

- Split `app.py` into UI, preview, and worker modules as it continues to grow.
- Split `crypto_utils.py` into container parsing, KDF/AES operations, and PNG
  embedding modules if the format continues to expand.
- Add type annotations to public functions and data structures. This would
  clarify byte/str boundaries and make malformed input handling easier to
  review.
- Add module-level comments only where format or security invariants are not
  obvious. Prefer executable tests and named constants over explanatory
  comments for ordinary code.

