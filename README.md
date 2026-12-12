# MERGEN

MERGEN is a small, offline desktop app for encrypting and decrypting image
files. It is built with Python's included Tkinter UI toolkit and the
`cryptography` package. It does not need a website, account, domain, or network
connection; images and keys are processed on your computer.

## What it does

- Choose an image and enter a secret key, or generate a random key in the app.
- Press **Enter** in the key field or select **Encrypt** to encrypt the image.
- See the source and encrypted preview in the large left-hand panel. After
  encryption or decryption, the image changes with a short left-to-right wipe.
- Use the small preview in the lower-right corner to switch between the source
  and encrypted image when both can be previewed.
- Use the **Decrypt** tab with the same key to recover the original image, then
  save it to a chosen location.
- Switch between dark and light appearance from the top of the window.
- Save an encrypted `.mrg` file for dependable recovery, or save an optional
  noisy PNG for use as an image.

MERGEN does not upload, publish, or host files. It does not create user
accounts or prove that someone is a genuine member of a group.

## Preview support

MERGEN uses Tkinter's built-in image support, with Pillow as a fallback for
JPEG previews. PNG and GIF can be previewed by Tkinter directly; JPEG files are
converted to PNG in memory before previewing. WebP and other formats may not
preview on a given system, but the original file can still be encrypted and
recovered. The preview capability can vary with the Python/Tk installation.

## Run from source

Install Python 3.10 or later with Tkinter. In PowerShell, from the project
folder, install the runtime dependency and start the app:

```powershell
python -m pip install -r requirements.txt
python app.py
```

If `python` is not the Python installation you intend to use, replace it with
the full path to that interpreter. On Windows, Tkinter is included with the
standard python.org installer when the Tcl/Tk option is selected.

## Build a portable Windows executable

On a Windows x64 computer with Python and Tkinter installed, run:

```powershell
.\build_windows.ps1
```

The script installs the packages listed in `requirements-build.txt` and runs
PyInstaller in one-file, windowed mode. When it completes, the portable app is
at `dist\Mergen.exe`. The executable bundles Python and the app dependencies,
so a recipient does not need to install Python. The build is Windows-specific;
it is not a macOS, Linux, or Raspberry Pi executable.

## Encryption and keys

- Image contents and the original filename are encrypted together using
  **AES-256-GCM**. GCM also detects an incorrect key or modified encrypted data.
- The entered key is converted to an AES key using
  **PBKDF2-HMAC-SHA-256**, a fresh random 16-byte salt, and 600,000 iterations.
- If a key does not match during app decryption, MERGEN creates a fallback
  noisy PNG instead of showing a "wrong key" error. The fallback is not the
  original image; save it only if that result is wanted.
- Every encryption uses a fresh random 12-byte nonce as well as a fresh salt.
  Consequently, encrypting the same image with the same key produces different
  ciphertext each time. This randomness is intentional; deterministic
  ciphertext would reveal when the same image is reused.
- Keys must be 12 to 1,024 characters. A longer, unique passphrase is safer
  than a short or reused password. **Generate** creates a random key; save it
  securely, because MERGEN cannot recover a lost key.
- Anyone who has a shared key can decrypt the images and create other valid
  encrypted images. A shared key is not proof of identity or membership. Share
  keys privately and only with people you trust.
- The image is encrypted locally, but someone who obtains the encrypted file
  can try guesses against a weak passphrase offline. Encryption does not make
  a weak password safe.

## Output formats and limitations

### `.mrg` encrypted file

This is the recommended format for keeping or transferring encrypted images.
It contains the image encrypted in a MERGEN container and is not an ordinary
viewable image. Select it from the **Decrypt** tab to recover the original.

### Noisy PNG

The optional PNG encodes the encrypted container into RGB pixels so it can be
used where an image file is required. It does not expose the original image
without the key, but it is an encoding of the encrypted data, not a way to
authenticate a profile or conceal that the image contains encoded information.

Many profile sites resize, recompress, or otherwise alter uploaded images.
These changes can destroy the encoded data and make the PNG impossible to
decrypt. Keep the matching `.mrg` file. QR export is not included: a single QR
code cannot hold a typical full-size encrypted image, and a multi-code system
would require a compatible scanner and additional workflow.

### Image size and types

The app accepts image files up to 10 MB. It preserves the original bytes rather
than resizing or recompressing the image. Supported file extensions are PNG,
JPG/JPEG, GIF, BMP, TIFF, WebP, AVIF, HEIC, and HEIF; whether a format can be
previewed depends on Tkinter support, but encryption and decryption do not
require a preview.

## Project files

- `app.py` — desktop interface, file selection, previews, and save actions
- `crypto_utils.py` — encryption container, AES-GCM operations, and PNG
  encoding/decoding
- `tests/test_crypto_utils.py` — focused tests for encryption and file formats
- `requirements.txt` — runtime dependency
- `requirements-build.txt` — dependencies for producing the portable build
- `build_windows.ps1` — Windows executable build script

## Run tests

From the project folder:

```powershell
python -m unittest discover -s tests -v
```
