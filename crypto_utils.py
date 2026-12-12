import json
import math
import os
import struct
import zlib
from pathlib import PurePath

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


MAGIC = b"MRGEN001"
HEADER_SIZE = 40
TAG_SIZE = 16
SALT_SIZE = 16
NONCE_SIZE = 12
PBKDF2_ITERATIONS = 600_000
MAX_IMAGE_BYTES = 10 * 1024 * 1024
MAX_CONTAINER_BYTES = MAX_IMAGE_BYTES + 4096
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
SUPPORTED_IMAGE_EXTENSIONS = {
    ".avif",
    ".bmp",
    ".gif",
    ".heic",
    ".heif",
    ".jpeg",
    ".jpg",
    ".png",
    ".tif",
    ".tiff",
    ".webp",
}


class MergenError(ValueError):
    """An invalid key, image, or encrypted file shown to the user."""


class WrongKeyError(MergenError):
    """The key does not authenticate this encrypted container."""


def _validate_passphrase(passphrase):
    if len(passphrase) < 12:
        raise MergenError("Use a passphrase with at least 12 characters.")
    if len(passphrase) > 1024:
        raise MergenError("Passphrases must be 1024 characters or shorter.")


def _derive_key(passphrase, salt):
    kdf = PBKDF2HMAC(
        algorithm=SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def _make_header(salt, nonce, ciphertext_size):
    return MAGIC + salt + nonce + struct.pack(">I", ciphertext_size)


def _read_container_size(data):
    if len(data) < HEADER_SIZE + TAG_SIZE:
        raise MergenError(
            "This file is too small to be a MERGEN encrypted image."
        )
    if data[:len(MAGIC)] != MAGIC:
        raise MergenError("This is not a MERGEN encrypted file.")

    ciphertext_size = struct.unpack_from(">I", data, HEADER_SIZE - 4)[0]
    if ciphertext_size < TAG_SIZE:
        raise MergenError("The encrypted file header is invalid.")

    container_size = HEADER_SIZE + ciphertext_size
    if container_size > MAX_CONTAINER_BYTES + HEADER_SIZE:
        raise MergenError(
            "The encrypted file is larger than this app supports."
        )
    if len(data) != container_size:
        raise MergenError(
            "The encrypted file is incomplete or has been modified."
        )
    return container_size


def encrypt_image(image_data, filename, passphrase):
    _validate_passphrase(passphrase)
    if not image_data:
        raise MergenError("The selected image is empty.")
    if len(image_data) > MAX_IMAGE_BYTES:
        raise MergenError("Images must be 10 MB or smaller.")

    safe_name = PurePath(filename.replace("\\", "/")).name
    if PurePath(safe_name).suffix.lower() not in SUPPORTED_IMAGE_EXTENSIONS:
        raise MergenError("Choose a supported image file.")

    metadata = json.dumps(
        {"filename": safe_name},
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")
    if len(metadata) > 65_535:
        raise MergenError("The image filename is too long.")

    plaintext = struct.pack(">H", len(metadata)) + metadata + image_data
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    header = _make_header(salt, nonce, len(plaintext) + TAG_SIZE)
    key = _derive_key(passphrase, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, header)
    return header + ciphertext


def decrypt_image(container, passphrase):
    _validate_passphrase(passphrase)
    _read_container_size(container)

    salt = container[len(MAGIC):len(MAGIC) + SALT_SIZE]
    nonce_start = len(MAGIC) + SALT_SIZE
    nonce = container[nonce_start:nonce_start + NONCE_SIZE]
    header = container[:HEADER_SIZE]
    ciphertext = container[HEADER_SIZE:]
    key = _derive_key(passphrase, salt)

    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, header)
    except InvalidTag:
        raise WrongKeyError(
            "The key is incorrect, or the encrypted image was changed."
        ) from None

    if len(plaintext) < 2:
        raise MergenError("The decrypted image metadata is invalid.")

    metadata_size = struct.unpack_from(">H", plaintext)[0]
    metadata_end = 2 + metadata_size
    if metadata_end > len(plaintext):
        raise MergenError("The decrypted image metadata is incomplete.")

    try:
        metadata = json.loads(plaintext[2:metadata_end].decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise MergenError("The decrypted image metadata is invalid.") from None

    filename = metadata.get("filename") if isinstance(metadata, dict) else None
    if not isinstance(filename, str):
        raise MergenError("The decrypted image filename is invalid.")
    filename = PurePath(filename.replace("\\", "/")).name
    if PurePath(filename).suffix.lower() not in SUPPORTED_IMAGE_EXTENSIONS:
        raise MergenError("The decrypted file is not a supported image.")

    image_data = plaintext[metadata_end:]
    if not image_data or len(image_data) > MAX_IMAGE_BYTES:
        raise MergenError("The decrypted image size is invalid.")
    return filename, image_data


def decrypt_image_or_fallback(container, passphrase):
    try:
        filename, image_data = decrypt_image(container, passphrase)
        return filename, image_data, False
    except WrongKeyError:
        return "fallback-image.png", container_to_png(container), True


def _png_chunk(chunk_type, data):
    checksum = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return (
        struct.pack(">I", len(data))
        + chunk_type
        + data
        + struct.pack(">I", checksum)
    )


def container_to_png(container):
    container_size = _read_container_size(container)
    pixel_count = (container_size + 2) // 3
    width = math.ceil(math.sqrt(pixel_count))
    height = (pixel_count + width - 1) // width
    row_size = width * 3
    padded = container + bytes(width * height * 3 - container_size)

    scanlines = bytearray(height * (row_size + 1))
    for row in range(height):
        source_start = row * row_size
        target_start = row * (row_size + 1)
        scanlines[target_start] = 0
        scanlines[target_start + 1:target_start + row_size + 1] = padded[
            source_start:source_start + row_size
        ]

    image_header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        PNG_SIGNATURE
        + _png_chunk(b"IHDR", image_header)
        + _png_chunk(b"IDAT", zlib.compress(scanlines, level=1))
        + _png_chunk(b"IEND", b"")
    )


def _paeth_predictor(left, above, upper_left):
    estimate = left + above - upper_left
    left_distance = abs(estimate - left)
    above_distance = abs(estimate - above)
    upper_left_distance = abs(estimate - upper_left)
    if (
        left_distance <= above_distance
        and left_distance <= upper_left_distance
    ):
        return left
    if above_distance <= upper_left_distance:
        return above
    return upper_left


def _unfilter_row(row, previous_row, filter_type, bytes_per_pixel):
    reconstructed = bytearray(row)
    for index in range(len(reconstructed)):
        left = (
            reconstructed[index - bytes_per_pixel]
            if index >= bytes_per_pixel
            else 0
        )
        above = previous_row[index] if previous_row is not None else 0
        upper_left = (
            previous_row[index - bytes_per_pixel]
            if previous_row is not None and index >= bytes_per_pixel
            else 0
        )

        if filter_type == 1:
            predictor = left
        elif filter_type == 2:
            predictor = above
        elif filter_type == 3:
            predictor = (left + above) // 2
        elif filter_type == 4:
            predictor = _paeth_predictor(left, above, upper_left)
        elif filter_type == 0:
            predictor = 0
        else:
            raise MergenError("This encrypted PNG uses an unsupported format.")

        reconstructed[index] = (reconstructed[index] + predictor) & 0xFF
    return reconstructed


def png_to_container(png_data):
    if len(png_data) > MAX_CONTAINER_BYTES + 1024 * 1024:
        raise MergenError(
            "The encrypted PNG is larger than this app supports."
        )
    if not png_data.startswith(PNG_SIGNATURE):
        raise MergenError("Choose a MERGEN encrypted PNG or .mrg file.")

    offset = len(PNG_SIGNATURE)
    image_header = None
    compressed_rows = bytearray()
    saw_image_data = False
    saw_end = False

    while offset < len(png_data):
        if offset + 12 > len(png_data):
            raise MergenError("The encrypted PNG is incomplete.")
        chunk_size = struct.unpack_from(">I", png_data, offset)[0]
        offset += 4
        chunk_type = png_data[offset:offset + 4]
        offset += 4
        chunk_end = offset + chunk_size
        if chunk_end + 4 > len(png_data):
            raise MergenError("The encrypted PNG is incomplete.")
        chunk_data = png_data[offset:chunk_end]
        expected_crc = struct.unpack_from(">I", png_data, chunk_end)[0]
        actual_crc = zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF
        if expected_crc != actual_crc:
            raise MergenError("The encrypted PNG is damaged.")
        offset = chunk_end + 4

        if chunk_type == b"IHDR":
            if image_header is not None or chunk_size != 13:
                raise MergenError("The encrypted PNG header is invalid.")
            image_header = struct.unpack(">IIBBBBB", chunk_data)
        elif chunk_type == b"IDAT":
            if image_header is None or saw_end:
                raise MergenError("The encrypted PNG structure is invalid.")
            saw_image_data = True
            compressed_rows.extend(chunk_data)
        elif chunk_type == b"IEND":
            if chunk_size != 0:
                raise MergenError("The encrypted PNG end marker is invalid.")
            saw_end = True
            break
        elif chunk_type[0] & 0x20:
            continue
        else:
            raise MergenError("The encrypted PNG uses an unsupported format.")

    if (
        not saw_end
        or offset != len(png_data)
        or not saw_image_data
        or image_header is None
    ):
        raise MergenError(
            "The encrypted PNG is incomplete or has been modified."
        )

    (
        width,
        height,
        bit_depth,
        color_type,
        compression,
        filtering,
        interlace,
    ) = image_header
    if (
        width == 0
        or height == 0
        or width * height > (MAX_CONTAINER_BYTES + 2) // 3
        or bit_depth != 8
        or color_type not in (2, 6)
        or compression != 0
        or filtering != 0
        or interlace != 0
    ):
        raise MergenError(
            "This PNG is not a supported MERGEN encrypted image."
        )

    channels = 3 if color_type == 2 else 4
    bytes_per_pixel = channels
    row_size = width * channels
    expected_size = height * (row_size + 1)
    try:
        decompressor = zlib.decompressobj()
        raw_rows = decompressor.decompress(compressed_rows, expected_size + 1)
    except zlib.error:
        raise MergenError("The encrypted PNG image data is damaged.") from None
    if (
        len(raw_rows) != expected_size
        or not decompressor.eof
        or decompressor.unused_data
        or decompressor.unconsumed_tail
    ):
        raise MergenError(
            "The encrypted PNG image data is incomplete or modified."
        )

    rgb_pixels = bytearray(width * height * 3)
    previous_row = None
    output_offset = 0
    input_offset = 0
    for _ in range(height):
        filter_type = raw_rows[input_offset]
        input_offset += 1
        row = _unfilter_row(
            raw_rows[input_offset:input_offset + row_size],
            previous_row,
            filter_type,
            bytes_per_pixel,
        )
        input_offset += row_size
        if color_type == 2:
            rgb_pixels[output_offset:output_offset + width * 3] = row
            output_offset += width * 3
        else:
            for pixel_offset in range(0, row_size, 4):
                rgb_pixels[output_offset:output_offset + 3] = row[
                    pixel_offset:pixel_offset + 3
                ]
                output_offset += 3
        previous_row = row

    if len(rgb_pixels) < HEADER_SIZE:
        raise MergenError("The encrypted PNG does not contain a MERGEN image.")
    if rgb_pixels[:len(MAGIC)] != MAGIC:
        raise MergenError("This is not a MERGEN encrypted PNG.")

    ciphertext_size = struct.unpack_from(">I", rgb_pixels, HEADER_SIZE - 4)[0]
    container_size = HEADER_SIZE + ciphertext_size
    if (
        ciphertext_size < TAG_SIZE
        or container_size > MAX_CONTAINER_BYTES + HEADER_SIZE
        or container_size > len(rgb_pixels)
    ):
        raise MergenError("The encrypted PNG image data is invalid.")

    pixel_count = (container_size + 2) // 3
    expected_width = math.ceil(math.sqrt(pixel_count))
    expected_height = (pixel_count + expected_width - 1) // expected_width
    if width != expected_width or height != expected_height:
        raise MergenError("The encrypted PNG has been resized or modified.")

    padding = rgb_pixels[container_size:]
    if any(padding):
        raise MergenError("The encrypted PNG has been modified.")
    return bytes(rgb_pixels[:container_size])
