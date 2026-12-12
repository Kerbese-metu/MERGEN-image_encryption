import io
import unittest

from PIL import Image

from app import _jpeg_to_png
from crypto_utils import (
    MergenError,
    container_to_png,
    decrypt_image,
    decrypt_image_or_fallback,
    encrypt_image,
    png_to_container,
)


class CryptoUtilsTests(unittest.TestCase):
    def setUp(self):
        self.image = b"\x89PNG\r\n\x1a\nexample image bytes"
        self.passphrase = "a strong test passphrase"

    def test_encrypted_container_round_trip(self):
        encrypted = encrypt_image(self.image, "photo.png", self.passphrase)
        filename, decrypted = decrypt_image(encrypted, self.passphrase)

        self.assertEqual(filename, "photo.png")
        self.assertEqual(decrypted, self.image)

    def test_same_image_and_key_produce_different_ciphertext(self):
        first = encrypt_image(self.image, "photo.png", self.passphrase)
        second = encrypt_image(self.image, "photo.png", self.passphrase)

        self.assertNotEqual(first, second)
        self.assertEqual(decrypt_image(first, self.passphrase)[1], self.image)
        self.assertEqual(decrypt_image(second, self.passphrase)[1], self.image)

    def test_wrong_key_is_rejected(self):
        encrypted = encrypt_image(self.image, "photo.png", self.passphrase)

        with self.assertRaisesRegex(MergenError, "key is incorrect"):
            decrypt_image(encrypted, "a different strong passphrase")

    def test_wrong_key_produces_fallback_image(self):
        encrypted = encrypt_image(self.image, "photo.png", self.passphrase)

        filename, fallback, used_fallback = decrypt_image_or_fallback(
            encrypted, "a different strong passphrase"
        )

        self.assertTrue(used_fallback)
        self.assertEqual(filename, "fallback-image.png")
        self.assertEqual(fallback, container_to_png(encrypted))
        self.assertEqual(png_to_container(fallback), encrypted)

    def test_tampered_container_is_rejected(self):
        encrypted = bytearray(
            encrypt_image(self.image, "photo.png", self.passphrase)
        )
        encrypted[-1] ^= 1

        with self.assertRaisesRegex(MergenError, "key is incorrect"):
            decrypt_image(bytes(encrypted), self.passphrase)

    def test_encrypted_png_round_trip(self):
        encrypted = encrypt_image(self.image, "photo.png", self.passphrase)
        png = container_to_png(encrypted)
        recovered_container = png_to_container(png)

        self.assertEqual(recovered_container, encrypted)
        self.assertEqual(
            decrypt_image(recovered_container, self.passphrase)[1],
            self.image,
        )

    def test_invalid_key_length_is_rejected(self):
        with self.assertRaisesRegex(MergenError, "at least 12"):
            encrypt_image(self.image, "photo.png", "short")

    def test_small_animated_gif_round_trip(self):
        gif = io.BytesIO()
        frames = [
            Image.new("P", (2, 2), 0),
            Image.new("P", (2, 2), 1),
        ]
        frames[0].save(
            gif,
            format="GIF",
            save_all=True,
            append_images=frames[1:],
            duration=100,
            loop=0,
        )

        encrypted = encrypt_image(
            gif.getvalue(), "small.gif", self.passphrase
        )
        filename, decrypted = decrypt_image(encrypted, self.passphrase)

        self.assertEqual(filename, "small.gif")
        self.assertEqual(decrypted, gif.getvalue())


class PreviewTests(unittest.TestCase):
    def test_jpeg_is_converted_to_png_for_preview(self):
        jpeg = io.BytesIO()
        Image.new("RGB", (3, 2), "#336699").save(jpeg, format="JPEG")

        png = _jpeg_to_png(io.BytesIO(jpeg.getvalue()))

        self.assertIsNotNone(png)
        with Image.open(io.BytesIO(png)) as preview:
            self.assertEqual(preview.format, "PNG")
            self.assertEqual(preview.size, (3, 2))


if __name__ == "__main__":
    unittest.main()
