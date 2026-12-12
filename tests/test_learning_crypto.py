import unittest

from learning_crypto import (
    LearningCryptoError,
    WrongKeyError,
    decrypt,
    encrypt,
)


class LearningCryptoTests(unittest.TestCase):
    def setUp(self):
        self.plaintext = b"Learn cryptography by building one layer at a time."
        self.passphrase = "a strong learning passphrase"

    def test_round_trip(self):
        container = encrypt(self.plaintext, self.passphrase)

        self.assertEqual(decrypt(container, self.passphrase), self.plaintext)

    def test_same_plaintext_and_key_produce_different_containers(self):
        first = encrypt(self.plaintext, self.passphrase)
        second = encrypt(self.plaintext, self.passphrase)

        self.assertNotEqual(first, second)

    def test_wrong_key_is_rejected(self):
        container = encrypt(self.plaintext, self.passphrase)

        with self.assertRaises(WrongKeyError):
            decrypt(container, "a different learning passphrase")

    def test_tampered_container_is_rejected(self):
        container = bytearray(encrypt(self.plaintext, self.passphrase))
        container[-1] ^= 1

        with self.assertRaises(WrongKeyError):
            decrypt(bytes(container), self.passphrase)

    def test_short_passphrase_is_rejected(self):
        with self.assertRaises(LearningCryptoError):
            encrypt(self.plaintext, "short")


if __name__ == "__main__":
    unittest.main()
