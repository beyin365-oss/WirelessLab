import unittest

from wireless.password_assessment import assess_password_strength


class PasswordAssessmentTests(unittest.TestCase):

    def test_strong_password(self):
        result = assess_password_strength("R7!vQ2#mL9@xP4")
        self.assertEqual(result["status"], "ASSESSED")
        self.assertEqual(result["rating"], "STRONG")

    def test_common_password(self):
        result = assess_password_strength("password123")
        self.assertIn("COMMON_PASSWORD", result["findings"])

    def test_short_password(self):
        result = assess_password_strength("abc")
        self.assertIn("TOO_SHORT", result["findings"])

    def test_repeated_characters(self):
        result = assess_password_strength("aaaaaaaaaaaa")
        self.assertIn("REPEATED_CHARACTER", result["findings"])
        self.assertEqual(result["rating"], "WEAK")

    def test_sequential_pattern(self):
        result = assess_password_strength("abcd!X9")
        self.assertIn("SEQUENTIAL_PATTERN", result["findings"])

    def test_password_is_not_returned(self):
        secret = "PrivateTest!9284"
        result = assess_password_strength(secret)
        self.assertNotIn(secret, str(result))
        self.assertFalse(result["password_disclosed"])

    def test_invalid_input(self):
        self.assertEqual(
            assess_password_strength(None)["status"],
            "INVALID_INPUT",
        )


if __name__ == "__main__":
    unittest.main()
