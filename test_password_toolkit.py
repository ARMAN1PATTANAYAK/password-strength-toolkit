"""Unit tests for Password Strength Toolkit."""

import unittest

import password_toolkit as pt


class TestPasswordToolkit(unittest.TestCase):
    def test_common_weak_password(self):
        result = pt.evaluate_password("password123")
        self.assertLess(result["score"], 40)
        self.assertIn(result["rating"], ("Very Weak", "Weak"))

    def test_patterns_detected(self):
        self.assertTrue(pt.has_repeated_run("hello!!!"))
        self.assertFalse(pt.has_repeated_run("he!!o"))
        self.assertTrue(pt.has_sequential_run("pass1234!"))
        self.assertTrue(pt.has_sequential_run("dcba99"))
        self.assertFalse(pt.has_sequential_run("x7#Km9$q"))

    def test_strong_generated_password(self):
        pw = pt.generate_password(18, True, True, True)
        self.assertEqual(len(pw), 18)
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))
        self.assertTrue(any(not c.isalnum() for c in pw))
        result = pt.evaluate_password(pw)
        self.assertGreaterEqual(result["score"], 75)

    def test_generate_passphrase(self):
        phrase = pt.generate_passphrase(4, "-", True)
        parts = phrase.split("-")
        self.assertEqual(len(parts), 5)
        self.assertTrue(parts[-1].isdigit())

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            pt.generate_password(4)
        with self.assertRaises(ValueError):
            pt.generate_passphrase(2)


if __name__ == "__main__":
    unittest.main()
