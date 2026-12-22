import unittest

from package_versions import version_key


class TestVersionOrder(unittest.TestCase):
    def test_wren(self):
        self.assert_order("wren", ("1.0.0-a", "1.0.0-1", "1.0.0-1.2", "1.0.0", "1.0.1"))
        self.assert_same("wren", "1.0.0+a.00", "1.0.0+b.0")
        self.assert_invalid("wren", ("1.0.0-01", "1.0.0-1234567890", "1.0.0+", "1.0.0-α"))

    def test_heron(self):
        self.assert_order("heron", ("1.0.dev1", "1a1", "1.0b1", "1rc0", "1", "1.post1", "1!0"))
        self.assert_same("heron", "0!1.0.0rc3", "1rc3")
        self.assert_invalid("heron", ("1.0.0.0.0.0", "1.post01", "1.a1", "1rc1.post1"))

    def test_crane(self):
        self.assert_order("crane", ("1~rc1", "1", "1A", "1z", "1.0", "1+0", "2:0"))
        self.assert_order("crane", ("1-0~", "1-0", "1-0A", "1-A"))
        self.assert_same("crane", "0:0001.020-000", "1.20")
        self.assert_same("crane", "1-a", "1-a0")
        self.assert_invalid("crane", ("1.0000000000", "a1", "01:1", "1-1-1"))

    def assert_order(self, kind, values):
        keys = [version_key(kind, value) for value in values]
        for older, newer in zip(keys, keys[1:]):
            self.assertLess(older, newer)

    def assert_same(self, kind, first, second):
        self.assertEqual(version_key(kind, first), version_key(kind, second))

    def assert_invalid(self, kind, values):
        for value in values:
            with self.subTest(value=value), self.assertRaises(ValueError):
                version_key(kind, value)
