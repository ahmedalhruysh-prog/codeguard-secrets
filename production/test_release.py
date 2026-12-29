"""حالات فشل التحقق من حزم التوزيع."""
import tempfile
from pathlib import Path
import unittest
from release import FILES, MANIFEST, digest, manifest, verify


class Integrity(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in FILES:
            (self.root/name).write_bytes(b"fixture")
        self.listing = self.root/MANIFEST
        self.listing.write_bytes(manifest(self.root))
        self.trusted = digest(self.listing)
        verify(self.root, self.trusted)

    def test_substitution(self):
        (self.root/FILES[0]).write_bytes(b"other")
        with self.assertRaises(ValueError):
            verify(self.root, self.trusted)
        self.listing.write_bytes(manifest(self.root))
        with self.assertRaises(ValueError):
            verify(self.root, self.trusted)

    def test_links(self):
        p = self.root/FILES[1]
        p.unlink()
        p.symlink_to(FILES[0])
        with self.assertRaises(ValueError):
            verify(self.root, self.trusted)
        p.unlink()
        p.hardlink_to(self.root/FILES[0])
        with self.assertRaises(ValueError):
            verify(self.root, self.trusted)

    def test_extra(self):
        (self.root/"extra").touch()
        with self.assertRaises(ValueError):
            verify(self.root, self.trusted)


if __name__ == "__main__":
    unittest.main()
