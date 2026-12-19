"""Tests for ppm2png.py. Fixtures are generated in a temp directory, never committed."""

from __future__ import annotations

import os
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ppm2png  # noqa: E402


def ppm(w: int, h: int, pixels: bytes, maxval: int = 255, magic: bytes = b"P6") -> bytes:
    return magic + f"\n{w} {h}\n{maxval}\n".encode() + pixels


def decode_png(png: bytes) -> tuple[int, int, bytes]:
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    pos, idat, w, h = 8, b"", 0, 0
    while pos < len(png):
        (n,) = struct.unpack(">I", png[pos : pos + 4])
        kind, body = png[pos + 4 : pos + 8], png[pos + 8 : pos + 8 + n]
        (crc,) = struct.unpack(">I", png[pos + 8 + n : pos + 12 + n])
        assert crc == zlib.crc32(kind + body) & 0xFFFFFFFF
        if kind == b"IHDR":
            w, h, depth, ctype, _, _, _ = struct.unpack(">IIBBBBB", body)
            assert (depth, ctype) == (8, 2)
        elif kind == b"IDAT":
            idat += body
        pos += 12 + n
    raw = zlib.decompress(idat)
    out = bytearray()
    for y in range(h):
        row = raw[y * (w * 3 + 1) : (y + 1) * (w * 3 + 1)]
        assert row[0] == 0
        out += row[1:]
    return w, h, bytes(out)


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.dir = Path(self._td.name)

    def write(self, name: str, data: bytes) -> Path:
        p = self.dir / name
        p.write_bytes(data)
        return p


class ParseTests(Base):
    def test_round_trip(self) -> None:
        px = bytes(range(256)) * 3  # 256 pixels
        src = self.write("a.ppm", ppm(16, 16, px))
        dst = self.dir / "a.png"
        self.assertEqual(ppm2png.convert(src, dst), (16, 16))
        self.assertEqual(decode_png(dst.read_bytes()), (16, 16, px))

    def test_wrong_magic(self) -> None:
        with self.assertRaisesRegex(ppm2png.PpmError, "P6"):
            ppm2png.parse_ppm(ppm(1, 1, b"\0\0\0", magic=b"P3"))

    def test_maxval_65535(self) -> None:
        with self.assertRaisesRegex(ppm2png.PpmError, "maxval"):
            ppm2png.parse_ppm(ppm(1, 1, b"\0" * 6, maxval=65535))

    def test_oversize(self) -> None:
        for w, h in ((1921, 10), (10, 1201), (0, 10), (10, 0)):
            with self.assertRaisesRegex(ppm2png.PpmError, "dimensions"):
                ppm2png.parse_ppm(ppm(w, h, b"\0" * 30))

    def test_max_size_ok(self) -> None:
        w, h, _ = ppm2png.parse_ppm(ppm(1920, 1200, b"\0" * (1920 * 1200 * 3)))
        self.assertEqual((w, h), (1920, 1200))

    def test_truncated(self) -> None:
        with self.assertRaisesRegex(ppm2png.PpmError, "truncated"):
            ppm2png.parse_ppm(ppm(4, 4, b"\0" * 47))

    def test_trailing_bytes(self) -> None:
        with self.assertRaisesRegex(ppm2png.PpmError, "trailing"):
            ppm2png.parse_ppm(ppm(4, 4, b"\0" * 49))

    def test_huge_claim_without_data(self) -> None:
        with self.assertRaisesRegex(ppm2png.PpmError, "dimensions"):
            ppm2png.parse_ppm(b"P6\n999999 999999\n255\n")
        with self.assertRaisesRegex(ppm2png.PpmError, "malformed"):
            ppm2png.parse_ppm(b"P6\n" + b"9" * 40 + b" 1\n255\n")

    def test_malformed_header(self) -> None:
        for data in (b"P6", b"P6\n4 4\n", b"P6\n4 x\n255\n", b"P6\n4 4\n255"):
            with self.assertRaises(ppm2png.PpmError):
                ppm2png.parse_ppm(data)

    def test_input_limits(self) -> None:
        with self.assertRaisesRegex(ppm2png.PpmError, "regular"):
            ppm2png.read_input(self.dir)
        big = self.write("big.ppm", b"\0" * (ppm2png.MAX_FILE_BYTES + 1))
        with self.assertRaisesRegex(ppm2png.PpmError, "limit"):
            ppm2png.read_input(big)
        with self.assertRaisesRegex(ppm2png.PpmError, "stat"):
            ppm2png.read_input(self.dir / "missing.ppm")


class PathTests(Base):
    def setUp(self) -> None:
        super().setUp()
        self.src = self.write("a.ppm", ppm(1, 1, b"\1\2\3"))

    def test_extension(self) -> None:
        with self.assertRaisesRegex(ppm2png.PpmError, r"\.png"):
            ppm2png.convert(self.src, self.dir / "a.jpg")
        self.assertFalse((self.dir / "a.jpg").exists())

    def test_missing_directory(self) -> None:
        with self.assertRaisesRegex(ppm2png.PpmError, "directory"):
            ppm2png.convert(self.src, self.dir / "nope" / "a.png")

    def test_output_is_directory(self) -> None:
        (self.dir / "d.png").mkdir()
        with self.assertRaises(ppm2png.PpmError):
            ppm2png.convert(self.src, self.dir / "d.png", force=True)

    def test_no_overwrite_then_force(self) -> None:
        dst = self.dir / "a.png"
        dst.write_bytes(b"keep")
        with self.assertRaisesRegex(ppm2png.PpmError, "exists"):
            ppm2png.convert(self.src, dst)
        self.assertEqual(dst.read_bytes(), b"keep")
        ppm2png.convert(self.src, dst, force=True)
        self.assertEqual(decode_png(dst.read_bytes()), (1, 1, b"\1\2\3"))
        self.assertEqual([p.name for p in self.dir.iterdir() if ".tmp" in p.name], [])

    def test_bad_input_leaves_no_output(self) -> None:
        bad = self.write("bad.ppm", b"P6\n1 1\n255\n")
        with self.assertRaises(ppm2png.PpmError):
            ppm2png.convert(bad, self.dir / "bad.png")
        self.assertFalse((self.dir / "bad.png").exists())

    def test_main_exit_codes(self) -> None:
        self.assertEqual(ppm2png.main([str(self.src), str(self.dir / "m.png")]), 0)
        self.assertEqual(ppm2png.main([str(self.src), str(self.dir / "m.png")]), 1)
        self.assertEqual(ppm2png.main([str(self.src), str(self.dir / "m.png"), "--force"]), 0)


class WatchTests(Base):
    def test_loop_is_bounded_and_follows_mtime(self) -> None:
        src = self.write("a.ppm", ppm(1, 1, b"\1\1\1"))
        dst = self.dir / "a.png"
        sleeps: list[float] = []
        logs: list[str] = []

        def sleep(s: float) -> None:
            sleeps.append(s)
            n = len(sleeps)
            if n == 2:  # change the input on the third poll
                src.write_bytes(ppm(1, 1, b"\2\2\2"))
                os.utime(src, ns=(1_000_000_000_000, 5_000_000_000_000))

        done = ppm2png.watch(src, dst, max_iterations=5, interval=1.0, sleep=sleep, log=logs.append)
        self.assertEqual(done, 2)
        self.assertEqual(len(sleeps), 4)  # polls 5, sleeps 4
        self.assertEqual(decode_png(dst.read_bytes()), (1, 1, b"\2\2\2"))

    def test_unchanged_input_converts_once(self) -> None:
        src = self.write("a.ppm", ppm(1, 1, b"\1\1\1"))
        n = ppm2png.watch(src, self.dir / "a.png", max_iterations=10, sleep=lambda s: None, log=lambda m: None)
        self.assertEqual(n, 1)

    def test_missing_input_still_ends(self) -> None:
        calls = []
        n = ppm2png.watch(
            self.dir / "none.ppm", self.dir / "a.png", max_iterations=3, sleep=calls.append, log=lambda m: None
        )
        self.assertEqual((n, len(calls)), (0, 2))

    def test_torn_snapshot_retried_and_logged_once(self) -> None:
        src = self.write("a.ppm", ppm(2, 1, b"\1\1\1"))  # truncated
        logs: list[str] = []
        state = {"n": 0}

        def sleep(s: float) -> None:
            state["n"] += 1
            if state["n"] == 3:
                src.write_bytes(ppm(2, 1, b"\1\1\1\2\2\2"))

        n = ppm2png.watch(src, self.dir / "a.png", max_iterations=6, sleep=sleep, log=logs.append)
        self.assertEqual(n, 1)
        self.assertEqual(sum(m.startswith("error") for m in logs), 1)

    def test_existing_output_refused_on_first_write(self) -> None:
        src = self.write("a.ppm", ppm(1, 1, b"\1\1\1"))
        dst = self.dir / "a.png"
        dst.write_bytes(b"keep")
        logs: list[str] = []
        n = ppm2png.watch(src, dst, max_iterations=2, sleep=lambda s: None, log=logs.append)
        self.assertEqual(n, 0)
        self.assertEqual(dst.read_bytes(), b"keep")

    def test_bad_bound(self) -> None:
        with self.assertRaises(ppm2png.PpmError):
            ppm2png.watch(self.dir / "a.ppm", self.dir / "a.png", max_iterations=0)


if __name__ == "__main__":
    unittest.main()
