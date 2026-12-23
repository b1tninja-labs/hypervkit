"""Convert a P6 PPM written by ``hypervkit run --fb-snapshot`` into an 8-bit RGB PNG.

Standard library only. The input is the guest's output and untrusted, so the
header is parsed strictly and every size is bounded before any allocation.
"""

from __future__ import annotations

import argparse
import os
import stat
import struct
import sys
import time
import zlib
from collections.abc import Callable
from pathlib import Path

MAX_WIDTH = 1920
MAX_HEIGHT = 1200
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_HEADER_BYTES = 64
_WS = b" \t\r\n"


class PpmError(ValueError):
    """The input or output is not acceptable."""


def _token(data: bytes, pos: int) -> tuple[bytes, int]:
    """Read one run of ASCII digits after optional whitespace."""
    while pos < len(data) and data[pos] in _WS:
        pos += 1
    start = pos
    while pos < len(data) and 0x30 <= data[pos] <= 0x39:
        pos += 1
    if start == pos or pos - start > 6:
        raise PpmError("malformed header: expected a decimal number")
    return data[start:pos], pos


def parse_ppm(data: bytes) -> tuple[int, int, bytes]:
    """Return ``(width, height, rgb_bytes)`` or raise :class:`PpmError`."""
    if data[:2] != b"P6":
        raise PpmError("not a binary PPM (magic is not P6)")
    head = data[:MAX_HEADER_BYTES]
    w_tok, pos = _token(head, 2)
    h_tok, pos = _token(head, pos)
    m_tok, pos = _token(head, pos)
    width, height, maxval = int(w_tok), int(h_tok), int(m_tok)
    if not 1 <= width <= MAX_WIDTH or not 1 <= height <= MAX_HEIGHT:
        raise PpmError(f"dimensions {width}x{height} outside 1..{MAX_WIDTH} x 1..{MAX_HEIGHT}")
    if maxval != 255:
        raise PpmError(f"maxval {maxval} is not supported (only 255)")
    if pos >= len(head) or head[pos] not in _WS:
        raise PpmError("malformed header: no whitespace after maxval")
    pos += 1
    expected = width * height * 3
    payload = len(data) - pos
    if payload < expected:
        raise PpmError(f"truncated: {payload} payload bytes, expected {expected}")
    if payload > expected:
        raise PpmError(f"trailing data: {payload - expected} bytes after the pixels")
    return width, height, data[pos:]


def _chunk(kind: bytes, body: bytes) -> bytes:
    crc = zlib.crc32(kind + body) & 0xFFFFFFFF
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", crc)


def encode_png(width: int, height: int, rgb: bytes) -> bytes:
    """Encode 8-bit RGB pixels as a PNG (filter type 0 on every row)."""
    stride = width * 3
    if len(rgb) != stride * height:
        raise PpmError("pixel buffer does not match the dimensions")
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        raw += rgb[y * stride : (y + 1) * stride]
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(bytes(raw), 6))
        + _chunk(b"IEND", b"")
    )


def read_input(path: Path) -> bytes:
    """Read a regular file of at most ``MAX_FILE_BYTES``."""
    try:
        st = os.stat(path)
    except OSError as e:
        raise PpmError(f"cannot stat input: {e.strerror}") from e
    if not stat.S_ISREG(st.st_mode):
        raise PpmError("input is not a regular file")
    if st.st_size > MAX_FILE_BYTES:
        raise PpmError(f"input is {st.st_size} bytes, over the {MAX_FILE_BYTES} limit")
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_FILE_BYTES + 1)
    except OSError as e:
        raise PpmError(f"cannot read input: {e.strerror}") from e
    if len(data) > MAX_FILE_BYTES:
        raise PpmError("input grew past the size limit while reading")
    return data


def check_output(src: Path, dst: Path, force: bool) -> None:
    """Refuse an output path that is not acceptable."""
    if dst.suffix.lower() != ".png":
        raise PpmError("output path must end in .png")
    parent = dst.parent if str(dst.parent) else Path(".")
    if not parent.is_dir():
        raise PpmError("output directory does not exist")
    if dst.is_dir():
        raise PpmError("output path is a directory")
    try:
        if dst.exists() and src.exists() and os.path.samefile(src, dst):
            raise PpmError("output is the input file")
    except OSError:
        pass
    if dst.exists() and not force:
        raise PpmError("output exists (use --force / -Force to replace it)")


def convert(src: Path, dst: Path, force: bool = False) -> tuple[int, int]:
    """Convert ``src`` to ``dst``; return the image size."""
    check_output(src, dst, force)
    width, height, rgb = parse_ppm(read_input(src))
    png = encode_png(width, height, rgb)
    if force:
        tmp = dst.with_name(dst.name + f".tmp{os.getpid()}")
        try:
            with open(tmp, "xb") as f:
                f.write(png)
            os.replace(tmp, dst)
        finally:
            if tmp.exists():
                tmp.unlink()
    else:
        try:
            with open(dst, "xb") as f:
                f.write(png)
        except FileExistsError as e:
            raise PpmError("output exists (use --force / -Force to replace it)") from e
    return width, height


def watch(
    src: Path,
    dst: Path,
    force: bool = False,
    max_iterations: int = 600,
    interval: float = 1.0,
    sleep: Callable[[float], None] = time.sleep,
    log: Callable[[str], None] = print,
    since_now: bool = False,
) -> int:
    """Re-convert whenever the input's mtime or size changes; return the conversion count.

    Always ends after ``max_iterations`` polls. A failed conversion (a snapshot
    caught mid-write, say) is retried on the next poll and logged once per
    distinct message. The first write obeys ``force``; later writes replace the
    file this loop made. ``since_now`` skips the initial conversion.
    """
    if max_iterations < 1:
        raise PpmError("max iterations must be at least 1")
    seen: tuple[int, int] | None = None
    wrote = False
    last_err = ""
    done = 0
    if since_now:
        try:
            st = os.stat(src)
            seen = (st.st_mtime_ns, st.st_size)
        except OSError:
            seen = None
        wrote = True
    for i in range(max_iterations):
        try:
            st = os.stat(src)
            key = (st.st_mtime_ns, st.st_size)
        except OSError:
            key = None
        if key is not None and key != seen:
            try:
                w, h = convert(src, dst, force or wrote)
                seen = key
                wrote = True
                done += 1
                last_err = ""
                log(f"wrote {dst} ({w}x{h})")
            except PpmError as e:
                if str(e) != last_err:
                    log(f"error: {e}")
                    last_err = str(e)
                if not wrote and not dst.parent.is_dir():
                    raise
        if i + 1 < max_iterations:
            sleep(interval)
    return done


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Convert an hypervkit P6 PPM snapshot to PNG.")
    p.add_argument("input", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--force", action="store_true", help="replace an existing output file")
    p.add_argument("--watch", action="store_true", help="re-convert when the input changes")
    p.add_argument("--max-iterations", type=int, default=600, help="polls in watch mode (default 600)")
    p.add_argument("--interval", type=float, default=1.0, help="seconds between polls (default 1)")
    p.add_argument("--since-now", action="store_true", help="watch only: skip the first conversion")
    a = p.parse_args(argv)
    try:
        if a.watch:
            if not 0.05 <= a.interval <= 60:
                raise PpmError("interval must be 0.05 to 60 seconds")
            if not 1 <= a.max_iterations <= 100000:
                raise PpmError("max iterations must be 1 to 100000")
            n = watch(a.input, a.output, a.force, a.max_iterations, a.interval, since_now=a.since_now)
            print(f"watch ended after {a.max_iterations} polls, {n} conversions")
        else:
            w, h = convert(a.input, a.output, a.force)
            print(f"wrote {a.output} ({w}x{h})")
    except PpmError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
