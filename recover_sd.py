#!/usr/bin/env python3
"""
Read-only microSD recovery helper for macOS.

The safest workflow is:
  1. python3 recover_sd.py list-disks
  2. sudo python3 recover_sd.py image --disk /dev/diskN --output /path/to/card.img --yes
  3. python3 recover_sd.py scan --image /path/to/card.img --out /path/to/recovered
"""

from __future__ import annotations

import argparse
import contextlib
import gc
import hashlib
import json
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import BinaryIO, Iterable, Iterator


JPEG_HEADER = b"\xff\xd8\xff"
JPEG_FOOTER = b"\xff\xd9"
PNG_HEADER = b"\x89PNG\r\n\x1a\n"
TIFF_HEADERS = (b"II*\x00", b"MM\x00*")
FTYP = b"ftyp"

BOX_EXTENSIONS = {
    "qt  ": "mov",
    "heic": "heic",
    "heix": "heic",
    "hevc": "heic",
    "hevx": "heic",
    "mif1": "heic",
    "msf1": "heic",
    "avif": "avif",
}

VIDEO_BRANDS = {
    "isom",
    "iso2",
    "iso4",
    "iso5",
    "iso6",
    "mp41",
    "mp42",
    "avc1",
    "dash",
    "M4V ",
    "qt  ",
}

IMAGE_BRANDS = {"heic", "heix", "hevc", "hevx", "mif1", "msf1", "avif"}


@dataclass
class RecoveryResult:
    kind: str
    offset: int
    size: int
    path: str
    sha256: str
    duplicate_of: str | None = None


@dataclass
class BadRange:
    offset: int
    size: int
    error: str


def human_size(value: int) -> str:
    units = ("B", "KB", "MB", "GB", "TB")
    size = float(value)
    for unit in units:
        if size < 1024 or unit == units[-1]:
            return f"{size:.1f} {unit}" if unit != "B" else f"{value} B"
        size /= 1024
    return f"{value} B"


def run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, text=True, capture_output=True, check=check)


def require_macos_tool(name: str) -> None:
    if shutil.which(name) is None:
        raise SystemExit(f"Required macOS tool not found: {name}")


def normalize_disk_path(path: str) -> tuple[str, str]:
    match = re.fullmatch(r"/dev/r?disk(\d+)", path)
    if not match:
        raise SystemExit("Disk must look like /dev/diskN or /dev/rdiskN, for example /dev/disk4.")
    disk_num = match.group(1)
    return f"/dev/disk{disk_num}", f"/dev/rdisk{disk_num}"


def disk_info_plist(disk: str) -> dict:
    require_macos_tool("diskutil")
    try:
        result = run(["diskutil", "info", "-plist", disk])
    except subprocess.CalledProcessError as exc:
        raise SystemExit(exc.stderr.strip() or f"diskutil could not inspect {disk}") from exc
    return plistlib.loads(result.stdout.encode())


def is_internal_disk(info: dict, disk: str) -> bool:
    if disk in ("/dev/disk0", "/dev/rdisk0"):
        return True
    protocol = str(info.get("PhysicalInterconnect", "")).lower()
    whole = bool(info.get("WholeDisk", False))
    internal = bool(info.get("Internal", False))
    return whole and internal and protocol not in {"usb", "sd", "secure digital"}


def command_list_disks(_: argparse.Namespace) -> int:
    require_macos_tool("diskutil")
    print("External physical disks reported by macOS:\n")
    result = run(["diskutil", "list", "external", "physical"], check=False)
    print(result.stdout.rstrip() or "(none found)")
    if result.stderr.strip():
        print(result.stderr.strip(), file=sys.stderr)
    print("\nUse the whole-disk identifier, such as /dev/disk4, not a partition like /dev/disk4s1.")
    return 0


def confirm_or_exit(prompt: str, yes: bool) -> None:
    if yes:
        return
    answer = input(f"{prompt}\nType YES to continue: ").strip()
    if answer != "YES":
        raise SystemExit("Cancelled.")


def unmount_disk(disk: str) -> None:
    result = run(["diskutil", "unmountDisk", disk], check=False)
    if result.returncode != 0:
        raise SystemExit(result.stderr.strip() or f"Could not unmount {disk}")


def pread_with_recovery(fd: int, offset: int, size: int, sector_size: int) -> tuple[bytes, list[BadRange]]:
    try:
        data = os.pread(fd, size, offset)
        if len(data) == size:
            return data, []
        missing = size - len(data)
        return data + (b"\x00" * missing), [BadRange(offset + len(data), missing, "short read")]
    except OSError as exc:
        if size <= sector_size:
            return b"\x00" * size, [BadRange(offset, size, str(exc))]

    data = bytearray()
    bad_ranges: list[BadRange] = []
    end = offset + size
    cursor = offset
    while cursor < end:
        piece_size = min(sector_size, end - cursor)
        try:
            piece = os.pread(fd, piece_size, cursor)
            if len(piece) < piece_size:
                actual = len(piece)
                piece += b"\x00" * (piece_size - actual)
                bad_ranges.append(BadRange(cursor + actual, piece_size - actual, "short read"))
            data.extend(piece)
        except OSError as exc:
            data.extend(b"\x00" * piece_size)
            bad_ranges.append(BadRange(cursor, piece_size, str(exc)))
        cursor += piece_size
    return bytes(data), bad_ranges


def command_image(args: argparse.Namespace) -> int:
    logical_disk, raw_disk = normalize_disk_path(args.disk)
    info = disk_info_plist(logical_disk)
    disk_size = int(info.get("TotalSize") or info.get("DiskSize") or 0)
    sector_size = int(info.get("DeviceBlockSize") or 512)
    if disk_size <= 0:
        raise SystemExit(f"Could not determine size for {logical_disk}.")

    if is_internal_disk(info, logical_disk) and not args.i_know_what_im_doing:
        raise SystemExit(
            f"Refusing to image {logical_disk} because it appears to be internal. "
            "If you are absolutely certain this is not your Mac's internal disk, rerun with "
            "--i-know-what-im-doing."
        )

    output = Path(args.output).expanduser().resolve()
    if output.exists() and not args.overwrite:
        raise SystemExit(f"Output already exists: {output}\nUse --overwrite or choose a new file.")
    output.parent.mkdir(parents=True, exist_ok=True)

    print(f"Source: {logical_disk} ({human_size(disk_size)}, sector {sector_size} B)")
    print(f"Raw read path: {raw_disk}")
    print(f"Output image: {output}")
    confirm_or_exit(
        "This will read from the disk and write a raw image file. It will not initialize or format the card.",
        args.yes,
    )

    print("Unmounting disk before imaging...")
    unmount_disk(logical_disk)

    chunk_size = max(sector_size, args.chunk_mb * 1024 * 1024)
    bad_ranges: list[BadRange] = []
    started = time.time()
    copied = 0

    try:
        src_fd = os.open(raw_disk, os.O_RDONLY)
    except PermissionError as exc:
        raise SystemExit(f"Permission denied opening {raw_disk}. Try running this command with sudo.") from exc

    try:
        with output.open("wb") as out:
            while copied < disk_size:
                to_read = min(chunk_size, disk_size - copied)
                data, bad = pread_with_recovery(src_fd, copied, to_read, sector_size)
                out.write(data)
                bad_ranges.extend(bad)
                copied += to_read
                elapsed = max(time.time() - started, 0.001)
                speed = copied / elapsed
                pct = copied / disk_size * 100
                print(
                    f"\r{pct:6.2f}%  {human_size(copied)} / {human_size(disk_size)}  "
                    f"{human_size(int(speed))}/s  bad sectors: {len(bad_ranges)}",
                    end="",
                    flush=True,
                )
    finally:
        os.close(src_fd)

    print()
    report = {
        "source": logical_disk,
        "raw_source": raw_disk,
        "output": str(output),
        "disk_size": disk_size,
        "sector_size": sector_size,
        "bad_ranges": [asdict(item) for item in bad_ranges],
    }
    report_path = output.with_suffix(output.suffix + ".image-report.json")
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Image complete: {output}")
    print(f"Image report: {report_path}")
    return 0


class AlignedDeviceReader:
    """File-like reader for macOS raw disks, which require sector-aligned reads."""

    def __init__(self, path: Path, size: int, sector_size: int) -> None:
        self.path = path
        self.size = size
        self.sector_size = sector_size
        self.pos = 0
        self.fd = os.open(str(path), os.O_RDONLY)

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def __enter__(self) -> "AlignedDeviceReader":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_SET:
            self.pos = offset
        elif whence == os.SEEK_CUR:
            self.pos += offset
        elif whence == os.SEEK_END:
            self.pos = self.size + offset
        else:
            raise ValueError(f"Unsupported seek mode: {whence}")
        if self.pos < 0:
            raise ValueError("Negative seek position")
        return self.pos

    def read(self, count: int = -1) -> bytes:
        if count is None or count < 0:
            count = self.size - self.pos
        if count <= 0 or self.pos >= self.size:
            return b""

        start = self.pos
        end = min(self.size, start + count)
        aligned_start = start - (start % self.sector_size)
        aligned_end = ((end + self.sector_size - 1) // self.sector_size) * self.sector_size
        aligned_end = min(aligned_end, self.size)
        aligned_count = aligned_end - aligned_start

        data, _ = pread_with_recovery(self.fd, aligned_start, aligned_count, self.sector_size)
        offset = start - aligned_start
        wanted = end - start
        self.pos = end
        return data[offset : offset + wanted]


@contextlib.contextmanager
def open_scan_source(path: Path, source_kind: str, image_size: int, sector_size: int) -> Iterator[BinaryIO]:
    if source_kind == "device":
        reader = AlignedDeviceReader(path, image_size, sector_size)
        try:
            yield reader  # type: ignore[misc]
        finally:
            reader.close()
    else:
        with path.open("rb") as f:
            yield f


def source_metadata(path: Path) -> tuple[int, str, int]:
    if path.is_file():
        return path.stat().st_size, "file", 512

    text = str(path)
    if re.fullmatch(r"/dev/r?disk\d+", text):
        logical_disk, _ = normalize_disk_path(text)
        info = disk_info_plist(logical_disk)
        if is_internal_disk(info, logical_disk):
            raise SystemExit(f"Refusing to scan {logical_disk} because it appears to be internal.")
        size = int(info.get("TotalSize") or info.get("DiskSize") or 0)
        if size <= 0:
            raise SystemExit(f"Could not determine size for {logical_disk}.")
        sector_size = int(info.get("DeviceBlockSize") or 512)
        return size, "device", sector_size

    raise SystemExit(f"Source is not a regular file or whole disk device: {path}")


def volumes_root(path: Path) -> Path | None:
    parts = path.resolve().parts
    if len(parts) >= 3 and parts[1] == "Volumes":
        return Path("/", parts[1], parts[2])
    return None


def ensure_output_volume_mounted(path: Path) -> None:
    root = volumes_root(path)
    if root and not os.path.ismount(root):
        raise SystemExit(
            f"Refusing to write to {path} because {root} is not a mounted volume. "
            "The external drive may have disconnected; remount it and use the current /Volumes name."
        )


def read_exact(f: BinaryIO, offset: int, size: int) -> bytes:
    f.seek(offset)
    return f.read(size)


def find_bytes(f: BinaryIO, needle: bytes, start: int, limit: int, chunk_size: int) -> int:
    overlap = max(len(needle) - 1, 0)
    cursor = start
    tail = b""
    end = start + limit
    while cursor < end:
        f.seek(cursor)
        data = f.read(min(chunk_size, end - cursor))
        if not data:
            return -1
        block = tail + data
        found = block.find(needle)
        if found >= 0:
            return cursor - len(tail) + found
        tail = block[-overlap:] if overlap else b""
        cursor += len(data)
    return -1


def carve_jpeg(f: BinaryIO, start: int, image_size: int, max_bytes: int, chunk_size: int) -> tuple[int, str] | None:
    limit = min(max_bytes, image_size - start)
    end = find_bytes(f, JPEG_FOOTER, start + 2, limit - 2, chunk_size)
    if end < 0:
        return None
    return end + len(JPEG_FOOTER) - start, "jpg"


def carve_png(f: BinaryIO, start: int, image_size: int) -> tuple[int, str] | None:
    cursor = start + len(PNG_HEADER)
    while cursor + 12 <= image_size:
        raw = read_exact(f, cursor, 8)
        if len(raw) != 8:
            return None
        length, chunk_type = struct.unpack(">I4s", raw)
        if length > 512 * 1024 * 1024:
            return None
        cursor += 8 + length + 4
        if cursor > image_size:
            return None
        if chunk_type == b"IEND":
            return cursor - start, "png"
    return None


def parse_ftyp(f: BinaryIO, start: int, image_size: int) -> tuple[str, set[str]] | None:
    if start < 0 or start + 16 > image_size:
        return None
    header = read_exact(f, start, 32)
    if len(header) < 16 or header[4:8] != FTYP:
        return None
    size = struct.unpack(">I", header[:4])[0]
    if size < 16 or start + size > image_size:
        return None
    ftyp = read_exact(f, start + 8, size - 8)
    if len(ftyp) < 8:
        return None
    major = ftyp[:4].decode("latin-1", "replace")
    brands = {major}
    for idx in range(8, len(ftyp) - 3, 4):
        brands.add(ftyp[idx : idx + 4].decode("latin-1", "replace"))
    return major, brands


def extension_for_brands(major: str, brands: set[str]) -> str | None:
    for brand in (major, *sorted(brands)):
        if brand in BOX_EXTENSIONS:
            return BOX_EXTENSIONS[brand]
    if brands & IMAGE_BRANDS:
        return "heic"
    if brands & VIDEO_BRANDS:
        return "mp4"
    return None


def carve_iso_bmff(
    f: BinaryIO,
    start: int,
    image_size: int,
    max_bytes: int,
) -> tuple[int, str] | None:
    parsed = parse_ftyp(f, start, image_size)
    if not parsed:
        return None
    major, brands = parsed
    ext = extension_for_brands(major, brands)
    if not ext:
        return None

    cursor = start
    end_limit = min(image_size, start + max_bytes)
    box_count = 0
    seen_types: set[str] = set()
    last_good = start

    while cursor + 8 <= end_limit:
        header = read_exact(f, cursor, 16)
        if len(header) < 8:
            break
        small_size = struct.unpack(">I", header[:4])[0]
        box_type_raw = header[4:8]
        if not re.fullmatch(rb"[A-Za-z0-9 _-]{4}", box_type_raw):
            break
        box_type = box_type_raw.decode("latin-1")
        header_size = 8
        if small_size == 1:
            if len(header) < 16:
                break
            box_size = struct.unpack(">Q", header[8:16])[0]
            header_size = 16
        elif small_size == 0:
            if box_count == 0:
                return None
            last_good = end_limit
            break
        else:
            box_size = small_size

        if box_size < header_size:
            break
        next_cursor = cursor + box_size
        if next_cursor > end_limit:
            break
        seen_types.add(box_type)
        box_count += 1
        cursor = next_cursor
        last_good = cursor

        if box_count > 2 and {"ftyp", "mdat"} <= seen_types and "moov" in seen_types:
            # Most complete MP4/MOV files have enough metadata once moov is seen.
            # Continue briefly to include trailing free/skip boxes, then stop on the first invalid box.
            continue

    if box_count < 2:
        return None
    if ext in {"mp4", "mov"} and "mdat" not in seen_types:
        return None
    if ext in {"heic", "avif"} and not ({"meta", "mdat", "moov"} & seen_types):
        return None
    size = last_good - start
    if size <= 0:
        return None
    return size, ext


TIFF_TYPE_SIZES = {
    1: 1,
    2: 1,
    3: 2,
    4: 4,
    5: 8,
    6: 1,
    7: 1,
    8: 2,
    9: 4,
    10: 8,
    11: 4,
    12: 8,
}


def unpack_int(data: bytes, endian: str) -> int:
    if len(data) == 2:
        return struct.unpack(endian + "H", data)[0]
    if len(data) == 4:
        return struct.unpack(endian + "I", data)[0]
    return int.from_bytes(data, "little" if endian == "<" else "big")


def read_tiff_values(f: BinaryIO, start: int, endian: str, field_type: int, count: int, value_or_offset: bytes) -> list[int]:
    type_size = TIFF_TYPE_SIZES.get(field_type)
    if not type_size or count < 0 or count > 1_000_000:
        return []
    total_size = type_size * count
    if total_size <= 4:
        raw = value_or_offset[:total_size]
    else:
        offset = struct.unpack(endian + "I", value_or_offset)[0]
        raw = read_exact(f, start + offset, min(total_size, 4 * 1024 * 1024))
    values = []
    for idx in range(0, len(raw), type_size):
        piece = raw[idx : idx + type_size]
        if len(piece) != type_size:
            break
        if field_type in {3, 8}:
            values.append(unpack_int(piece, endian))
        elif field_type in {4, 9}:
            values.append(unpack_int(piece, endian))
    return values


def carve_tiff(f: BinaryIO, start: int, image_size: int, max_bytes: int) -> tuple[int, str] | None:
    header = read_exact(f, start, 8)
    if len(header) < 8:
        return None
    if header[:4] == TIFF_HEADERS[0]:
        endian = "<"
    elif header[:4] == TIFF_HEADERS[1]:
        endian = ">"
    else:
        return None

    first_ifd = struct.unpack(endian + "I", header[4:8])[0]
    if first_ifd <= 0 or first_ifd > max_bytes:
        return None

    queue = [first_ifd]
    visited: set[int] = set()
    max_end = 8
    make = ""

    while queue and len(visited) < 64:
        ifd_offset = queue.pop(0)
        if ifd_offset in visited or ifd_offset > max_bytes:
            continue
        visited.add(ifd_offset)
        absolute = start + ifd_offset
        count_raw = read_exact(f, absolute, 2)
        if len(count_raw) != 2:
            continue
        count = struct.unpack(endian + "H", count_raw)[0]
        if count > 4096:
            continue
        entries_start = absolute + 2
        entries_end = entries_start + count * 12
        if entries_end + 4 > image_size:
            continue
        max_end = max(max_end, ifd_offset + 2 + count * 12 + 4)
        strip_offsets: list[int] = []
        strip_counts: list[int] = []
        tile_offsets: list[int] = []
        tile_counts: list[int] = []

        for entry_idx in range(count):
            entry = read_exact(f, entries_start + entry_idx * 12, 12)
            if len(entry) != 12:
                continue
            tag, field_type, value_count = struct.unpack(endian + "HHI", entry[:8])
            value_or_offset = entry[8:12]
            type_size = TIFF_TYPE_SIZES.get(field_type, 0)
            data_size = type_size * value_count
            if data_size > 4:
                value_offset = struct.unpack(endian + "I", value_or_offset)[0]
                if 0 < value_offset <= max_bytes:
                    max_end = max(max_end, value_offset + min(data_size, max_bytes - value_offset))

            if tag in {273, 513}:
                strip_offsets.extend(read_tiff_values(f, start, endian, field_type, value_count, value_or_offset))
            elif tag in {279, 514}:
                strip_counts.extend(read_tiff_values(f, start, endian, field_type, value_count, value_or_offset))
            elif tag == 324:
                tile_offsets.extend(read_tiff_values(f, start, endian, field_type, value_count, value_or_offset))
            elif tag == 325:
                tile_counts.extend(read_tiff_values(f, start, endian, field_type, value_count, value_or_offset))
            elif tag in {330, 34665, 34853}:
                queue.extend(read_tiff_values(f, start, endian, field_type, value_count, value_or_offset))
            elif tag == 271 and data_size > 0 and data_size <= 128:
                if data_size <= 4:
                    raw = value_or_offset[:data_size]
                else:
                    value_offset = struct.unpack(endian + "I", value_or_offset)[0]
                    raw = read_exact(f, start + value_offset, data_size)
                make = raw.rstrip(b"\x00").decode("latin-1", "ignore")

        for offsets, counts in ((strip_offsets, strip_counts), (tile_offsets, tile_counts)):
            for data_offset, data_count in zip(offsets, counts):
                if 0 <= data_offset <= max_bytes and 0 <= data_count <= max_bytes:
                    max_end = max(max_end, data_offset + data_count)

        next_ifd = struct.unpack(endian + "I", read_exact(f, entries_end, 4))[0]
        if next_ifd:
            queue.append(next_ifd)

    if max_end <= 1024:
        return None
    if max_end > max_bytes or start + max_end > image_size:
        return None
    ext = "gpr" if "gopro" in make.lower() else "dng"
    return max_end, ext


def iter_signature_offsets(
    path: Path,
    chunk_size: int,
    image_size: int,
    source_kind: str,
    sector_size: int,
    start_offset: int = 0,
) -> Iterable[tuple[int, str]]:
    signatures = [
        (JPEG_HEADER, "jpg"),
        (PNG_HEADER, "png"),
        (b"II*\x00", "tiff"),
        (b"MM\x00*", "tiff"),
        (FTYP, "ftyp-marker"),
    ]
    max_sig = max(len(sig) for sig, _ in signatures)
    overlap = max_sig + 8
    tail = b""
    cursor = max(0, start_offset)
    with open_scan_source(path, source_kind, image_size, sector_size) as f:
        f.seek(cursor)
        while cursor < image_size:
            data = f.read(chunk_size)
            if not data:
                break
            block = tail + data
            block_base = cursor - len(tail)
            found: list[tuple[int, str]] = []
            for sig, kind in signatures:
                pos = block.find(sig)
                while pos >= 0:
                    absolute = block_base + pos
                    if kind == "ftyp-marker":
                        absolute -= 4
                    if absolute >= cursor and absolute >= start_offset:
                        found.append((absolute, "iso" if kind == "ftyp-marker" else kind))
                    pos = block.find(sig, pos + 1)
            for item in sorted(set(found)):
                yield item
            tail = block[-overlap:]
            cursor += len(data)


def range_contains(ranges: list[tuple[int, int]], offset: int) -> bool:
    for start, end in ranges:
        if start <= offset < end:
            return True
    return False


def load_existing_recovery_state(out_dir: Path) -> tuple[list[tuple[int, int]], dict[str, int]]:
    ranges: list[tuple[int, int]] = []
    counters: dict[str, int] = {}
    pattern = re.compile(r"^recovered_(\d+)_offset_([0-9a-fA-F]+)\.([A-Za-z0-9]+)$")

    if not out_dir.exists():
        return ranges, counters

    for path in out_dir.glob("*/*"):
        if not path.is_file() or path.name.endswith(".part"):
            continue
        match = pattern.match(path.name)
        if not match:
            continue
        number = int(match.group(1))
        offset = int(match.group(2), 16)
        ext = match.group(3).lower()
        size = path.stat().st_size
        counters[ext] = max(counters.get(ext, 0), number)
        if size > 0:
            ranges.append((offset, offset + size))

    ranges.sort()
    return ranges, counters


def next_recovery_path(out_dir: Path, ext: str, counters: dict[str, int], offset: int) -> Path:
    ext_dir = out_dir / ext
    ext_dir.mkdir(exist_ok=True)
    while True:
        counters[ext] = counters.get(ext, 0) + 1
        name = f"recovered_{counters[ext]:06d}_offset_{offset:012x}.{ext}"
        out_path = ext_dir / name
        if not out_path.exists() and not out_path.with_suffix(out_path.suffix + ".part").exists():
            return out_path


def copy_range_and_hash(source: BinaryIO, out_path: Path, start: int, size: int, chunk_size: int) -> str:
    ensure_output_volume_mounted(out_path)
    digest = hashlib.sha256()
    remaining = size
    source.seek(start)
    temp_path = out_path.with_suffix(out_path.suffix + ".part")
    try:
        with temp_path.open("xb") as out:
            while remaining > 0:
                ensure_output_volume_mounted(out_path)
                data = source.read(min(chunk_size, remaining))
                if not data:
                    break
                out.write(data)
                digest.update(data)
                remaining -= len(data)
            out.flush()
            os.fsync(out.fileno())
        temp_path.rename(out_path)
    except OSError as exc:
        with contextlib.suppress(OSError):
            temp_path.unlink()
        raise RuntimeError(
            f"Could not write recovered file to {out_path}. "
            "The destination drive may have disconnected, gone read-only, or run out of space."
        ) from exc
    return digest.hexdigest()


def argv_with_value(argv: list[str], option: str, value: str) -> list[str]:
    updated = list(argv)
    if option in updated:
        idx = updated.index(option)
        if idx + 1 < len(updated):
            updated[idx + 1] = value
        else:
            updated.append(value)
    else:
        updated.extend([option, value])
    return updated


def current_rss_mb() -> int:
    result = subprocess.run(
        ["ps", "-o", "rss=", "-p", str(os.getpid())],
        text=True,
        capture_output=True,
        check=False,
    )
    try:
        return int(result.stdout.strip()) // 1024
    except ValueError:
        return 0


def restart_scan_at(offset: int) -> None:
    next_argv = argv_with_value(sys.argv, "--start-offset", str(offset))
    print(f"\nRestarting scanner at offset {human_size(offset)} to release memory...", flush=True)
    gc.collect()
    os.execv(sys.executable, [sys.executable, *next_argv])


def maybe_restart_for_memory(offset: int, max_rss_mb: int) -> None:
    if max_rss_mb <= 0:
        return
    rss_mb = current_rss_mb()
    if rss_mb >= max_rss_mb:
        print(f"\nMemory guard hit: RSS is {rss_mb} MB, limit is {max_rss_mb} MB.", flush=True)
        restart_scan_at(offset)


def command_scan(args: argparse.Namespace) -> int:
    image = Path(args.image).expanduser().resolve()
    if not image.exists():
        raise SystemExit(f"Source not found: {image}")
    out_dir = Path(args.out).expanduser().resolve()
    ensure_output_volume_mounted(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    image_size, source_kind, sector_size = source_metadata(image)
    chunk_size = args.chunk_mb * 1024 * 1024
    max_photo = args.max_photo_mb * 1024 * 1024
    max_raw = args.max_raw_mb * 1024 * 1024
    max_video = args.max_video_gb * 1024 * 1024 * 1024
    start_offset = max(0, min(args.start_offset, image_size))
    restart_after = args.restart_every_gb * 1024 * 1024 * 1024
    restart_at = start_offset + restart_after if restart_after > 0 else 0

    if source_kind == "device":
        logical_disk, _ = normalize_disk_path(str(image))
        print(f"Unmounting {logical_disk} before read-only scan...")
        unmount_disk(logical_disk)
    print(f"Scanning {source_kind}: {image} ({human_size(image_size)})")
    print(f"Recovered files will be written to: {out_dir}")
    if start_offset:
        print(f"Starting at offset: {human_size(start_offset)}")
    if restart_after:
        print(f"Memory guard: restart every {human_size(restart_after)} scanned.")

    recovered_ranges, counters = load_existing_recovery_state(out_dir)
    seen_hashes: dict[str, str] = {}
    new_count = 0
    started = time.time()
    last_progress = 0.0
    jsonl_path = out_dir / "recovery-results.jsonl"

    if recovered_ranges:
        print(f"Found {len(recovered_ranges)} existing recovered file(s); resuming without overwriting them.")

    with open_scan_source(image, source_kind, image_size, sector_size) as f, jsonl_path.open("a", encoding="utf-8") as jsonl:
        for offset, kind in iter_signature_offsets(image, chunk_size, image_size, source_kind, sector_size, start_offset):
            now = time.time()
            if now - last_progress > 1.0:
                pct = offset / image_size * 100 if image_size else 100
                print(f"\r{pct:6.2f}%  offset {human_size(offset)}  recovered this run: {new_count}", end="", flush=True)
                last_progress = now
                maybe_restart_for_memory(offset, args.max_rss_mb)

            if restart_at and offset >= restart_at:
                jsonl.flush()
                restart_scan_at(offset)

            if offset < 0 or range_contains(recovered_ranges, offset):
                continue

            carved: tuple[int, str] | None
            if kind == "jpg":
                carved = carve_jpeg(f, offset, image_size, max_photo, chunk_size)
            elif kind == "png":
                carved = carve_png(f, offset, image_size)
            elif kind == "iso":
                carved = carve_iso_bmff(f, offset, image_size, max_video)
            elif kind == "tiff" and args.include_raw:
                carved = carve_tiff(f, offset, image_size, max_raw)
            else:
                carved = None

            if not carved:
                continue
            size, ext = carved
            if size < args.min_size_kb * 1024:
                continue

            out_path = next_recovery_path(out_dir, ext, counters, offset)
            sha = copy_range_and_hash(f, out_path, offset, size, chunk_size)

            duplicate_of = seen_hashes.get(sha)
            if duplicate_of:
                duplicate_dir = out_dir / "duplicates"
                duplicate_dir.mkdir(exist_ok=True)
                duplicate_path = duplicate_dir / out_path.name
                out_path.replace(duplicate_path)
                stored_path = duplicate_path
            else:
                seen_hashes[sha] = str(out_path)
                stored_path = out_path
                recovered_ranges.append((offset, offset + size))
                recovered_ranges.sort()

            result = RecoveryResult(
                kind=ext,
                offset=offset,
                size=size,
                path=str(stored_path),
                sha256=sha,
                duplicate_of=duplicate_of,
            )
            jsonl.write(json.dumps(asdict(result), sort_keys=True) + "\n")
            jsonl.flush()
            new_count += 1

            if args.gc_every and new_count % args.gc_every == 0:
                seen_hashes.clear()
                gc.collect()
                maybe_restart_for_memory(offset, args.max_rss_mb)

    print()
    report = {
        "image": str(image),
        "image_size": image_size,
        "output": str(out_dir),
        "elapsed_seconds": round(time.time() - started, 2),
        "counts": counters,
        "new_results_this_run": new_count,
        "streaming_results": str(jsonl_path),
    }
    report_path = out_dir / "recovery-report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Recovered {new_count} new file candidate(s).")
    print(f"Report: {report_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only GoPro/microSD recovery helper for macOS.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    list_disks = sub.add_parser("list-disks", help="Show external physical disks from diskutil.")
    list_disks.set_defaults(func=command_list_disks)

    image = sub.add_parser("image", help="Make a raw image of a whole disk.")
    image.add_argument("--disk", required=True, help="Whole disk path, for example /dev/disk4.")
    image.add_argument("--output", required=True, help="Destination .img path on a healthy drive.")
    image.add_argument("--chunk-mb", type=int, default=16, help="Read chunk size in MiB.")
    image.add_argument("--overwrite", action="store_true", help="Overwrite an existing output image.")
    image.add_argument("--yes", action="store_true", help="Skip the typed confirmation prompt.")
    image.add_argument(
        "--i-know-what-im-doing",
        action="store_true",
        help="Allow imaging a disk that appears internal. Dangerous if misused.",
    )
    image.set_defaults(func=command_image)

    scan = sub.add_parser("scan", help="Carve media files from a raw image.")
    scan.add_argument("--image", required=True, help="Raw .img file or whole raw disk device to scan.")
    scan.add_argument("--out", required=True, help="Output folder for recovered files.")
    scan.add_argument("--chunk-mb", type=int, default=4, help="Scan/copy chunk size in MiB.")
    scan.add_argument("--max-photo-mb", type=int, default=256, help="Maximum carved JPEG size.")
    scan.add_argument("--max-raw-mb", type=int, default=1024, help="Maximum carved TIFF/DNG/GPR size.")
    scan.add_argument("--max-video-gb", type=int, default=128, help="Maximum carved MP4/MOV size.")
    scan.add_argument("--min-size-kb", type=int, default=8, help="Skip candidates smaller than this.")
    scan.add_argument("--gc-every", type=int, default=10, help="Run garbage collection every N recovered files.")
    scan.add_argument("--start-offset", type=int, default=0, help="Resume scanning at this byte offset.")
    scan.add_argument(
        "--restart-every-gb",
        type=int,
        default=0,
        help="Replace the Python process every N GiB scanned to release memory. Use 0 to disable.",
    )
    scan.add_argument(
        "--max-rss-mb",
        type=int,
        default=0,
        help="Replace the Python process when resident memory reaches this many MiB. Use 0 to disable.",
    )
    scan.add_argument("--include-raw", action="store_true", help="Also try TIFF/DNG/GPR-style RAW carving.")
    scan.set_defaults(func=command_scan)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
