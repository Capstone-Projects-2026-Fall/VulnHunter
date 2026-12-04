"""Unpack a .zip a person chose, safely.

An uploaded archive is untrusted. It is unpacked into a new folder inside the app's own folder, one member at a time,
and refused if it could write outside that folder, contains links, is too big, or has too many files.
"""

import stat
import zipfile
import zlib
from datetime import datetime
from pathlib import Path, PurePosixPath

APP_DIR = Path.home() / ".vulnhunter-gui"  # where unpacked zips go

MAX_FILES = 20000
MAX_TOTAL_BYTES = 500 * 1024 * 1024
MAX_RATIO = 200  # uncompressed size over compressed size: a higher ratio looks like a zip bomb
UPLOAD_DIR = APP_DIR / "uploads"


class ArchiveError(Exception):
    """The archive cannot be used. The message says why."""


def _check_member(info):
    name = info.filename.replace("\\", "/")
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or (len(name) > 1 and name[1] == ":"):
        raise ArchiveError(f"The zip contains a path that points outside its own folder ({info.filename}).")
    mode = (info.external_attr >> 16) & 0xFFFF
    if mode and stat.S_ISLNK(mode):
        raise ArchiveError(f"The zip contains a link ({info.filename}), which is not allowed.")
    return path


def safe_extract(archive, root=None, max_files=MAX_FILES, max_bytes=MAX_TOTAL_BYTES):
    """Unpack the zip into a new folder under root and return the folder to use.

    If everything in the zip sits inside one top-level folder, that folder is returned."""
    archive = Path(archive)
    if not archive.is_file():
        raise ArchiveError("That file could not be found.")
    try:
        zf = zipfile.ZipFile(archive)
    except (zipfile.BadZipFile, OSError):
        raise ArchiveError("That is not a zip file, or it is damaged.") from None
    with zf:
        members = zf.infolist()
        if not members:
            raise ArchiveError("The zip is empty.")
        if len(members) > max_files:
            raise ArchiveError(f"The zip has too many files ({len(members)}). The limit is {max_files}.")
        total = 0
        for info in members:
            _check_member(info)
            total += info.file_size
            if info.file_size and info.compress_size and info.file_size / info.compress_size > MAX_RATIO \
                    and info.file_size > 10 * 1024 * 1024:
                raise ArchiveError("The zip is compressed in a suspicious way and was not opened.")
        if total > max_bytes:
            raise ArchiveError(f"The zip is too large once unpacked ({total // (1024 * 1024)} MB). "
                               f"The limit is {max_bytes // (1024 * 1024)} MB.")
        base = Path(root) if root else UPLOAD_DIR
        base.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        dest = base / f"{archive.stem}_{stamp}"
        counter = 1
        while dest.exists():
            counter += 1
            dest = base / f"{archive.stem}_{stamp}-{counter}"
        dest.mkdir()
        try:
            real_dest = dest.resolve()
            written = 0
            for info in members:
                name = _check_member(info)
                target = (dest / Path(*name.parts)).resolve()
                try:
                    target.relative_to(real_dest)
                except ValueError:
                    raise ArchiveError("The zip contains a path that points outside its own folder.") from None
                if info.is_dir() or info.filename.endswith("/"):
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as source, open(target, "wb") as out:
                    while True:
                        chunk = source.read(1024 * 256)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > max_bytes:  # the sizes in the zip header can lie
                            raise ArchiveError("The zip is larger than it said it was and was stopped.")
                        out.write(chunk)
        except (zipfile.BadZipFile, zlib.error, EOFError, OSError):
            raise ArchiveError("The zip is damaged, or it does not match what it says it contains.") from None
    entries = [p for p in dest.iterdir()]
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return dest
