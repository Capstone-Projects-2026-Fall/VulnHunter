"""Tests for unpacking an uploaded zip safely. All archives are built here, in memory or in a temp folder."""

import os
import stat
import zipfile
from pathlib import Path

import pytest

from gui.data import archives as ar


def make_zip(path, files, extra=None):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
        for info, content in (extra or []):
            zf.writestr(info, content)
    return path


def test_a_normal_zip_is_unpacked_into_a_new_folder(tmp_path):
    zip_path = make_zip(tmp_path / "proj.zip", {"run.py": "print(1)\n", "lib/util.py": "x = 1\n", "docs/": ""})
    out = ar.safe_extract(zip_path, tmp_path / "uploads")
    assert out.parent == tmp_path / "uploads" and out.name.startswith("proj_")
    assert (out / "run.py").read_text() == "print(1)\n" and (out / "lib" / "util.py").is_file()
    assert (out / "docs").is_dir()
    assert not any(p.name == "proj.zip" for p in out.iterdir())


def test_a_single_top_level_folder_is_returned_directly(tmp_path):
    zip_path = make_zip(tmp_path / "x.zip", {"my-app/run.py": "1", "my-app/sub/a.py": "2"})
    out = ar.safe_extract(zip_path, tmp_path / "u")
    assert out.name == "my-app" and (out / "run.py").is_file()


def test_unpacking_twice_never_reuses_a_folder(tmp_path):
    zip_path = make_zip(tmp_path / "x.zip", {"a.txt": "1"})
    first = ar.safe_extract(zip_path, tmp_path / "u")
    second = ar.safe_extract(zip_path, tmp_path / "u")
    assert first != second and first.exists() and second.exists()


@pytest.mark.parametrize("name", ["../evil.txt", "a/../../evil.txt", "/etc/passwd", "C:/Windows/evil.txt",
                                  "..\\evil.txt", "x/..\\..\\evil.txt"])
def test_paths_that_escape_the_folder_are_refused_and_nothing_is_written(tmp_path, name):
    zip_path = make_zip(tmp_path / "bad.zip", {"ok.txt": "fine"}, extra=[(name, "owned")])
    with pytest.raises(ar.ArchiveError, match="outside its own folder"):
        ar.safe_extract(zip_path, tmp_path / "u")
    assert not (tmp_path / "evil.txt").exists() and not (tmp_path / "u").exists()


def test_a_symbolic_link_inside_the_zip_is_refused(tmp_path):
    info = zipfile.ZipInfo("link")
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    zip_path = make_zip(tmp_path / "link.zip", {"a.txt": "1"}, extra=[(info, "/etc/passwd")])
    with pytest.raises(ar.ArchiveError, match="contains a link"):
        ar.safe_extract(zip_path, tmp_path / "u")


def test_too_many_files_or_too_much_data_is_refused(tmp_path):
    zip_path = make_zip(tmp_path / "many.zip", {f"f{i}.txt": "x" for i in range(30)})
    with pytest.raises(ar.ArchiveError, match="too many files"):
        ar.safe_extract(zip_path, tmp_path / "u", max_files=10)
    big = make_zip(tmp_path / "big.zip", {"a.bin": "0" * 5000})
    with pytest.raises(ar.ArchiveError, match="too large once unpacked"):
        ar.safe_extract(big, tmp_path / "u", max_bytes=1000)


def test_a_zip_that_lies_about_its_size_is_stopped_while_writing(tmp_path, monkeypatch):
    zip_path = make_zip(tmp_path / "liar.zip", {"a.bin": "0" * 5000})
    real_infolist = zipfile.ZipFile.infolist

    def lying(self):
        infos = real_infolist(self)
        for info in infos:
            info.file_size = 10  # claim to be tiny
        return infos

    monkeypatch.setattr(zipfile.ZipFile, "infolist", lying)
    with pytest.raises(ar.ArchiveError, match="damaged, or it does not match"):
        ar.safe_extract(zip_path, tmp_path / "u", max_bytes=1000)


def test_not_a_zip_a_missing_file_and_an_empty_zip_give_clear_errors(tmp_path):
    text = tmp_path / "notzip.zip"
    text.write_text("just text")
    with pytest.raises(ar.ArchiveError, match="not a zip file"):
        ar.safe_extract(text, tmp_path / "u")
    with pytest.raises(ar.ArchiveError, match="could not be found"):
        ar.safe_extract(tmp_path / "missing.zip", tmp_path / "u")
    empty = tmp_path / "empty.zip"
    zipfile.ZipFile(empty, "w").close()
    with pytest.raises(ar.ArchiveError, match="is empty"):
        ar.safe_extract(empty, tmp_path / "u")


def test_unicode_and_spaces_in_names_are_fine(tmp_path):
    zip_path = make_zip(tmp_path / "my project.zip", {"src/café résumé.py": "1", "a b/c d.txt": "2"})
    out = ar.safe_extract(zip_path, tmp_path / "u")
    assert (out / "src" / "café résumé.py").is_file() and (out / "a b" / "c d.txt").is_file()
