"""Careful version: each entry is checked to stay under the target folder."""
import os
import zipfile


def unpack(path, target):
    root = os.path.realpath(target)
    with zipfile.ZipFile(path) as archive:
        for name in archive.namelist():
            out = os.path.realpath(os.path.join(root, name))
            if os.path.commonpath([root, out]) != root:
                raise ValueError("entry leaves the folder")
            with open(out, "wb") as fh:
                fh.write(archive.read(name))


def unpack_our_own(target):
    with zipfile.ZipFile("assets/defaults.zip") as archive:
        archive.extractall(target)
