"""The one place sdklens imports readytoship, the library that opens APKs, App Bundles and
.ipa files. Every readytoship name sdklens uses is listed here, so a readytoship change shows
up in one file (tests/test_architecture.py refuses readytoship imports anywhere else).

Used from readytoship: `core` (LoadError, freeze, is_array), `android.load`, `android.model`,
`android.formats` (axml, bundle), `ios.load`, `ios.model`. Two uses are not public readytoship
API: `app_entries` and `load_ipa_without` below.
"""

from __future__ import annotations

import importlib
import unicodedata
import zipfile
from collections.abc import Collection
from pathlib import Path

from readytoship.android.formats import axml, bundle
from readytoship.android.load import load as load_android
from readytoship.android.model import Manifest
from readytoship.core import LoadError, freeze, is_array
from readytoship.ios.load import load as load_ios
from readytoship.ios.model import CodeBundle, IosApp, PrivacyManifest

from sdklens.core import FILE_ERRORS

__all__ = [
    "CodeBundle",
    "IosApp",
    "LoadError",
    "Manifest",
    "PrivacyManifest",
    "app_entries",
    "axml",
    "bundle",
    "freeze",
    "is_array",
    "load_android",
    "load_ios",
    "load_ipa_without",
    "same_name",
]


def app_entries(path: Path, zf: zipfile.ZipFile) -> dict[str, zipfile.ZipInfo]:
    """The files of the one .app in an .ipa, by the names readytoship gives them (relative to
    the .app, in one Unicode spelling), so a path from readytoship finds the same file here.
    Empty when the archive does not hold exactly one app; readytoship has refused it by then."""
    rts_load = importlib.import_module("readytoship.ios.load")  # the module, not load()
    entries = [(rts_load._entry_name(i), i) for i in zf.infolist() if not i.is_dir()]
    try:
        root: str = rts_load._app_root(path, [name for name, _ in entries])
    except LoadError:
        return {}
    return {name[len(root) :]: i for name, i in entries if name.startswith(root)}


def same_name(name: str) -> str:
    """The Unicode spelling readytoship uses for the files of a .app folder."""
    return unicodedata.normalize("NFC", name)


def load_ipa_without(path: Path, skipped: Collection[str]) -> IosApp | None:
    """readytoship's reading of the .ipa at `path`, as if the `skipped` entries (their names as
    in the archive) were not in it. None when readytoship's internals are not as expected (the
    caller then refuses the app).

    readytoship has no public option to leave files out, so this uses its zip reader with a
    filtered listing (private names `_build`, `_Zip`, `_app_root` and `_entry_name` in
    `readytoship.ios.load`)."""
    rts_load = importlib.import_module("readytoship.ios.load")
    build, zip_source, app_root, entry_name = (
        getattr(rts_load, private, None)
        for private in ("_build", "_Zip", "_app_root", "_entry_name")
    )
    if build is None or zip_source is None or app_root is None or entry_name is None:
        return None
    try:
        with zipfile.ZipFile(path) as zf:
            kept = {entry_name(i) for i in zf.infolist() if i.filename not in skipped}
            root: str = app_root(path, sorted(kept))
            source = zip_source(zf, root)
            names = [n for n in source.names() if root + n in kept]
            source.names = lambda: names
            app: IosApp = build(path, source)
            return app
    except LoadError:
        raise
    except FILE_ERRORS as e:
        raise LoadError(f"unreadable archive: {e}") from e
