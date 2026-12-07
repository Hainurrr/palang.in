"""Bootstrap helper for Intel OpenVINO standalone or pip installations."""

from __future__ import annotations

import glob
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

_DLL_DIR_HANDLES: list[Any] = []


def _is_dir_writable(path: Path) -> bool:
    """Check whether `path` (or its existing parent) accepts file writes."""
    probe_dir = path
    while not probe_dir.exists() and probe_dir != probe_dir.parent:
        probe_dir = probe_dir.parent
    try:
        test_file = probe_dir / f".palang_probe_{os.getpid()}"
        test_file.write_text("ok", encoding="utf-8")
        test_file.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def _prepare_telemetry_env() -> None:
    """Disable OpenVINO telemetry and ensure LOCALAPPDATA is writable."""
    os.environ.setdefault("OPENVINO_TELEMETRY_ENABLE", "0")
    local_app_data = os.environ.get("LOCALAPPDATA", "")
    intel_dir = Path(local_app_data) / "Intel Corporation" if local_app_data else None
    if intel_dir is None or not _is_dir_writable(intel_dir):
        fallback_dir = Path(tempfile.gettempdir()) / "palang_in_localappdata"
        (fallback_dir / "Intel Corporation").mkdir(parents=True, exist_ok=True)
        os.environ["LOCALAPPDATA"] = str(fallback_dir)


def find_openvino_toolkit_dir(toolkit_dir: str | None = None) -> Path | None:
    """Locate an Intel OpenVINO toolkit installation directory on Windows/Linux."""
    candidates: list[str] = []
    if toolkit_dir:
        candidates.append(toolkit_dir)
    env_dir = os.environ.get("INTEL_OPENVINO_DIR", "").strip()
    if env_dir:
        candidates.append(env_dir)

    for cand in candidates:
        p = Path(cand)
        if p.exists() and (p / "python").exists():
            return p

    patterns = [
        r"C:\Program Files (x86)\Intel\openvino_toolkit_*",
        r"C:\Program Files\Intel\openvino_toolkit_*",
        "/opt/intel/openvino_*",
    ]
    matched: list[str] = []
    for pat in patterns:
        matched.extend(glob.glob(pat))

    for match in sorted(matched, reverse=True):
        p = Path(match)
        if p.is_dir() and (p / "python").exists():
            return p
    return None


def ensure_openvino(toolkit_dir: str | None = None) -> Any:
    """Ensure `openvino` is importable, configuring standalone toolkit paths if needed."""
    _prepare_telemetry_env()

    try:
        import openvino as ov  # type: ignore

        return ov
    except ImportError:
        pass

    toolkit_path = find_openvino_toolkit_dir(toolkit_dir)
    if toolkit_path is None:
        raise ImportError(
            "OpenVINO tidak ditemukan di Python site-packages maupun direktori Intel OpenVINO toolkit. "
            "Instal paket `openvino` atau set environment variable INTEL_OPENVINO_DIR."
        )

    os.environ["INTEL_OPENVINO_DIR"] = str(toolkit_path)

    candidate_lib_dirs = [
        toolkit_path / "runtime" / "bin" / "intel64" / "Release",
        toolkit_path / "runtime" / "bin" / "intel64" / "Debug",
        toolkit_path / "runtime" / "3rdparty" / "tbb" / "redist" / "intel64" / "vc14",
        toolkit_path / "runtime" / "3rdparty" / "tbb" / "bin" / "intel64" / "vc14",
        toolkit_path / "runtime" / "3rdparty" / "tbb" / "bin",
        toolkit_path / "runtime" / "lib" / "intel64",
    ]
    existing_lib_dirs = [str(p) for p in candidate_lib_dirs if p.exists()]

    prev_ov_libs = os.environ.get("OPENVINO_LIB_PATHS", "")
    lib_str = os.pathsep.join(existing_lib_dirs)
    os.environ["OPENVINO_LIB_PATHS"] = (
        f"{lib_str}{os.pathsep}{prev_ov_libs}" if prev_ov_libs else lib_str
    )
    os.environ["PATH"] = f"{lib_str}{os.pathsep}{os.environ.get('PATH', '')}"

    if hasattr(os, "add_dll_directory"):
        for lib_dir in existing_lib_dirs:
            try:
                _DLL_DIR_HANDLES.append(os.add_dll_directory(lib_dir))
            except OSError:
                pass

    py_paths = [
        str(toolkit_path / "python"),
        str(toolkit_path / "python" / "python3"),
    ]
    for p_str in reversed(py_paths):
        if Path(p_str).exists() and p_str not in sys.path:
            sys.path.insert(0, p_str)

    import openvino as ov  # type: ignore

    return ov
