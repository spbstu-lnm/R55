from __future__ import annotations

import hashlib
import io
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any


_ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")


def _unique(values: list[str], limit: int) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        value = value.strip()
        if value and value not in seen:
            seen.add(value)
            result.append(value)
            if len(result) >= limit:
                break
    return result


def _pe_metadata(data: bytes) -> dict[str, Any]:
    import pefile

    pe = pefile.PE(data=data, fast_load=False)
    imports: list[str] = []
    libraries: list[str] = []
    version_metadata: dict[str, str] = {}

    for version_info in getattr(pe, "VS_FIXEDFILEINFO", []) or []:
        file_ms = version_info.FileVersionMS
        file_ls = version_info.FileVersionLS
        product_ms = version_info.ProductVersionMS
        product_ls = version_info.ProductVersionLS
        version_metadata["FileVersion"] = (
            f"{file_ms >> 16}.{file_ms & 0xFFFF}."
            f"{file_ls >> 16}.{file_ls & 0xFFFF}"
        )
        version_metadata["ProductVersion"] = (
            f"{product_ms >> 16}.{product_ms & 0xFFFF}."
            f"{product_ls >> 16}.{product_ls & 0xFFFF}"
        )

    for version_info in getattr(pe, "FileInfo", []) or []:
        if getattr(version_info, "Key", b"") not in (b"StringFileInfo", "StringFileInfo"):
            continue
        for table in getattr(version_info, "StringTable", []) or []:
            for key, value in getattr(table, "entries", {}).items():
                if isinstance(key, bytes):
                    key = key.decode("utf-8", errors="replace")
                if isinstance(value, bytes):
                    value = value.decode("utf-8", errors="replace")
                version_metadata[str(key)] = str(value).rstrip("\x00")
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        library = entry.dll.decode("utf-8", errors="replace")
        libraries.append(library)
        for symbol in entry.imports:
            name = symbol.name.decode("utf-8", errors="replace") if symbol.name else f"ordinal_{symbol.ordinal}"
            imports.append(f"{library}!{name}")
    machine_names = {
        0x014C: "x86",
        0x8664: "x86_64",
        0x01C0: "ARM",
        0xAA64: "ARM64",
    }
    result = {
        "format": "PE",
        "architecture": machine_names.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)),
        "entry_point_rva": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
        "sections": [section.Name.rstrip(b"\x00").decode("ascii", errors="replace") for section in pe.sections],
        "imports": _unique(imports, 2000),
        "libraries": _unique(libraries, 500),
        "version_metadata": version_metadata,
    }
    pe.close()
    return result


def _elf_metadata(data: bytes) -> dict[str, Any]:
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection

    elf = ELFFile(io.BytesIO(data))
    imports: list[str] = []
    libraries: list[str] = []
    for segment in elf.iter_segments():
        if segment.header.p_type == "PT_DYNAMIC":
            for tag in segment.iter_tags():
                if tag.entry.d_tag == "DT_NEEDED":
                    libraries.append(str(tag.needed))

    for section in elf.iter_sections():
        if isinstance(section, SymbolTableSection) and section["sh_type"] == "SHT_DYNSYM":
            for symbol in section.iter_symbols():
                if symbol.name and symbol["st_shndx"] == "SHN_UNDEF":
                    imports.append(symbol.name)
    return {
        "format": "ELF",
        "architecture": elf.get_machine_arch(),
        "entry_point": hex(elf.header["e_entry"]),
        "elf_type": str(elf.header["e_type"]),
        "imports": _unique(imports, 2000),
        "libraries": _unique(libraries, 500),
    }


def extract_binary(path_value: str) -> dict[str, Any]:
    path = Path(path_value).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Input binary does not exist: {path}")

    data = path.read_bytes()
    if not data:
        raise ValueError("Input file is empty")

    strings = [item.decode("ascii", errors="replace") for item in _ASCII_RE.findall(data)]
    wide_strings = [
        item.decode("utf-16le", errors="replace")
        for item in _UTF16_RE.findall(data)
    ]

    metadata: dict[str, Any] = {
        "file_name": path.name,
        "file_size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "format": "unknown",
        "architecture": None,
        "imports": [],
        "libraries": [],
        "strings": _unique(strings + wide_strings, 5000),
    }

    try:
        if data.startswith(b"MZ"):
            metadata.update(_pe_metadata(data))
        elif data.startswith(b"\x7fELF"):
            metadata.update(_elf_metadata(data))
    except Exception as exc:
        metadata["metadata_error"] = f"{type(exc).__name__}: {exc}"

    if metadata["format"] == "unknown" and shutil.which("file"):
        try:
            completed = subprocess.run(
                ["file", "-b", str(path)],
                check=False,
                capture_output=True,
                text=True,
                timeout=5,
            )
            metadata["file_description"] = completed.stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            pass

    # These are deterministic artifacts, not LLM-generated conclusions.
    metadata["string_count"] = len(metadata["strings"])
    metadata["import_count"] = len(metadata["imports"])
    return metadata
