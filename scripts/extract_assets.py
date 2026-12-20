#!/usr/bin/env python3
"""Extract external VFS491 protocol assets from a local vendor package.

The script never embeds or commits proprietary blobs. It accepts:
  * a raw ELF `validity-sensor` binary,
  * an extracted directory containing `usr/sbin/validity-sensor`,
  * an HP SoftPaq tar archive (`sp84530.tar`, direct files or nested RPM), or
  * an RPM package (`Validity-Sensor-Setup*.rpm`).

Outputs by default (into ~/.local/share/vfs491-rs/assets/):
  * patch1.bin  -- 693-byte DownloadPatch wire image (06 02 00 00 01 + 688 B)
  * patch2.bin  -- 1525-byte DownloadPatch wire image (06 02 00 00 01 + 1520 B)

Optional:
  * --capture-configs: dump static `flcn_print*` / `flcn_cale*` rodata blobs
    into `<out>/capture/`.
  * --pubkey-list: dump `gSSPubKeyList` into `<out>/gss_pubkey.bin`.

No third-party Python modules are required. RPM extraction uses the system
`rpm2cpio` and `cpio` tools when an RPM needs to be unpacked.
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

PATCH_WIRE_PREFIX = bytes([0x06, 0x02, 0x00, 0x00, 0x01])
PATCH1_BODY_OFFSET = 0x171084  # file offset in bundled x86-64 validity-sensor
PATCH1_BODY_LEN = 688
PATCH2_BODY_OFFSET = 0x16EC44
PATCH2_BODY_LEN = 1520

PATCH1_SYMBOL = "flcn_patch302860"
PATCH2_SYMBOL = "flcn_patch3002a0"
PUBKEY_SYMBOL = "gSSPubKeyList"


class ElfImage:
    """Minimal ELF32/ELF64 little-endian parser for symbols and VA mapping."""

    def __init__(self, data: bytes):
        if len(data) < 52 or data[:4] != b"\x7fELF":
            raise ValueError("not an ELF file")
        self.data = data
        self.elf_class = data[4]
        self.endian = data[5]
        if self.elf_class not in (1, 2):
            raise ValueError(f"unsupported ELF class {self.elf_class}")
        if self.endian != 1:
            raise ValueError("only little-endian ELF files are supported")
        self.is64 = self.elf_class == 2
        self._load_headers()
        self.symbols = self._parse_symbols()

    def _load_headers(self) -> None:
        data = self.data
        if self.is64:
            (e_phoff, e_shoff) = struct.unpack_from("<QQ", data, 0x20)
            (e_phentsize, e_phnum, e_shentsize, e_shnum) = struct.unpack_from(
                "<HHHH", data, 0x36
            )
        else:
            (e_phoff, e_shoff) = struct.unpack_from("<II", data, 0x1C)
            (e_phentsize, e_phnum, e_shentsize, e_shnum) = struct.unpack_from(
                "<HHHH", data, 0x2A
            )
        self.phdrs = []
        for idx in range(e_phnum):
            off = e_phoff + idx * e_phentsize
            if off + e_phentsize > len(data):
                break
            if self.is64:
                p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = (
                    struct.unpack_from("<IIQQQQQQ", data, off)
                )
            else:
                p_type, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _flags, _align = (
                    struct.unpack_from("<IIIIIIII", data, off)
                )
            if p_type == 1:  # PT_LOAD
                self.phdrs.append((p_vaddr, p_offset, p_filesz))

        self.shdrs = []
        for idx in range(e_shnum):
            off = e_shoff + idx * e_shentsize
            if off + e_shentsize > len(data):
                break
            if self.is64:
                (
                    sh_name,
                    sh_type,
                    _flags,
                    sh_addr,
                    sh_offset,
                    sh_size,
                    sh_link,
                    _info,
                    _align,
                    sh_entsize,
                ) = struct.unpack_from("<IIQQQQIIQQ", data, off)
            else:
                (
                    sh_name,
                    sh_type,
                    _flags,
                    sh_addr,
                    sh_offset,
                    sh_size,
                    sh_link,
                    _info,
                    _align,
                    sh_entsize,
                ) = struct.unpack_from("<IIIIIIIIII", data, off)
            self.shdrs.append(
                {
                    "name": sh_name,
                    "type": sh_type,
                    "addr": sh_addr,
                    "offset": sh_offset,
                    "size": sh_size,
                    "link": sh_link,
                    "entsize": sh_entsize,
                }
            )

    def va_to_offset(self, va: int, size: int = 1) -> int:
        for p_vaddr, p_offset, p_filesz in self.phdrs:
            if p_vaddr <= va and va + size <= p_vaddr + p_filesz:
                return p_offset + (va - p_vaddr)
        raise ValueError(f"ELF virtual address 0x{va:x} is not mapped in a PT_LOAD segment")

    def read_va(self, va: int, size: int) -> bytes:
        off = self.va_to_offset(va, size)
        end = off + size
        if end > len(self.data):
            raise ValueError("ELF slice extends past end of file")
        return self.data[off:end]

    def _parse_symbols(self) -> dict[str, tuple[int, int]]:
        symbols: dict[str, tuple[int, int]] = {}
        for sh in self.shdrs:
            if sh["type"] != 2:  # SHT_SYMTAB
                continue
            strtab = self.shdrs[sh["link"]]
            str_data = self.data[strtab["offset"] : strtab["offset"] + strtab["size"]]
            entsize = sh["entsize"] or (24 if self.is64 else 16)
            count = sh["size"] // entsize
            for idx in range(count):
                off = sh["offset"] + idx * entsize
                if off + entsize > len(self.data):
                    break
                if self.is64:
                    st_name, _info, _other, _shndx, st_value, st_size = struct.unpack_from(
                        "<IBBHQQ", self.data, off
                    )
                else:
                    st_name, st_value, st_size, _info, _other, _shndx = struct.unpack_from(
                        "<IIIBBH", self.data, off
                    )
                if st_name == 0 or st_name >= len(str_data):
                    continue
                end = str_data.find(b"\0", st_name)
                if end < 0:
                    end = len(str_data)
                name = str_data[st_name:end].decode("utf-8", errors="replace")
                if name:
                    symbols[name] = (st_value, st_size)
        return symbols

    def symbol_bytes(self, name: str) -> bytes | None:
        if name not in self.symbols:
            return None
        value, size = self.symbols[name]
        if size <= 0:
            return None
        return self.read_va(value, size)


def _run_checked(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, check=True, **kwargs)
    except FileNotFoundError as exc:
        raise RuntimeError(f"required tool not found: {cmd[0]}") from exc
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.decode(errors="replace") if exc.stderr else ""
        raise RuntimeError(f"command failed ({' '.join(cmd)}): {stderr}") from exc


def _extract_from_rpm_bytes(rpm_bytes: bytes, source_name: str) -> bytes:
    with tempfile.TemporaryDirectory(prefix="vfs491-rpm-") as tmp:
        tmp_path = Path(tmp)
        rpm_path = tmp_path / "package.rpm"
        rpm_path.write_bytes(rpm_bytes)
        rpm2cpio = _run_checked(["rpm2cpio", str(rpm_path)], stdout=subprocess.PIPE)
        cpio = _run_checked(
            ["cpio", "-id", "--quiet"],
            cwd=tmp_path,
            input=rpm2cpio.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        del cpio
        candidates = sorted(tmp_path.rglob("validity-sensor"))
        if not candidates:
            raise RuntimeError(
                f"{source_name}: RPM payload does not contain usr/sbin/validity-sensor"
            )
        return candidates[0].read_bytes()


def _extract_from_tar(source: Path, tar: tarfile.TarFile) -> bytes:
    members = tar.getmembers()
    # 1. Direct extracted file (sp84530.tar flattened or full path).
    for member in members:
        if not member.isfile():
            continue
        normalized = member.name.lstrip("./")
        if normalized == "usr/sbin/validity-sensor" or normalized.endswith(
            "/usr/sbin/validity-sensor"
        ):
            fh = tar.extractfile(member)
            if fh is None:
                continue
            data = fh.read()
            if data[:4] == b"\x7fELF":
                return data
    # 2. Nested RPM package.
    for member in members:
        if not member.isfile():
            continue
        if member.name.lower().endswith(".rpm"):
            fh = tar.extractfile(member)
            if fh is None:
                continue
            print(f"[+] extracting validity-sensor from RPM member {member.name}")
            return _extract_from_rpm_bytes(fh.read(), member.name)
    raise RuntimeError(
        f"{source}: no usr/sbin/validity-sensor or RPM member found in archive"
    )


def load_validity_sensor(source: Path) -> bytes:
    if source.is_dir():
        candidates = [
            source / "usr/sbin/validity-sensor",
            source / "sbin/validity-sensor",
        ]
        candidates.extend(sorted(source.rglob("validity-sensor")))
        for candidate in candidates:
            if candidate.is_file():
                data = candidate.read_bytes()
                if data[:4] == b"\x7fELF":
                    return data
        raise RuntimeError(f"{source}: validity-sensor not found in directory")

    if not source.is_file():
        raise RuntimeError(f"{source}: no such file or directory")
    raw = source.read_bytes()
    if raw[:4] == b"\x7fELF":
        return raw
    if raw[:4] == b"\xed\xab\xee\xdb":
        print(f"[+] extracting validity-sensor from RPM {source}")
        return _extract_from_rpm_bytes(raw, str(source))
    if tarfile.is_tarfile(source):
        with tarfile.open(source, "r:*") as tar:
            return _extract_from_tar(source, tar)
    # Some RPMs use the newer rpm lead magic; let rpm2cpio try anyway.
    if raw[:4] == b"\xed\xab\xee\xdb" or source.suffix.lower() == ".rpm":
        print(f"[+] extracting validity-sensor from RPM {source}")
        return _extract_from_rpm_bytes(raw, str(source))
    raise RuntimeError(
        f"{source}: expected an ELF validity-sensor, tar archive, or RPM package"
    )


def extract_patches(elf: ElfImage) -> tuple[bytes, bytes]:
    patches: dict[str, bytes] = {}
    for name, symbol, expected_len in (
        ("patch1", PATCH1_SYMBOL, 693),
        ("patch2", PATCH2_SYMBOL, 1525),
    ):
        sym_data = elf.symbol_bytes(symbol)
        if sym_data is not None:
            # Symbol starts with 4-byte DownloadPatch header 02 00 00 01;
            # the wire command prepends opcode 0x06.
            wire = bytes([0x06]) + sym_data
            if len(wire) != expected_len or not wire[1:].startswith(PATCH_WIRE_PREFIX[1:]):
                raise RuntimeError(
                    f"{symbol}: unexpected symbol blob shape (len={len(wire)})"
                )
            patches[name] = wire
            continue

        # Fallback for stripped binaries matching the analyzed build.
        if name == "patch1":
            offset, body_len = PATCH1_BODY_OFFSET, PATCH1_BODY_LEN
        else:
            offset, body_len = PATCH2_BODY_OFFSET, PATCH2_BODY_LEN
        if offset + body_len > len(elf.data):
            raise RuntimeError(
                f"cannot locate {symbol}; binary is too short for fallback offset 0x{offset:x}"
            )
        body = elf.data[offset : offset + body_len]
        wire = PATCH_WIRE_PREFIX + body
        if len(wire) != expected_len:
            raise RuntimeError(f"{name}: extracted length {len(wire)} != {expected_len}")
        patches[name] = wire
    return patches["patch1"], patches["patch2"]


def write_asset(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    sha256 = hashlib.sha256(data).hexdigest()
    print(f"[+] wrote {path} ({len(data)} bytes, sha256 {sha256})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Extract external VFS491 patch/config assets from vendor package"
    )
    parser.add_argument(
        "source",
        type=Path,
        help="validity-sensor ELF, sp84530.tar, extracted directory, or RPM",
    )
    parser.add_argument(
        "-o",
        "--out-dir",
        type=Path,
        default=Path.home() / ".local/share/vfs491-rs/assets",
        help="external output directory (default: ~/.local/share/vfs491-rs/assets)",
    )
    parser.add_argument(
        "--capture-configs",
        action="store_true",
        help="also extract flcn_print* / flcn_cale* rodata blobs into capture/",
    )
    parser.add_argument(
        "--pubkey-list",
        action="store_true",
        help="also extract gSSPubKeyList into gss_pubkey.bin",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="print symbol detection details",
    )
    args = parser.parse_args(argv)

    try:
        source_bytes = load_validity_sensor(args.source)
        elf = ElfImage(source_bytes)
        if args.verbose:
            print(
                f"[*] ELF class={'64' if elf.is64 else '32'}, "
                f"symbols={len(elf.symbols)}"
            )
        patch1, patch2 = extract_patches(elf)
        args.out_dir.mkdir(parents=True, exist_ok=True)
        write_asset(args.out_dir / "patch1.bin", patch1)
        write_asset(args.out_dir / "patch2.bin", patch2)

        if args.capture_configs:
            names = sorted(
                name
                for name in elf.symbols
                if name.startswith("flcn_print") or name.startswith("flcn_cale")
            )
            if not names:
                print("[!] no flcn_print*/flcn_cale* symbols found", file=sys.stderr)
            for name in names:
                data = elf.symbol_bytes(name)
                if data:
                    write_asset(args.out_dir / "capture" / f"{name}.bin", data)

        if args.pubkey_list:
            data = elf.symbol_bytes(PUBKEY_SYMBOL)
            if data is None:
                print(
                    f"[!] symbol {PUBKEY_SYMBOL} not found; pubkey list not extracted",
                    file=sys.stderr,
                )
            else:
                write_asset(args.out_dir / "gss_pubkey.bin", data)
    except Exception as exc:  # noqa: BLE001 - CLI should report concise errors
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
