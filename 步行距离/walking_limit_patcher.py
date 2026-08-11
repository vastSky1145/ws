from __future__ import annotations

import argparse
import json
import math
import shutil
import struct
from pathlib import Path
from typing import Any


IMAGE_BASE = 0x140000000
EXE_NAME = "SOVIET64.exe"
BACKUP_SUFFIX = ".walking-limit.bak"
DEFAULT_LIMIT_METERS = 480.0

INLINE_BUILDER_FUNCTION_VA = 0x14012E1D0
POOL_BUILDER_FUNCTION_VA = 0x14012E6E0
CUTOFF_FUNCTION_VA = 0x1405793D0
PANEL_OVERLAY_FUNCTION_VA = 0x14043EDB0

INLINE_LIMIT_VA = 0x14012E2E1
SHARED_POOL_LIMIT_VA = 0x14090AEE0
DEDICATED_POOL_LIMIT_VA = 0x14090AEEC
POOL_REDIRECT_DISP_VA = 0x14012E7B3
POOL_REDIRECT_INSN_VA = 0x14012E7AF

PANEL_PREVIEW_LIMIT_POOL_VA = 0x140951DE4
PANEL_PREVIEW_LIMIT_POOL_BLOCK_VA = 0x140951DE0
PANEL_PREVIEW_LIMIT_POOL_SIZE = 0x20
DEDICATED_POOL_RESERVED_SIZE = 0x8
PANEL_PREVIEW_SITES: tuple[dict[str, Any], ...] = (
    {
        "name": "panel_walk_overlay_primary",
        "function_va": PANEL_OVERLAY_FUNCTION_VA,
        "insn_va": 0x14043EEEA,
        "disp_va": 0x14043EEEE,
        "insn_len": 8,
        "opcode": bytes.fromhex("F30F1005"),
    },
    {
        "name": "panel_walk_overlay_fallback",
        "function_va": PANEL_OVERLAY_FUNCTION_VA,
        "insn_va": 0x14043F6D5,
        "disp_va": 0x14043F6D9,
        "insn_len": 8,
        "opcode": bytes.fromhex("F30F1005"),
    },
)

PANEL_SOURCE_BUILDING_OFFSET = 0xD298
BUILDING_WALK_LIST_BEGIN_OFFSET = 0xCA8
BUILDING_WALK_LIST_END_OFFSET = 0xCB0
BUILDING_WALK_LIST_ENTRY_STRIDE = 0xF0
BUILDING_WALK_LIST_ENTRY_BUILDING_PTR_OFFSET = 0x8

PATCH_KEY = "walking_workplace_limit"

FUNCTION_SIGNATURES: dict[int, str] = {
    INLINE_BUILDER_FUNCTION_VA: "488BC45556574154415541564157488D",
    POOL_BUILDER_FUNCTION_VA: "488BC45557415441564157488DA898FC",
    CUTOFF_FUNCTION_VA: "4053565741554881ECC8000000488B42",
    PANEL_OVERLAY_FUNCTION_VA: "488BC448894808555356574154415541",
}

PATCH_INFO: dict[str, Any] = {
    "default_meters": DEFAULT_LIMIT_METERS,
    "desc": (
        "居民步行前往工作建筑时，建筑 walking-list 重建阶段使用的最大距离阈值。"
        "当前版本会同时修改 building-side cache 的两条重建路径，以及建筑面板"
        "“可步行前往的建筑”可视 overlay 的两处独立 480m 读点，"
        "因此会影响真实可步行范围，并且已经实测覆盖建筑面板与蓝图摆放 walking 预览。"
    ),
}


def load_bytes(path: Path) -> bytearray:
    return bytearray(path.read_bytes())


def read_u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def read_u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def read_u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def rva_to_file_offset(data: bytes, rva: int) -> int:
    pe_offset = read_u32(data, 0x3C)
    if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise ValueError("Not a valid PE file.")

    number_of_sections = read_u16(data, pe_offset + 6)
    optional_header_size = read_u16(data, pe_offset + 20)
    optional_header_offset = pe_offset + 24
    magic = read_u16(data, optional_header_offset)
    if magic != 0x20B:
        raise ValueError("Only PE32+ is supported.")

    image_base = read_u64(data, optional_header_offset + 24)
    if image_base != IMAGE_BASE:
        raise ValueError(f"Unexpected image base 0x{image_base:X}.")

    section_offset = optional_header_offset + optional_header_size
    for index in range(number_of_sections):
        base = section_offset + index * 40
        virtual_size = read_u32(data, base + 8)
        virtual_address = read_u32(data, base + 12)
        raw_size = read_u32(data, base + 16)
        raw_ptr = read_u32(data, base + 20)
        mapped_size = max(virtual_size, raw_size)
        if virtual_address <= rva < virtual_address + mapped_size:
            return raw_ptr + (rva - virtual_address)

    raise ValueError(f"RVA 0x{rva:X} is not inside any section.")


def va_to_file_offset(data: bytes, va: int) -> int:
    return rva_to_file_offset(data, va - IMAGE_BASE)


def read_f32(data: bytes, va: int) -> float:
    return struct.unpack_from("<f", data, va_to_file_offset(data, va))[0]


def write_f32(data: bytearray, va: int, value: float) -> None:
    struct.pack_into("<f", data, va_to_file_offset(data, va), float(value))


def read_bytes_at(data: bytes, va: int, size: int) -> bytes:
    offset = va_to_file_offset(data, va)
    return bytes(data[offset : offset + size])


def write_bytes_at(data: bytearray, va: int, raw: bytes) -> None:
    offset = va_to_file_offset(data, va)
    data[offset : offset + len(raw)] = raw


def verify_function_signatures(data: bytes) -> None:
    for function_va, expected_hex in FUNCTION_SIGNATURES.items():
        expected = bytes.fromhex(expected_hex)
        actual = read_bytes_at(data, function_va, len(expected))
        if actual != expected:
            raise ValueError(
                f"Unexpected function signature at 0x{function_va:X}. "
                "This game build does not match the walking-limit patcher."
            )


def verify_pool_redirect_instruction(data: bytes) -> None:
    insn = read_bytes_at(data, POOL_REDIRECT_INSN_VA, 8)
    if insn[:4] != bytes.fromhex("F30F1005"):
        raise ValueError(
            f"Unexpected instruction at 0x{POOL_REDIRECT_INSN_VA:X}; "
            "the pooled walking-limit load no longer matches the expected MOVSS form."
        )


def verify_site_opcode(data: bytes, site: dict[str, Any]) -> None:
    insn = read_bytes_at(data, site["insn_va"], site["insn_len"])
    opcode = site["opcode"]
    if insn[: len(opcode)] != opcode:
        raise ValueError(
            f"Unexpected instruction at 0x{site['insn_va']:X}; "
            f"{site['name']} no longer matches the expected opcode form."
        )


def verify_panel_preview_pool(data: bytes) -> None:
    pool = read_bytes_at(data, PANEL_PREVIEW_LIMIT_POOL_BLOCK_VA, PANEL_PREVIEW_LIMIT_POOL_SIZE)
    if any(pool[DEDICATED_POOL_RESERVED_SIZE:]):
        raise ValueError(
            "The chosen panel preview dedicated pool is not empty in this build. "
            "Pick a different zero-filled slack region before patching."
        )


def verify_panel_preview_sites(data: bytes) -> None:
    for site in PANEL_PREVIEW_SITES:
        verify_site_opcode(data, site)


def get_pool_target_va(data: bytes) -> int:
    disp_bytes = read_bytes_at(data, POOL_REDIRECT_DISP_VA, 4)
    disp = struct.unpack("<i", disp_bytes)[0]
    next_va = POOL_REDIRECT_INSN_VA + 8
    return next_va + disp


def set_pool_target_va(data: bytearray, target_va: int) -> None:
    next_va = POOL_REDIRECT_INSN_VA + 8
    disp = target_va - next_va
    if not -(2**31) <= disp < 2**31:
        raise ValueError(f"Target VA 0x{target_va:X} is out of RIP-relative range.")
    write_bytes_at(data, POOL_REDIRECT_DISP_VA, struct.pack("<i", disp))


def get_site_target_va(data: bytes, site: dict[str, Any]) -> int:
    disp_bytes = read_bytes_at(data, site["disp_va"], 4)
    disp = struct.unpack("<i", disp_bytes)[0]
    next_va = site["insn_va"] + site["insn_len"]
    return next_va + disp


def set_site_target_va(data: bytearray, site: dict[str, Any], target_va: int) -> None:
    next_va = site["insn_va"] + site["insn_len"]
    disp = target_va - next_va
    if not -(2**31) <= disp < 2**31:
        raise ValueError(f"Target VA 0x{target_va:X} is out of RIP-relative range.")
    write_bytes_at(data, site["disp_va"], struct.pack("<i", disp))


def describe_target_source(target_va: int) -> str:
    if target_va == DEDICATED_POOL_LIMIT_VA:
        return "dedicated"
    if target_va == PANEL_PREVIEW_LIMIT_POOL_VA:
        return "panel-dedicated"
    if target_va == SHARED_POOL_LIMIT_VA:
        return "shared"
    return "custom"


def parse_config_value(value: Any) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, dict):
        has_value = "value_meters" in value or "value_raw" in value or "value" in value
        if not has_value:
            raise ValueError(f"Unsupported config value: {value!r}")
        if "value_meters" in value:
            return float(value["value_meters"])
        if "value_raw" in value:
            return float(value["value_raw"])
        return float(value["value"])
    raise ValueError(f"Unsupported config value: {value!r}")


def read_config(path: Path) -> dict[str, float]:
    raw: Any = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Config root must be a JSON object.")

    entries = raw.get("entries", {})
    if not isinstance(entries, dict):
        raise ValueError("entries must be a JSON object.")

    result: dict[str, float] = {}
    for key, value in entries.items():
        if key.startswith("_"):
            continue
        if key != PATCH_KEY:
            raise ValueError(f"Unknown config key in entries: {key}")
        result[key] = parse_config_value(value)
    return result


def ensure_backup(path: Path) -> Path:
    backup_path = path.with_name(path.name + BACKUP_SUFFIX)
    if not backup_path.exists():
        shutil.copy2(path, backup_path)
    return backup_path


def format_value(value: float) -> str:
    if math.isclose(value, round(value), rel_tol=0.0, abs_tol=1e-6):
        return str(int(round(value)))
    return f"{value:.6f}".rstrip("0").rstrip(".")


def cmd_inspect(exe_path: Path) -> int:
    data = load_bytes(exe_path)
    verify_function_signatures(data)
    verify_pool_redirect_instruction(data)
    verify_panel_preview_sites(data)
    verify_panel_preview_pool(data)

    inline_value = read_f32(data, INLINE_LIMIT_VA)
    pool_target_va = get_pool_target_va(data)
    pooled_value = read_f32(data, pool_target_va)
    dedicated_value = read_f32(data, DEDICATED_POOL_LIMIT_VA)
    shared_value = read_f32(data, SHARED_POOL_LIMIT_VA)
    panel_dedicated_value = read_f32(data, PANEL_PREVIEW_LIMIT_POOL_VA)
    panel_preview_lines: list[str] = []
    for site in PANEL_PREVIEW_SITES:
        site_target_va = get_site_target_va(data, site)
        site_value = read_f32(data, site_target_va)
        panel_preview_lines.append(
            f"  {site['name']}={site_value:.3f}m source={describe_target_source(site_target_va)} "
            f"source_va=0x{site_target_va:X} insn_va=0x{site['insn_va']:X}"
        )

    print(f"Target: {exe_path}")
    print(f"Inline builder: 0x{INLINE_BUILDER_FUNCTION_VA:X}")
    print(f"Pooled builder: 0x{POOL_BUILDER_FUNCTION_VA:X}")
    print(f"Cutoff helper: 0x{CUTOFF_FUNCTION_VA:X}")
    print(f"Panel overlay builder: 0x{PANEL_OVERLAY_FUNCTION_VA:X}")
    print()
    print(
        f"[walking] {PATCH_KEY}\n"
        f"  inline_current={inline_value:.3f}m va=0x{INLINE_LIMIT_VA:X}\n"
        f"  pooled_current={pooled_value:.3f}m source={describe_target_source(pool_target_va)} source_va=0x{pool_target_va:X}\n"
        f"  dedicated_pool_current={dedicated_value:.3f}m dedicated_va=0x{DEDICATED_POOL_LIMIT_VA:X}\n"
        f"  shared_pool_current={shared_value:.3f}m shared_va=0x{SHARED_POOL_LIMIT_VA:X}\n"
        f"  panel_dedicated_current={panel_dedicated_value:.3f}m dedicated_va=0x{PANEL_PREVIEW_LIMIT_POOL_VA:X}\n"
        f"{chr(10).join(panel_preview_lines)}\n"
        f"  note=patched walking range now also covers the verified panel/blueprint preview readers\n"
        f"  default={PATCH_INFO['default_meters']:.3f}m\n"
        f"  desc={PATCH_INFO['desc']}"
    )
    return 0


def cmd_patch(exe_path: Path, config_path: Path) -> int:
    data = load_bytes(exe_path)
    verify_function_signatures(data)
    verify_pool_redirect_instruction(data)
    verify_panel_preview_sites(data)
    verify_panel_preview_pool(data)
    values = read_config(config_path)
    if PATCH_KEY not in values:
        raise ValueError(f"Config must define entries.{PATCH_KEY}.")

    new_limit = values[PATCH_KEY]
    backup_path = ensure_backup(exe_path)
    before_inline = read_f32(data, INLINE_LIMIT_VA)
    before_pool_target = get_pool_target_va(data)
    before_pool_value = read_f32(data, before_pool_target)
    before_panel_targets = [get_site_target_va(data, site) for site in PANEL_PREVIEW_SITES]
    before_panel_values = [read_f32(data, target_va) for target_va in before_panel_targets]

    write_f32(data, INLINE_LIMIT_VA, new_limit)
    set_pool_target_va(data, DEDICATED_POOL_LIMIT_VA)
    write_f32(data, DEDICATED_POOL_LIMIT_VA, new_limit)
    for site in PANEL_PREVIEW_SITES:
        set_site_target_va(data, site, PANEL_PREVIEW_LIMIT_POOL_VA)
    write_f32(data, PANEL_PREVIEW_LIMIT_POOL_VA, new_limit)

    after_pool_target = get_pool_target_va(data)
    after_inline = read_f32(data, INLINE_LIMIT_VA)
    after_pool_value = read_f32(data, after_pool_target)
    after_panel_target = read_f32(data, PANEL_PREVIEW_LIMIT_POOL_VA)

    print(f"Backup: {backup_path}")
    print(
        f"{PATCH_KEY:28} "
        f"inline {format_value(before_inline):>8}m -> {format_value(after_inline):>8}m "
        f"(va=0x{INLINE_LIMIT_VA:X})"
    )
    print(
        f"{'':28} "
        f"pooled {format_value(before_pool_value):>8}m -> {format_value(after_pool_value):>8}m "
        f"(source 0x{before_pool_target:X} -> 0x{after_pool_target:X})"
    )
    for site, before_target_va, before_value in zip(PANEL_PREVIEW_SITES, before_panel_targets, before_panel_values):
        print(
            f"{'':28} "
            f"{site['name'][:20]:20} "
            f"{format_value(before_value):>8}m -> {format_value(after_panel_target):>8}m "
            f"(source 0x{before_target_va:X} -> 0x{PANEL_PREVIEW_LIMIT_POOL_VA:X})"
        )

    try:
        exe_path.write_bytes(data)
    except PermissionError as exc:
        raise PermissionError(
            f"Cannot write {exe_path}. Close the game before patching EXE constants."
        ) from exc
    print(
        "Patched both building-side walking-list rebuild paths and redirected the building-panel "
        "walking overlay's two independent 480m reads to a dedicated pool."
    )
    return 0


def cmd_restore(exe_path: Path) -> int:
    backup_path = exe_path.with_name(exe_path.name + BACKUP_SUFFIX)
    if not backup_path.exists():
        raise FileNotFoundError(f"Backup not found: {backup_path}")
    try:
        shutil.copy2(backup_path, exe_path)
    except PermissionError as exc:
        raise PermissionError(f"Cannot restore {exe_path} while the game is running.") from exc
    print(f"Restored from {backup_path}")
    return 0


def default_exe_path() -> Path:
    return Path(__file__).resolve().with_name(EXE_NAME)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Patch resident walking-to-work distance limit in SOVIET64.exe."
    )
    parser.add_argument(
        "command",
        choices=["inspect", "patch", "restore"],
        help="inspect current values, patch from config, or restore from backup",
    )
    parser.add_argument(
        "--exe",
        type=Path,
        default=default_exe_path(),
        help="Path to SOVIET64.exe",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path(__file__).resolve().with_name("walking_limit_config.json"),
        help="Path to JSON config used by patch",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    exe_path = args.exe.resolve()
    if not exe_path.exists():
        raise FileNotFoundError(f"Game executable not found: {exe_path}")

    if args.command == "inspect":
        return cmd_inspect(exe_path)
    if args.command == "patch":
        if not args.config.exists():
            raise FileNotFoundError(f"Config not found: {args.config}")
        return cmd_patch(exe_path, args.config.resolve())
    return cmd_restore(exe_path)


if __name__ == "__main__":
    raise SystemExit(main())
