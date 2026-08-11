from __future__ import annotations

import argparse
import json
import math
import shutil
import struct
from pathlib import Path
from typing import Any


IMAGE_BASE = 0x140000000
FUNCTION_VA = 0x1403BCEB0
EXE_NAME = "SOVIET64.exe"
BACKUP_SUFFIX = ".road-speed.bak"

DEDICATED_POOL_BASE_VA = 0x140991C80
DEDICATED_POOL_SIZE = 0x100
COMMUTE_POOL_BASE_VA = 0x140991D80


PATCH_GROUPS: dict[str, dict[str, Any]] = {
    "road_mud_sidewalk_family": {
        "shared_va": 0x14090A9E4,
        "default": 35.0,
        "category": "road",
        "desc": "代表：泥土路、基础人行道、沥青人行道、有路灯沥青人行道。",
        "aliases": [
            "road_mud",
            "sidewalk_basic",
            "sidewalk_asphalt",
            "sidewalk_asphalt_lit",
        ],
        "sites": [
            {"va": 0x1403BCEF8, "prefix": "f30f5905"},
            {"va": 0x1403BD0F1, "prefix": "f30f1005"},
        ],
    },
    "road_gravel": {
        "shared_va": 0x14090AA90,
        "default": 60.0,
        "category": "road",
        "desc": "道路 / 碎石路。",
        "aliases": ["road_gravel"],
        "sites": [{"va": 0x1403BCF05, "prefix": "f30f1005"}],
    },
    "road_asphalt_family": {
        "shared_va": 0x14090ABB0,
        "default": 110.0,
        "category": "road",
        "desc": "代表：沥青路、有路灯和人行道的沥青路、无轨电车道路、单车道道路。",
        "aliases": [
            "road_asphalt",
            "road_asphalt_lit",
            "road_trolleybus",
            "road_single_lane",
        ],
        "sites": [
            {"va": 0x1403BCF3A, "prefix": "f30f1005"},
            {"va": 0x1403BCF79, "prefix": "f30f1005"},
        ],
    },
    "road_precast_tram_family": {
        "shared_va": 0x14090AB14,
        "default": 80.0,
        "category": "road",
        "desc": "代表：预制板道路、可通行有轨电车的道路、有轨电车专用道路。",
        "aliases": [
            "road_precast_panel",
            "road_tram_capable",
            "road_tram_only",
        ],
        "sites": [{"va": 0x1403BCF27, "prefix": "f30f1005"}],
    },
    "road_tram_special_family": {
        "shared_va": 0x14090AB2C,
        "default": 85.0,
        "category": "road",
        "desc": "代表：有轨电车铁路连接/特殊连接段，以及两个通常不单独显示的道路特殊子类型。",
        "aliases": [
            "road_tram_connection",
            "road_hidden_lit_special",
            "road_hidden_trolley_special",
        ],
        "sites": [
            {"va": 0x1403BCF57, "prefix": "f30f1005"},
            {"va": 0x1403BCF6B, "prefix": "f30f1005"},
        ],
    },
    "road_bridge_wooden_taxiway_family": {
        "shared_va": 0x14090A9B8,
        "default": 30.0,
        "category": "road_bridge",
        "desc": "代表：木制道路桥梁、机场滑行道、简易滑行道。",
        "aliases": [
            "road_bridge_wooden",
            "runway_taxiway",
            "runway_taxiway_simple",
        ],
        "sites": [{"va": 0x1403BCFA7, "prefix": "f30f1005"}],
    },
    "road_bridge_brick_rail_wood_family": {
        "shared_va": 0x14090AAD0,
        "default": 70.0,
        "category": "road_bridge",
        "desc": "代表：砖制道路桥梁族、木质枕轨铁路。",
        "aliases": ["road_bridge_brick_family", "rail_wood"],
        "sites": [
            {"va": 0x1403BCFEC, "prefix": "f30f1005"},
            {"va": 0x1403BD159, "prefix": "f30f1005"},
        ],
    },
    "road_bridge_main_tunnel_metro_family": {
        "shared_va": 0x14090AB88,
        "default": 100.0,
        "category": "road_bridge",
        "desc": "代表：大多数道路桥梁主族、公路隧道、地铁轨道。",
        "aliases": ["road_bridge_main_family", "road_tunnel", "rail_metro"],
        "sites": [
            {"va": 0x1403BCF8B, "prefix": "f30f100d"},
            {"va": 0x1403BD056, "prefix": "f30f1005"},
        ],
    },
    "rail_concrete_electric_family": {
        "shared_va": 0x14090AC38,
        "default": 150.0,
        "category": "rail",
        "desc": "代表：混凝土枕轨铁路、电气化铁路。",
        "aliases": ["rail_concrete", "rail_electric"],
        "sites": [{"va": 0x1403BD16C, "prefix": "f30f1005"}],
    },
    "rail_bridge_group_121": {
        "shared_va": 0x14090ABD8,
        "default": 121.0,
        "category": "rail_bridge",
        "desc": "铁路桥梁 / 121 km/h 这一组。对应铁路桥主族及其电气化变体。",
        "aliases": ["rail_bridge_group_121"],
        "sites": [{"va": 0x1403BD19C, "prefix": "f30f1005"}],
    },
    "rail_bridge_group_140": {
        "shared_va": 0x14090AC14,
        "default": 140.0,
        "category": "rail_bridge",
        "desc": "铁路桥梁 / 140 km/h 这一组。对应较快的桁架桥主族及其电气化变体。",
        "aliases": ["rail_bridge_group_140"],
        "sites": [{"va": 0x1403BD1AA, "prefix": "f30f1005"}],
    },
    "rail_bridge_group_135": {
        "shared_va": 0x14090AC08,
        "default": 135.0,
        "category": "rail_bridge",
        "desc": "铁路桥梁 / 135 km/h 这一组。对应上承式钢桁架桥及部分桁架桥、地铁桥变体。",
        "aliases": ["rail_bridge_group_135"],
        "sites": [{"va": 0x1403BD1BC, "prefix": "f30f1005"}],
    },
    "rail_tunnel_family": {
        "shared_va": 0x14090ABD4,
        "default": 120.0,
        "category": "rail_tunnel",
        "desc": "代表：铁路隧道、地铁隧道。",
        "aliases": ["rail_tunnel", "metro_tunnel"],
        "sites": [{"va": 0x1403BCEB5, "prefix": "f30f1015"}],
    },
    "sidewalk_dirt": {
        "shared_va": 0x14090A8E4,
        "default": 15.0,
        "category": "sidewalk",
        "desc": "人行道 / 泥土路人行道。",
        "aliases": ["sidewalk_dirt"],
        "sites": [{"va": 0x1403BD0D6, "prefix": "f30f1005"}],
    },
    "runway_main_family": {
        "shared_va": 0x14090AA40,
        "default": 50.0,
        "category": "airport",
        "desc": "代表：机场跑道、简易跑道。",
        "aliases": ["runway_main", "runway_main_simple"],
        "sites": [{"va": 0x1403BD1F1, "prefix": "f30f1005"}],
    },
}


LEGACY_KEY_TO_GROUP: dict[str, str] = {}
for group_key, info in PATCH_GROUPS.items():
    for alias in info["aliases"]:
        LEGACY_KEY_TO_GROUP[alias] = group_key

GROUP_ORDER = list(PATCH_GROUPS)
for index, group_key in enumerate(GROUP_ORDER):
    PATCH_GROUPS[group_key]["dedicated_va"] = DEDICATED_POOL_BASE_VA + index * 4


def load_bytes(path: Path) -> bytearray:
    return bytearray(path.read_bytes())


def read_u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def read_u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def read_u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def read_i32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<i", data, offset)[0]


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


def verify_function_signature(data: bytes) -> None:
    offset = va_to_file_offset(data, FUNCTION_VA)
    expected = bytes.fromhex("0FB6442428F30F10")
    actual = bytes(data[offset : offset + len(expected)])
    if actual != expected:
        raise ValueError(
            "Unexpected FUN_1403BCD50 signature. This game build does not match the patcher."
        )


def verify_dedicated_pool(data: bytearray) -> None:
    start = va_to_file_offset(data, DEDICATED_POOL_BASE_VA)
    pool = data[start : start + DEDICATED_POOL_SIZE]
    if len(pool) != DEDICATED_POOL_SIZE:
        raise ValueError("Dedicated road-speed pool is outside the mapped file.")
    road_pool_used = len(PATCH_GROUPS) * 4
    road_pool_end = road_pool_used
    commute_pool_start = COMMUTE_POOL_BASE_VA - DEDICATED_POOL_BASE_VA
    gap_slice = pool[road_pool_end:commute_pool_start]
    if any(gap_slice):
        import itertools
        dirty_vas: list[tuple[int, int]] = []
        for byte_val, group in itertools.groupby(
            enumerate(gap_slice, start=road_pool_end),
            key=lambda t: t[1] != 0,
        ):
            if byte_val:
                indices = [idx for idx, _ in group]
                dirty_vas.append((indices[0], indices[-1]))
        print(
            "[WARN] road-speed pool gap contains stale bytes from a legacy patch. "
            "Zeroing them before patching:"
        )
        for lo, hi in dirty_vas:
            pool_va_lo = DEDICATED_POOL_BASE_VA + lo
            pool_va_hi = DEDICATED_POOL_BASE_VA + hi
            data[start + lo : start + hi + 1] = b"\x00" * (hi - lo + 1)
            print(f"       0x{pool_va_lo:X} - 0x{pool_va_hi:X}  ({hi - lo + 1} bytes)")


def aliases_for(group_key: str) -> list[str]:
    return list(PATCH_GROUPS[group_key]["aliases"])


def parse_config_value(value: Any) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, dict):
        if "value_kph" in value:
            return float(value["value_kph"])
        if "value" in value:
            return float(value["value"])
    raise ValueError(f"Unsupported config value: {value!r}")


def read_config_section(raw: dict[str, Any], section_name: str, allowed_keys: dict[str, Any]) -> dict[str, float]:
    entries = raw.get(section_name, {})
    result: dict[str, float] = {}
    for key, value in entries.items():
        if key.startswith("_"):
            continue
        group_key = key
        if key not in allowed_keys:
            group_key = LEGACY_KEY_TO_GROUP.get(key, "")
        if group_key not in allowed_keys:
            raise ValueError(f"Unknown config key in {section_name}: {key}")
        parsed = parse_config_value(value)
        existing = result.get(group_key)
        if existing is not None and not math.isclose(existing, parsed, rel_tol=0.0, abs_tol=1e-6):
            raise ValueError(
                f"Conflicting config values for {group_key}: {existing} and {parsed}. "
                f"These keys map to the same underlying road-speed group."
            )
        result[group_key] = parsed
    return result


def read_config(path: Path) -> dict[str, float]:
    raw: Any = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Config root must be a JSON object.")

    exe_entries = raw.get("entries")
    if exe_entries is None:
        exe_entries = raw.get("speeds", {})
    if not isinstance(exe_entries, dict):
        raise ValueError("entries must be a JSON object.")

    normalized = dict(raw)
    normalized["entries"] = exe_entries
    return read_config_section(normalized, "entries", PATCH_GROUPS)


def all_groups_use_shared_targets(data: bytes) -> bool:
    for group_key, info in PATCH_GROUPS.items():
        if any(target != info["shared_va"] for target in group_target_vas(data, group_key)):
            return False
    return True


def ensure_backup(path: Path, data: bytes) -> Path:
    backup_path = path.with_name(path.name + BACKUP_SUFFIX)
    if not backup_path.exists() or all_groups_use_shared_targets(data):
        shutil.copy2(path, backup_path)
    return backup_path


def format_aliases(group_key: str) -> str:
    aliases = aliases_for(group_key)
    return ", ".join(aliases) if aliases else "-"


def format_speed_value(value: float) -> str:
    if math.isclose(value, round(value), rel_tol=0.0, abs_tol=1e-6):
        return str(int(round(value)))
    return f"{value:.6f}".rstrip("0").rstrip(".")


def get_site_prefix(data: bytes, site_va: int) -> bytes:
    offset = va_to_file_offset(data, site_va)
    return bytes(data[offset : offset + 4])


def get_site_target_va(data: bytes, site_va: int) -> int:
    offset = va_to_file_offset(data, site_va)
    disp = read_i32(data, offset + 4)
    return site_va + 8 + disp


def set_site_target_va(data: bytearray, site_va: int, target_va: int) -> None:
    disp = target_va - (site_va + 8)
    if not -(2**31) <= disp < 2**31:
        raise ValueError(f"Target 0x{target_va:X} is out of RIP-relative range for 0x{site_va:X}.")
    offset = va_to_file_offset(data, site_va)
    struct.pack_into("<i", data, offset + 4, disp)


def verify_sites(data: bytes) -> None:
    for group_key, info in PATCH_GROUPS.items():
        shared_va = info["shared_va"]
        dedicated_va = info["dedicated_va"]
        for site in info["sites"]:
            site_va = site["va"]
            expected_prefix = bytes.fromhex(site["prefix"])
            actual_prefix = get_site_prefix(data, site_va)
            if actual_prefix != expected_prefix:
                raise ValueError(
                    f"Unexpected opcode prefix at 0x{site_va:X}: {actual_prefix.hex()} "
                    f"(expected {expected_prefix.hex()})"
                )
            current_target = get_site_target_va(data, site_va)
            if current_target not in {shared_va, dedicated_va}:
                raise ValueError(
                    f"Unexpected target at 0x{site_va:X}: 0x{current_target:X}. "
                    f"Expected shared 0x{shared_va:X} or dedicated 0x{dedicated_va:X}."
                )


def group_target_vas(data: bytes, group_key: str) -> list[int]:
    return [get_site_target_va(data, site["va"]) for site in PATCH_GROUPS[group_key]["sites"]]


def group_current_value(data: bytes, group_key: str) -> float:
    targets = group_target_vas(data, group_key)
    if len(set(targets)) != 1:
        raise ValueError(f"Inconsistent instruction targets for {group_key}: {targets}")
    return read_f32(data, targets[0])


def cmd_inspect(exe_path: Path) -> int:
    data = load_bytes(exe_path)
    verify_function_signature(data)
    verify_dedicated_pool(data)
    verify_sites(data)
    print(f"Target: {exe_path}")
    print(f"Function: 0x{FUNCTION_VA:X}")
    print(f"Dedicated pool: 0x{DEDICATED_POOL_BASE_VA:X}-0x{DEDICATED_POOL_BASE_VA + DEDICATED_POOL_SIZE - 1:X}")
    print()
    for key, info in PATCH_GROUPS.items():
        targets = group_target_vas(data, key)
        current_target = targets[0]
        current = read_f32(data, current_target)
        source = "dedicated" if current_target == info["dedicated_va"] else "shared"
        print(
            f"[{info['category']}] {key}\n"
            f"  current={current:.3f} default={info['default']:.3f}\n"
            f"  source={source} target=0x{current_target:X} shared=0x{info['shared_va']:X} dedicated=0x{info['dedicated_va']:X}\n"
            f"  desc={info['desc']}\n"
            f"  covers={format_aliases(key)}"
        )
    return 0


def cmd_patch(exe_path: Path, config_path: Path) -> int:
    data = load_bytes(exe_path)
    verify_function_signature(data)
    verify_dedicated_pool(data)
    verify_sites(data)
    speeds = read_config(config_path)
    backup_path = ensure_backup(exe_path, data)
    print(f"Backup: {backup_path}")

    for key, info in PATCH_GROUPS.items():
        target_va = info["dedicated_va"]
        set_value = speeds.get(key, info["default"])
        before_target = group_target_vas(data, key)[0]
        before_value = read_f32(data, before_target)
        for site in info["sites"]:
            set_site_target_va(data, site["va"], target_va)
        write_f32(data, target_va, set_value)
        after_target = group_target_vas(data, key)[0]
        after_value = read_f32(data, after_target)
        print(
            f"{key:36} {format_speed_value(before_value):>6} -> {format_speed_value(after_value):>6} "
            f"(target 0x{before_target:X} -> 0x{after_target:X})"
        )

    try:
        exe_path.write_bytes(data)
    except PermissionError as exc:
        raise PermissionError(
            f"Cannot write {exe_path}. Close the game before patching EXE constants."
        ) from exc
    print(f"Patched road speed groups by retargeting FUN_0x{FUNCTION_VA:X} to dedicated constants.")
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
        description="Patch road/path speed constants in SOVIET64.exe."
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
        default=Path(__file__).resolve().with_name("road_speed_config.json"),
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
