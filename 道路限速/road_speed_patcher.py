from __future__ import annotations

import math
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent))

from _common.patcher_core import (  # noqa: E402
    ConfigError,
    OwnedRange,
    PEImage,
    PatchPlan,
    PatchStatus,
    VerificationError,
    assert_bytes,
    f32,
    put_f32,
    read_json_object,
    rip_target,
    run_patcher,
    set_rip_target,
)


PATCH_ID = "road-speed"
PATCH_NAME = "道路、铁路与跑道限速"
CONFIG_NAME = "road_speed_config.json"
FUNCTION_VA = 0x1403BCF50
FUNCTION_PREFIX = bytes.fromhex("0F B6 44 24 28 F3 0F 10")
POOL_BASE_VA = 0x140991C80


@dataclass(frozen=True)
class Site:
    va: int
    prefix: bytes


@dataclass(frozen=True)
class Group:
    key: str
    category: str
    description: str
    aliases: tuple[str, ...]
    shared_va: int
    default: float
    sites: tuple[Site, ...]
    dedicated_va: int = 0


_GROUPS = (
    Group(
        "road_mud_sidewalk_family", "道路", "泥土路及基础/沥青人行道族",
        ("road_mud", "sidewalk_basic", "sidewalk_asphalt", "sidewalk_asphalt_lit"),
        0x14090A9CC, 35.0,
        (Site(0x1403BCF98, bytes.fromhex("F3 0F 59 05")), Site(0x1403BD191, bytes.fromhex("F3 0F 10 05"))),
    ),
    Group(
        "road_gravel", "道路", "碎石路", ("road_gravel",),
        0x14090AA78, 60.0,
        (Site(0x1403BCFA5, bytes.fromhex("F3 0F 10 05")),),
    ),
    Group(
        "road_asphalt_family", "道路", "沥青、照明、无轨电车及单车道路族",
        ("road_asphalt", "road_asphalt_lit", "road_trolleybus", "road_single_lane"),
        0x14090AB98, 110.0,
        (Site(0x1403BCFDA, bytes.fromhex("F3 0F 10 05")), Site(0x1403BD019, bytes.fromhex("F3 0F 10 05"))),
    ),
    Group(
        "road_precast_tram_family", "道路", "预制板及有轨电车道路族",
        ("road_precast_panel", "road_tram_capable", "road_tram_only"),
        0x14090AAFC, 80.0,
        (Site(0x1403BCFC7, bytes.fromhex("F3 0F 10 05")),),
    ),
    Group(
        "road_tram_special_family", "道路", "有轨电车连接及特殊道路子类型",
        ("road_tram_connection", "road_hidden_lit_special", "road_hidden_trolley_special"),
        0x14090AB14, 85.0,
        (Site(0x1403BCFF7, bytes.fromhex("F3 0F 10 05")), Site(0x1403BD00B, bytes.fromhex("F3 0F 10 05"))),
    ),
    Group(
        "road_bridge_wooden_taxiway_family", "道路桥梁", "木桥及机场滑行道族",
        ("road_bridge_wooden", "runway_taxiway", "runway_taxiway_simple"),
        0x14090A9A0, 30.0,
        (Site(0x1403BD047, bytes.fromhex("F3 0F 10 05")),),
    ),
    Group(
        "road_bridge_brick_rail_wood_family", "桥梁/铁路", "砖桥及木枕铁路族",
        ("road_bridge_brick_family", "rail_wood"),
        0x14090AAB8, 70.0,
        (Site(0x1403BD08C, bytes.fromhex("F3 0F 10 05")), Site(0x1403BD1F9, bytes.fromhex("F3 0F 10 05"))),
    ),
    Group(
        "road_bridge_main_tunnel_metro_family", "桥梁/隧道", "主道路桥、公路隧道及地铁轨道族",
        ("road_bridge_main_family", "road_tunnel", "rail_metro"),
        0x14090AB70, 100.0,
        (Site(0x1403BD02B, bytes.fromhex("F3 0F 10 0D")), Site(0x1403BD0F6, bytes.fromhex("F3 0F 10 05"))),
    ),
    Group(
        "rail_concrete_electric_family", "铁路", "混凝土枕轨及电气化铁路",
        ("rail_concrete", "rail_electric"),
        0x14090AC20, 150.0,
        (Site(0x1403BD20C, bytes.fromhex("F3 0F 10 05")),),
    ),
    Group(
        "rail_bridge_group_121", "铁路桥梁", "121 km/h 铁路桥梁组",
        ("rail_bridge_group_121",),
        0x14090ABC0, 121.0,
        (Site(0x1403BD23C, bytes.fromhex("F3 0F 10 05")),),
    ),
    Group(
        "rail_bridge_group_140", "铁路桥梁", "140 km/h 铁路桥梁组",
        ("rail_bridge_group_140",),
        0x14090ABFC, 140.0,
        (Site(0x1403BD24A, bytes.fromhex("F3 0F 10 05")),),
    ),
    Group(
        "rail_bridge_group_135", "铁路桥梁", "135 km/h 铁路桥梁组",
        ("rail_bridge_group_135",),
        0x14090ABF0, 135.0,
        (Site(0x1403BD25C, bytes.fromhex("F3 0F 10 05")),),
    ),
    Group(
        "rail_tunnel_family", "铁路隧道", "铁路及地铁隧道",
        ("rail_tunnel", "metro_tunnel"),
        0x14090ABBC, 120.0,
        (Site(0x1403BCF55, bytes.fromhex("F3 0F 10 15")),),
    ),
    Group(
        "sidewalk_dirt", "人行道", "泥土路人行道",
        ("sidewalk_dirt",),
        0x14090A8CC, 15.0,
        (Site(0x1403BD176, bytes.fromhex("F3 0F 10 05")),),
    ),
    Group(
        "runway_main_family", "机场", "机场跑道及简易跑道",
        ("runway_main", "runway_main_simple"),
        0x14090AA28, 50.0,
        (Site(0x1403BD291, bytes.fromhex("F3 0F 10 05")),),
    ),
)

GROUPS = tuple(
    Group(
        group.key,
        group.category,
        group.description,
        group.aliases,
        group.shared_va,
        group.default,
        group.sites,
        POOL_BASE_VA + index * 4,
    )
    for index, group in enumerate(_GROUPS)
)
GROUP_BY_KEY = {group.key: group for group in GROUPS}
ALIAS_TO_KEY = {
    alias: group.key for group in GROUPS for alias in group.aliases
}
POOL_SIZE = len(GROUPS) * 4


def owned_ranges(image: PEImage) -> tuple[OwnedRange, ...]:
    ranges: list[OwnedRange] = []
    for group in GROUPS:
        for site in group.sites:
            ranges.append(
                OwnedRange(
                    f"{group.key}@0x{site.va:X} RIP 位移",
                    image.va_to_offset(site.va + 4, 4),
                    4,
                )
            )
    ranges.append(
        OwnedRange(
            "道路限速专用常量池",
            image.va_to_offset(POOL_BASE_VA, POOL_SIZE),
            POOL_SIZE,
        )
    )
    return tuple(ranges)


def verify(image: PEImage) -> tuple[str, dict[str, tuple[int, ...]]]:
    assert_bytes(image, FUNCTION_VA, FUNCTION_PREFIX, "道路限速函数")
    targets: dict[str, tuple[int, ...]] = {}
    all_original = True
    all_patched = True
    for group in GROUPS:
        current: list[int] = []
        for site in group.sites:
            assert_bytes(image, site.va, site.prefix, f"{group.key} 读取点")
            target = rip_target(image, site.va)
            if target not in (group.shared_va, group.dedicated_va):
                raise VerificationError(
                    f"{group.key} 的读取点 0x{site.va:X} 指向未知地址 0x{target:X}。"
                )
            current.append(target)
            all_original &= target == group.shared_va
            all_patched &= target == group.dedicated_va
        targets[group.key] = tuple(current)

    pool = image.read(POOL_BASE_VA, POOL_SIZE)
    if all_original and pool == b"\x00" * POOL_SIZE:
        state = "original"
    elif all_patched and all(
        math.isfinite(image.f32(group.dedicated_va))
        and image.f32(group.dedicated_va) > 0.0
        for group in GROUPS
    ):
        state = "patched"
    else:
        state = "unknown"
    return state, targets


def _parse_value(raw: object, key: str) -> float:
    value: object = raw
    if isinstance(raw, dict):
        if "value_kph" in raw:
            value = raw["value_kph"]
        elif "value" in raw:
            value = raw["value"]
        else:
            raise ConfigError(f"entries.{key} 缺少 value_kph。")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"entries.{key} 必须是数字或包含 value_kph。")
    number = float(value)
    if not math.isfinite(number) or not 0.0 < number <= 1_000_000_000.0:
        raise ConfigError(f"entries.{key} 必须是 0 到 1,000,000,000 之间的有限正数。")
    return f32(number, f"entries.{key}")


def load_values(config_path: Path) -> dict[str, float]:
    config = read_json_object(config_path)
    raw_entries: object = config.get("entries", config.get("speeds"))
    if not isinstance(raw_entries, dict):
        raise ConfigError("配置缺少 entries 对象。")
    values: dict[str, float] = {}
    for raw_key, raw_value in raw_entries.items():
        if not isinstance(raw_key, str) or raw_key.startswith("_"):
            continue
        key = raw_key if raw_key in GROUP_BY_KEY else ALIAS_TO_KEY.get(raw_key)
        if key is None:
            raise ConfigError(f"entries 包含未知键：{raw_key}。")
        parsed = _parse_value(raw_value, raw_key)
        previous = values.get(key)
        if previous is not None and not math.isclose(
            previous, parsed, rel_tol=0.0, abs_tol=1e-6
        ):
            raise ConfigError(f"映射到 {key} 的多个配置值互相冲突。")
        values[key] = parsed
    missing = [group.key for group in GROUPS if group.key not in values]
    if missing:
        raise ConfigError("entries 缺少限速组：" + ", ".join(missing))
    return values


def _effective_value(image: PEImage, targets: tuple[int, ...]) -> float | None:
    if not targets or len(set(targets)) != 1:
        return None
    return image.f32(targets[0])


def status_builder(image: PEImage, config_path: Path) -> PatchStatus:
    state, targets = verify(image)
    label = {
        "original": "原版道路限速读取点",
        "patched": "已启用道路限速专用常量池",
        "unknown": "未知或部分状态",
    }[state]
    lines = [
        f"函数：0x{FUNCTION_VA:X}",
        f"专用常量池：0x{POOL_BASE_VA:X}-0x{POOL_BASE_VA + POOL_SIZE - 1:X}",
    ]
    for group in GROUPS:
        value = _effective_value(image, targets[group.key])
        if all(target == group.dedicated_va for target in targets[group.key]):
            source = "专用"
        elif all(target == group.shared_va for target in targets[group.key]):
            source = "共享"
        else:
            source = "混合"
        display = "不一致" if value is None else f"{value:.9g} km/h"
        lines.append(f"[{group.category}] {group.key}：{display}（{source}）")
    try:
        configured = load_values(config_path)
        lines.append(f"配置状态：有效，共 {len(configured)} 个限速组")
    except ConfigError as exc:
        lines.append(f"配置状态：不可用（{exc}）")
    return PatchStatus(state, label, tuple(lines))


def plan_builder(image: PEImage, config_path: Path) -> PatchPlan:
    state, _ = verify(image)
    if state not in ("original", "patched"):
        raise VerificationError("道路限速补丁处于未知或部分状态，拒绝覆盖。")
    values = load_values(config_path)
    after = bytearray(image.data)
    for group in GROUPS:
        for site in group.sites:
            set_rip_target(after, image, site.va, group.dedicated_va)
        put_f32(after, image, group.dedicated_va, values[group.key])
    after_state, after_targets = verify(PEImage(bytes(after)))
    if after_state != "patched":
        raise VerificationError("内部错误：道路限速补丁生成后无法识别。")
    summary = [
        f"{group.key}：{values[group.key]:.9g} km/h（{len(after_targets[group.key])} 个读取点）"
        for group in GROUPS
    ]
    summary.append("只修改当前限速函数的 20 个 RIP 位移和 15 个专用 float。")
    return PatchPlan(
        after=bytes(after),
        owned_ranges=owned_ranges(image),
        source_state=state,
        summary=tuple(summary),
    )


def main() -> int:
    return run_patcher(
        patch_id=PATCH_ID,
        patch_name=PATCH_NAME,
        description="把道路、铁路、桥梁、隧道和跑道限速读取点重定向到专用常量池。",
        script_file=__file__,
        config_name=CONFIG_NAME,
        status_builder=status_builder,
        plan_builder=plan_builder,
        range_builder=owned_ranges,
    )


if __name__ == "__main__":
    raise SystemExit(main())
