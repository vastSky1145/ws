from __future__ import annotations

import math
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence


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
    config_number,
    f32,
    put_f32,
    read_json_object,
    rip_target,
    run_patcher,
    set_rip_target,
)


PATCH_ID = "vehicle-acceleration"
PATCH_NAME = "车辆加速度"
CONFIG_NAME = "vehicle_acceleration_config.json"

FUNCTION_VA = 0x140698C50
FUNCTION_PREFIX = bytes.fromhex(
    "40 53 48 83 EC 30 0F 29 74 24 20 48 8B D9"
)
INSTRUCTION_SIZE = 8

# 旧版补丁只修改道路分支中的功率系数。保留这些定义是为了自动识别、
# 迁移和恢复已经安装的旧版状态。
LEGACY_BETWEEN = bytes.fromhex("0F 28 CE")
LEGACY_AFTER = bytes.fromhex(
    "F3 0F 5F C8 0F 57 C0 F3 0F 5A C1 0F 57 C9"
)


@dataclass(frozen=True)
class LegacySite:
    label: str
    instruction_va: int
    prefix: bytes
    original_va: int
    dedicated_va: int
    original_value: float


LEGACY_SITES = (
    LegacySite(
        "道路车辆有效功率倍率",
        0x140698C8E,
        bytes.fromhex("F3 0F 59 05"),
        0x14090A4A0,
        0x140991C74,
        3.2,
    ),
    LegacySite(
        "每吨保底功率系数",
        0x140698C99,
        bytes.fromhex("F3 0F 59 0D"),
        0x140909BCC,
        0x140991C78,
        0.025,
    ),
)

# 公共质量—功率函数最终返回：
#
#   T100 = (time_numerator / sqrt(usable_power / (5 * mass))) * 100
#
# 所有调用者再使用 100 / T100 更新当前速度。因此把 time_numerator
# 除以 acceleration_multiplier，可在线性意义上放大实际加速度，同时保留
# 重量、功率、坡度、时间步和目标速度等原版逻辑。
TIME_SITE_VA = 0x140698CD0
TIME_SITE_PREFIX = bytes.fromhex("F3 0F 10 05")
TIME_ORIGINAL_VA = 0x140909D14
TIME_DEDICATED_VA = 0x140991C74
TIME_ORIGINAL_VALUE = f32(0.277, "原版时间分子")
TIME_AFTER = bytes.fromhex("F3 0F 5E C1 F3 0F 59 05")


def legacy_owned_ranges(image: PEImage) -> tuple[OwnedRange, ...]:
    return (
        OwnedRange(
            "有效功率倍率读取点 RIP 位移",
            image.va_to_offset(LEGACY_SITES[0].instruction_va + 4, 4),
            4,
        ),
        OwnedRange(
            "每吨保底功率读取点 RIP 位移",
            image.va_to_offset(LEGACY_SITES[1].instruction_va + 4, 4),
            4,
        ),
        OwnedRange(
            "车辆加速度专用常量",
            image.va_to_offset(TIME_DEDICATED_VA, 8),
            8,
        ),
    )


def owned_ranges(image: PEImage) -> tuple[OwnedRange, ...]:
    legacy = legacy_owned_ranges(image)
    return (
        legacy[0],
        legacy[1],
        OwnedRange(
            "公共加速度时间分子读取点 RIP 位移",
            image.va_to_offset(TIME_SITE_VA + 4, 4),
            4,
        ),
        legacy[2],
    )


def verify(
    image: PEImage,
) -> tuple[str, tuple[int, int], int, tuple[float, float]]:
    assert_bytes(image, FUNCTION_VA, FUNCTION_PREFIX, "车辆加速度函数")

    legacy_targets: list[int] = []
    for site in LEGACY_SITES:
        assert_bytes(image, site.instruction_va, site.prefix, f"{site.label}指令")
        if image.read(site.original_va, 4) != struct.pack("<f", site.original_value):
            raise VerificationError(f"{site.label}的原版共享常量不匹配。")
        target = rip_target(image, site.instruction_va)
        if target not in (site.original_va, site.dedicated_va):
            raise VerificationError(
                f"{site.label}已指向未知地址 0x{target:X}。"
            )
        legacy_targets.append(target)

    first_end = LEGACY_SITES[0].instruction_va + INSTRUCTION_SIZE
    assert_bytes(image, first_end, LEGACY_BETWEEN, "旧版两读取点之间")
    second_end = LEGACY_SITES[1].instruction_va + INSTRUCTION_SIZE
    assert_bytes(image, second_end, LEGACY_AFTER, "旧版功率公式尾部")

    assert_bytes(image, TIME_SITE_VA, TIME_SITE_PREFIX, "公共时间分子读取指令")
    if image.read(TIME_ORIGINAL_VA, 4) != struct.pack(
        "<f", TIME_ORIGINAL_VALUE
    ):
        raise VerificationError("原版公共时间分子常量不匹配。")
    assert_bytes(
        image,
        TIME_SITE_VA + INSTRUCTION_SIZE,
        TIME_AFTER,
        "公共时间分子读取指令尾部",
    )
    time_target = rip_target(image, TIME_SITE_VA)
    if time_target not in (TIME_ORIGINAL_VA, TIME_DEDICATED_VA):
        raise VerificationError(
            f"公共时间分子已指向未知地址 0x{time_target:X}。"
        )

    slots = (
        image.f32(TIME_DEDICATED_VA),
        image.f32(TIME_DEDICATED_VA + 4),
    )
    legacy_original = all(
        target == site.original_va
        for target, site in zip(legacy_targets, LEGACY_SITES)
    )
    legacy_patched = all(
        target == site.dedicated_va
        for target, site in zip(legacy_targets, LEGACY_SITES)
    )
    pool_is_zero = image.read(TIME_DEDICATED_VA, 8) == b"\x00" * 8

    if legacy_original and time_target == TIME_ORIGINAL_VA and pool_is_zero:
        state = "original"
    elif (
        legacy_patched
        and time_target == TIME_ORIGINAL_VA
        and math.isfinite(slots[0])
        and slots[0] >= 0.0
        and math.isfinite(slots[1])
        and slots[1] > 0.0
    ):
        state = "legacy"
    elif (
        legacy_original
        and time_target == TIME_DEDICATED_VA
        and math.isfinite(slots[0])
        and slots[0] > 0.0
        and image.read(TIME_DEDICATED_VA + 4, 4) == b"\x00" * 4
    ):
        state = "patched"
    else:
        state = "unknown"

    return (
        state,
        (legacy_targets[0], legacy_targets[1]),
        time_target,
        slots,
    )


def load_multiplier(config_path: Path) -> tuple[float, str]:
    config = read_json_object(config_path)
    if "acceleration_multiplier" in config:
        multiplier = config_number(
            config,
            "acceleration_multiplier",
            minimum=0.0,
            minimum_inclusive=False,
            maximum=1_000_000.0,
        )
        source = "acceleration_multiplier"
    else:
        # 兼容旧配置：旧道路功率系数对加速度按平方根生效。
        effective = config_number(
            config,
            "effective_power_multiplier",
            minimum=0.0,
            minimum_inclusive=False,
            maximum=1_000_000.0,
        )
        if "minimum_power_per_ton" in config:
            config_number(
                config,
                "minimum_power_per_ton",
                minimum=0.0,
                minimum_inclusive=False,
                maximum=1_000_000.0,
            )
        multiplier = math.sqrt(effective / LEGACY_SITES[0].original_value)
        source = "旧配置换算值"

    decoded = f32(multiplier, "acceleration_multiplier")
    numerator = f32(
        TIME_ORIGINAL_VALUE / decoded,
        "加速度时间分子",
    )
    if decoded <= 0.0 or numerator <= 0.0:
        raise ConfigError("acceleration_multiplier 导致时间分子下溢为 0。")
    return decoded, source


def status_builder(image: PEImage, config_path: Path) -> PatchStatus:
    state, legacy_targets, time_target, slots = verify(image)
    if state == "original":
        label = "原版车辆加速度"
        public_state = "original"
        current_multiplier = 1.0
        multiplier_label = "当前线性加速度倍率"
    elif state == "legacy":
        label = "检测到旧版道路功率系数补丁（可直接迁移）"
        public_state = "patched"
        current_multiplier = math.sqrt(
            max(slots[0], 0.0) / LEGACY_SITES[0].original_value
        )
        multiplier_label = "旧版对符合条件道路车辆的理论倍率"
    elif state == "patched":
        label = "已启用公共线性加速度倍率"
        public_state = "patched"
        current_multiplier = TIME_ORIGINAL_VALUE / slots[0]
        multiplier_label = "当前线性加速度倍率"
    else:
        label = "未知或部分状态"
        public_state = "unknown"
        current_multiplier = math.nan
        multiplier_label = "当前线性加速度倍率"

    lines = [
        f"公共质量—功率函数：0x{FUNCTION_VA:X}",
        "已确认代码调用点：11 个",
        f"{multiplier_label}：{current_multiplier:.9g}",
        f"公共时间分子读取点 0x{TIME_SITE_VA:X} -> 0x{time_target:X}",
        f"专用时间分子：{slots[0]:.9g}",
        "旧道路系数读取点："
        f"0x{legacy_targets[0]:X}, 0x{legacy_targets[1]:X}",
    ]
    try:
        configured, source = load_multiplier(config_path)
        lines.append(f"配置目标：{configured:.9g} 倍（{source}）")
    except ConfigError as exc:
        lines.append(f"配置状态：不可用（{exc}）")
    return PatchStatus(public_state, label, tuple(lines))


def plan_builder(image: PEImage, config_path: Path) -> PatchPlan:
    state, _, _, _ = verify(image)
    if state not in ("original", "legacy", "patched"):
        raise VerificationError("车辆加速度补丁处于未知或部分状态，拒绝覆盖。")

    multiplier, source = load_multiplier(config_path)
    numerator = f32(
        TIME_ORIGINAL_VALUE / multiplier,
        "加速度时间分子",
    )
    after = bytearray(image.data)

    # 移除旧补丁的条件性道路系数重定向。
    for site in LEGACY_SITES:
        set_rip_target(after, image, site.instruction_va, site.original_va)

    # 改为重定向公共时间分子；所有调用该函数的车辆都线性生效。
    set_rip_target(after, image, TIME_SITE_VA, TIME_DEDICATED_VA)
    put_f32(after, image, TIME_DEDICATED_VA, numerator)
    put_f32(after, image, TIME_DEDICATED_VA + 4, 0.0)

    after_state, _, _, decoded_slots = verify(PEImage(bytes(after)))
    if after_state != "patched":
        raise VerificationError("内部错误：车辆加速度补丁生成后无法识别。")
    effective = TIME_ORIGINAL_VALUE / decoded_slots[0]
    source_state = "original" if state == "original" else "patched"
    migration = (
        "将旧版条件性道路系数补丁迁移为公共倍率。"
        if state == "legacy"
        else "使用公共时间常数，不依赖道路类别条件。"
    )
    return PatchPlan(
        after=bytes(after),
        owned_ranges=owned_ranges(image),
        source_state=source_state,
        summary=(
            f"acceleration_multiplier：{effective:.9g} 倍",
            f"配置来源：{source}",
            f"专用时间分子：{decoded_slots[0]:.9g}",
            migration,
        ),
    )


def migrate_legacy_state(
    state: dict[str, object],
    image: PEImage,
    expected_ranges: Sequence[OwnedRange],
) -> dict[str, object] | None:
    """Expand the three-range legacy state without writing during dry-run."""
    if state.get("schema") != 1 or state.get("patch_id") != PATCH_ID:
        return None
    raw_ranges = state.get("ranges")
    legacy_ranges = tuple(
        sorted(legacy_owned_ranges(image), key=lambda item: item.offset)
    )
    if not isinstance(raw_ranges, list) or len(raw_ranges) != len(legacy_ranges):
        return None

    migrated_by_key: dict[tuple[str, int, int], dict[str, object]] = {}
    for expected, raw in zip(legacy_ranges, raw_ranges):
        if not isinstance(raw, dict):
            return None
        if (
            raw.get("label") != expected.label
            or raw.get("offset") != expected.offset
            or raw.get("size") != expected.size
        ):
            return None
        original_hex = raw.get("original_hex")
        patched_hex = raw.get("patched_hex")
        if not isinstance(original_hex, str) or not isinstance(patched_hex, str):
            return None
        try:
            original = bytes.fromhex(original_hex)
            patched = bytes.fromhex(patched_hex)
        except ValueError:
            return None
        if len(original) != expected.size or len(patched) != expected.size:
            return None
        migrated_by_key[(expected.label, expected.offset, expected.size)] = dict(raw)

    migrated_ranges: list[dict[str, object]] = []
    for expected in expected_ranges:
        key = (expected.label, expected.offset, expected.size)
        existing = migrated_by_key.get(key)
        if existing is not None:
            migrated_ranges.append(existing)
            continue
        current = image.data[expected.offset : expected.offset + expected.size]
        migrated_ranges.append(
            {
                "label": expected.label,
                "offset": expected.offset,
                "size": expected.size,
                "original_hex": current.hex().upper(),
                "patched_hex": current.hex().upper(),
            }
        )

    migrated = dict(state)
    migrated["ranges"] = migrated_ranges
    return migrated


def main() -> int:
    return run_patcher(
        patch_id=PATCH_ID,
        patch_name=PATCH_NAME,
        description="线性调整使用公共质量—功率函数的车辆加速度。",
        script_file=__file__,
        config_name=CONFIG_NAME,
        status_builder=status_builder,
        plan_builder=plan_builder,
        range_builder=owned_ranges,
        state_migrator=migrate_legacy_state,
    )


if __name__ == "__main__":
    raise SystemExit(main())
