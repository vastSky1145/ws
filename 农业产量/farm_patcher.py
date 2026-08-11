from __future__ import annotations

import math
import struct
import sys
from pathlib import Path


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
    put_bytes,
    put_f32,
    read_json_object,
    rip_target,
    run_patcher,
    set_rip_target,
)


PATCH_ID = "farm"
PATCH_NAME = "农田生长与收获速度"
CONFIG_NAME = "farm_config.json"

GROWTH_FUNCTION_VA = 0x14040E7E0
GROWTH_FUNCTION_PREFIX = bytes.fromhex(
    "48 8B C4 48 89 58 08 57 48 81 EC 90 00 00 00 0F"
)
GROWTH_LOAD_VA = 0x14040E85E
GROWTH_LOAD_PREFIX = bytes.fromhex("F3 0F 10 35")
GROWTH_CONSTANT_VA = 0x140909BC0
ORIGINAL_GROWTH_RATE = struct.unpack("<f", bytes.fromhex("E3 A5 9B 3C"))[0]

# Current harvest formula:
#   divss xmm6,xmm8
#   mulss xmm6,[0.5]       <- redirect only this read
#   divss xmm12,[...]
#   movaps xmm10,xmm12
#   mulss xmm10,xmm6
HARVEST_CONTEXT_BEFORE_VA = 0x14016EAB5
HARVEST_CONTEXT_BEFORE = bytes.fromhex(
    "F3 44 0F 10 86 30 0E 00 00 F3 41 0F 5E F0"
)
HARVEST_FACTOR_INSTRUCTION_VA = 0x14016EAC3
HARVEST_FACTOR_PREFIX = bytes.fromhex("F3 0F 59 35")
HARVEST_CONTEXT_AFTER_VA = 0x14016EACB
HARVEST_CONTEXT_AFTER = bytes.fromhex(
    "F3 44 0F 5E 25 A4 BF 79 00 45 0F 28 D4 F3 44 0F 59 D6"
)
ORIGINAL_HARVEST_FACTOR_VA = 0x140909DDC
ORIGINAL_HARVEST_FACTOR = 0.5
DEDICATED_HARVEST_FACTOR_VA = 0x140991CD0
DEDICATED_SLOT_SIZE = 0x10
DEDICATED_MARKER = b"FARMHv3" + b"\x00" * 5


def slot_bytes(factor: float) -> bytes:
    result = struct.pack("<f", factor) + DEDICATED_MARKER
    if len(result) != DEDICATED_SLOT_SIZE:
        raise VerificationError("内部错误：农业收获专用槽长度不正确。")
    return result


def owned_ranges(image: PEImage) -> tuple[OwnedRange, ...]:
    return (
        OwnedRange(
            "农田生长唯一 0.019 常量",
            image.va_to_offset(GROWTH_CONSTANT_VA, 4),
            4,
        ),
        OwnedRange(
            "农田收获 0.5 MULSS RIP 位移",
            image.va_to_offset(HARVEST_FACTOR_INSTRUCTION_VA + 4, 4),
            4,
        ),
        OwnedRange(
            "农田收获专用倍率槽",
            image.va_to_offset(DEDICATED_HARVEST_FACTOR_VA, DEDICATED_SLOT_SIZE),
            DEDICATED_SLOT_SIZE,
        ),
    )


def verify(image: PEImage) -> tuple[str, float, int, float]:
    assert_bytes(image, GROWTH_FUNCTION_VA, GROWTH_FUNCTION_PREFIX, "农田生长函数")
    assert_bytes(image, GROWTH_LOAD_VA, GROWTH_LOAD_PREFIX, "农田生长常量读取")
    if rip_target(image, GROWTH_LOAD_VA) != GROWTH_CONSTANT_VA:
        raise VerificationError("农田生长读取点不再指向已确认的唯一 0.019 常量。")
    assert_bytes(
        image,
        HARVEST_CONTEXT_BEFORE_VA,
        HARVEST_CONTEXT_BEFORE,
        "农田收获公式前部",
    )
    assert_bytes(
        image,
        HARVEST_FACTOR_INSTRUCTION_VA,
        HARVEST_FACTOR_PREFIX,
        "农田收获 0.5 MULSS ",
    )
    assert_bytes(
        image,
        HARVEST_CONTEXT_AFTER_VA,
        HARVEST_CONTEXT_AFTER,
        "农田收获公式后部",
    )
    if image.read(ORIGINAL_HARVEST_FACTOR_VA, 4) != struct.pack(
        "<f", ORIGINAL_HARVEST_FACTOR
    ):
        raise VerificationError("农田收获原版 0.5 常量不匹配。")

    growth = image.f32(GROWTH_CONSTANT_VA)
    target = rip_target(image, HARVEST_FACTOR_INSTRUCTION_VA)
    if target not in (ORIGINAL_HARVEST_FACTOR_VA, DEDICATED_HARVEST_FACTOR_VA):
        raise VerificationError(
            f"农田收获倍率读取已指向未知地址 0x{target:X}。"
        )
    slot = image.read(DEDICATED_HARVEST_FACTOR_VA, DEDICATED_SLOT_SIZE)
    factor = struct.unpack_from("<f", slot)[0]
    if (
        image.read(GROWTH_CONSTANT_VA, 4) == struct.pack("<f", ORIGINAL_GROWTH_RATE)
        and target == ORIGINAL_HARVEST_FACTOR_VA
        and slot == b"\x00" * DEDICATED_SLOT_SIZE
    ):
        state = "original"
    elif (
        target == DEDICATED_HARVEST_FACTOR_VA
        and slot[4:] == DEDICATED_MARKER
        and math.isfinite(growth)
        and growth > 0.0
        and math.isfinite(factor)
        and factor > 0.0
    ):
        state = "patched"
    else:
        state = "unknown"
    return state, growth, target, factor


def load_multipliers(config_path: Path) -> tuple[float, float]:
    config = read_json_object(config_path)
    growth = config_number(
        config,
        "growth_multiplier",
        minimum=0.0,
        minimum_inclusive=False,
        maximum=1_000_000_000.0,
    )
    harvest = config_number(
        config,
        "harvest_multiplier",
        minimum=0.0,
        minimum_inclusive=False,
        maximum=1_000_000_000.0,
    )
    return growth, harvest


def calculated_values(config_path: Path) -> tuple[float, float, float, float]:
    growth_multiplier, harvest_multiplier = load_multipliers(config_path)
    growth_rate = f32(
        ORIGINAL_GROWTH_RATE * growth_multiplier,
        "growth_multiplier 生成的生长速率",
    )
    harvest_factor = f32(
        ORIGINAL_HARVEST_FACTOR * harvest_multiplier,
        "harvest_multiplier 生成的收获倍率",
    )
    if growth_rate <= 0.0 or harvest_factor <= 0.0:
        raise ConfigError("农业倍率生成的 float32 必须大于 0。")
    return growth_multiplier, harvest_multiplier, growth_rate, harvest_factor


def status_builder(image: PEImage, config_path: Path) -> PatchStatus:
    state, growth, target, factor = verify(image)
    label = {
        "original": "原版农业生长与收获速率",
        "patched": "已启用农业生长与收获倍率",
        "unknown": "未知或部分状态",
    }[state]
    current_harvest_factor = (
        ORIGINAL_HARVEST_FACTOR if state == "original" else factor
    )
    lines = [
        f"生长常量：0x{GROWTH_CONSTANT_VA:X} = {growth:.9g}",
        f"当前生长倍率：{growth / ORIGINAL_GROWTH_RATE:.9g}x",
        f"收获倍率读取：0x{HARVEST_FACTOR_INSTRUCTION_VA:X} -> 0x{target:X}",
        f"当前收获倍率：{current_harvest_factor / ORIGINAL_HARVEST_FACTOR:.9g}x",
        "收获实现：RIP 读取重定向（不使用代码洞或蹦床）",
    ]
    try:
        gm, hm, growth_rate, harvest_factor = calculated_values(config_path)
        lines.append(
            f"配置目标：生长 {gm:.9g}x -> {growth_rate:.9g}，"
            f"收获 {hm:.9g}x -> {harvest_factor:.9g}"
        )
    except ConfigError as exc:
        lines.append(f"配置状态：不可用（{exc}）")
    return PatchStatus(state, label, tuple(lines))


def plan_builder(image: PEImage, config_path: Path) -> PatchPlan:
    state, _, _, _ = verify(image)
    if state not in ("original", "patched"):
        raise VerificationError("农业补丁处于未知或部分状态，拒绝覆盖。")
    gm, hm, growth_rate, harvest_factor = calculated_values(config_path)
    after = bytearray(image.data)
    put_f32(after, image, GROWTH_CONSTANT_VA, growth_rate)
    set_rip_target(
        after,
        image,
        HARVEST_FACTOR_INSTRUCTION_VA,
        DEDICATED_HARVEST_FACTOR_VA,
    )
    put_bytes(
        after,
        image,
        DEDICATED_HARVEST_FACTOR_VA,
        slot_bytes(harvest_factor),
    )
    after_state, after_growth, _, after_factor = verify(PEImage(bytes(after)))
    if after_state != "patched":
        raise VerificationError("内部错误：农业补丁生成后无法识别。")
    return PatchPlan(
        after=bytes(after),
        owned_ranges=owned_ranges(image),
        source_state=state,
        summary=(
            f"生长倍率：{gm:.9g}x（{after_growth:.9g}）",
            f"收获倍率：{hm:.9g}x（专用 0.5 系数变为 {after_factor:.9g}）",
            "不再使用旧 raw 偏移 0x908380，也不写入任何代码洞。",
        ),
    )


def main() -> int:
    return run_patcher(
        patch_id=PATCH_ID,
        patch_name=PATCH_NAME,
        description="修改当前构建的农田生长速率和收获产出速度倍率。",
        script_file=__file__,
        config_name=CONFIG_NAME,
        status_builder=status_builder,
        plan_builder=plan_builder,
        range_builder=owned_ranges,
    )


if __name__ == "__main__":
    raise SystemExit(main())
