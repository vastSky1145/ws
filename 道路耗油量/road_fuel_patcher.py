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
    put_f32,
    read_json_object,
    rip_target,
    run_patcher,
    set_rip_target,
)


PATCH_ID = "road-fuel"
PATCH_NAME = "道路车辆基础油耗"
CONFIG_NAME = "road_fuel_config.json"

# rate = (engine_power_kw / 1000) / 150 * 0.7
DIV_INSTRUCTION_VA = 0x1403F0076
ORIGINAL_DENOMINATOR_VA = 0x14090AC20
ORIGINAL_DENOMINATOR = 150.0
DEDICATED_DENOMINATOR_VA = 0x140991C70
SECOND_LOAD_VA = DIV_INSTRUCTION_VA + 8
SECOND_LOAD_TARGET_VA = 0x140909E54

DIV_PREFIX = bytes.fromhex("F3 0F 5E 05")
SECOND_PREFIX = bytes.fromhex("F3 0F 10 1D")
CONTEXT_TAIL = bytes.fromhex("F3 0F 59 C3 F3 0F 11 85 88 88 00 00")


def owned_ranges(image: PEImage) -> tuple[OwnedRange, ...]:
    return (
        OwnedRange(
            "道路油耗 DIVSS RIP 位移",
            image.va_to_offset(DIV_INSTRUCTION_VA + 4, 4),
            4,
        ),
        OwnedRange(
            "道路油耗专用除数",
            image.va_to_offset(DEDICATED_DENOMINATOR_VA, 4),
            4,
        ),
    )


def verify(image: PEImage) -> tuple[str, int, float]:
    assert_bytes(image, DIV_INSTRUCTION_VA, DIV_PREFIX, "道路油耗 DIVSS ")
    assert_bytes(image, SECOND_LOAD_VA, SECOND_PREFIX, "道路油耗 0.7 MOVSS ")
    assert_bytes(image, SECOND_LOAD_VA + 8, CONTEXT_TAIL, "道路油耗公式尾部")
    if rip_target(image, SECOND_LOAD_VA) != SECOND_LOAD_TARGET_VA:
        raise VerificationError("道路油耗公式中的 0.7 读取目标不匹配。")
    original_bytes = image.read(ORIGINAL_DENOMINATOR_VA, 4)
    if original_bytes != struct.pack("<f", ORIGINAL_DENOMINATOR):
        raise VerificationError("道路油耗原版 150.0 常量不匹配。")

    target = rip_target(image, DIV_INSTRUCTION_VA)
    pool_bytes = image.read(DEDICATED_DENOMINATOR_VA, 4)
    pool_value = struct.unpack("<f", pool_bytes)[0]
    if target == ORIGINAL_DENOMINATOR_VA and pool_bytes == b"\x00" * 4:
        state = "original"
    elif target == DEDICATED_DENOMINATOR_VA and (
        pool_value > 0.0 or math.isinf(pool_value)
    ):
        state = "patched"
    else:
        state = "unknown"
    return state, target, pool_value


def load_multiplier(config_path: Path) -> float:
    config = read_json_object(config_path)
    return config_number(
        config,
        "road_fuel_multiplier",
        minimum=0.0,
        maximum=100.0,
    )


def denominator_for(multiplier: float) -> float:
    if multiplier == 0.0:
        return math.inf
    denominator = ORIGINAL_DENOMINATOR / multiplier
    try:
        packed = struct.pack("<f", denominator)
    except OverflowError as exc:
        raise ConfigError("road_fuel_multiplier 太小，专用除数超出 float32。") from exc
    result = struct.unpack("<f", packed)[0]
    if not math.isfinite(result) or result <= 0.0:
        raise ConfigError("road_fuel_multiplier 生成的专用除数无效。")
    return result


def status_builder(image: PEImage, config_path: Path) -> PatchStatus:
    state, target, pool_value = verify(image)
    if state == "original":
        label = "原版道路油耗公式"
        effective = 1.0
    elif state == "patched":
        label = "已启用道路油耗专用除数"
        effective = 0.0 if math.isinf(pool_value) else ORIGINAL_DENOMINATOR / pool_value
    else:
        label = "未知或部分状态"
        effective = math.nan
    lines = [
        f"DIVSS 指令：0x{DIV_INSTRUCTION_VA:X}",
        f"当前读取目标：0x{target:X}",
        f"专用常量：0x{DEDICATED_DENOMINATOR_VA:X} = {pool_value!r}",
        f"当前道路油耗倍率：{effective:.9g}" if math.isfinite(effective) else "当前道路油耗倍率：无法确定",
    ]
    try:
        configured = load_multiplier(config_path)
        lines.append(f"配置目标倍率：{configured:.9g}")
    except ConfigError as exc:
        lines.append(f"配置状态：不可用（{exc}）")
    return PatchStatus(state, label, tuple(lines))


def plan_builder(image: PEImage, config_path: Path) -> PatchPlan:
    state, _, _ = verify(image)
    if state not in ("original", "patched"):
        raise VerificationError("道路油耗补丁处于未知或部分状态，拒绝覆盖。")
    multiplier = load_multiplier(config_path)
    denominator = denominator_for(multiplier)
    after = bytearray(image.data)
    set_rip_target(after, image, DIV_INSTRUCTION_VA, DEDICATED_DENOMINATOR_VA)
    put_f32(after, image, DEDICATED_DENOMINATOR_VA, denominator)
    after_image = PEImage(bytes(after))
    after_state, after_target, after_value = verify(after_image)
    if after_state != "patched" or after_target != DEDICATED_DENOMINATOR_VA:
        raise VerificationError("内部错误：道路油耗补丁生成后无法识别。")
    return PatchPlan(
        after=bytes(after),
        owned_ranges=owned_ranges(image),
        source_state=state,
        summary=(
            f"道路油耗倍率：{multiplier:.9g}",
            f"专用除数：{after_value!r}",
            "只重定向道路类别公式，不修改共享 150.0 或 0.7 常量。",
        ),
    )


def main() -> int:
    return run_patcher(
        patch_id=PATCH_ID,
        patch_name=PATCH_NAME,
        description="修改当前游戏构建中的道路车辆基础油耗倍率。",
        script_file=__file__,
        config_name=CONFIG_NAME,
        status_builder=status_builder,
        plan_builder=plan_builder,
        range_builder=owned_ranges,
    )


if __name__ == "__main__":
    raise SystemExit(main())

