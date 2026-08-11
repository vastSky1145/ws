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
    read_json_object,
    rip_target,
    run_patcher,
    set_rip_target,
)


PATCH_ID = "customs-unloading-speed"
PATCH_NAME = "车辆向海关卸货速度"
CONFIG_NAME = "customs_unloading_speed_config.json"

FACTOR_INSTRUCTION_VA = 0x14068F3A9
FACTOR_PREFIX = bytes.fromhex("F3 0F 59 35")
ORIGINAL_FACTOR_VA = 0x14090A444
ORIGINAL_FACTOR = 3.0
SECOND_FACTOR_INSTRUCTION_VA = 0x14068F3BA
SECOND_FACTOR_VA = 0x14090A618
DEDICATED_FACTOR_VA = 0x1409934C4
DEDICATED_SLOT_SIZE = 0x10
DEDICATED_MARKER = b"CUSPDv3" + b"\x00" * 5

CONTEXT_BEFORE_VA = 0x14068F394
CONTEXT_BEFORE = bytes.fromhex(
    "48 8B 8B 18 03 00 00 48 85 C9 74 22 "
    "83 B9 60 03 00 00 14 75 19"
)
SECOND_CHECK_VA = 0x14068F3B1
SECOND_CHECK = bytes.fromhex("83 B9 64 03 00 00 1F 75 08")

CAPTURE_CONTEXT_VA = 0x14068F71B
CAPTURE_CONTEXT = bytes.fromhex(
    "F3 44 0F 10 40 08 F3 44 0F 5D C7 41 0F 28 F0"
)
FIRST_ARGUMENT_VA = 0x14068F77A
FIRST_ARGUMENT = bytes.fromhex("F3 0F 11 74 24 20")
FIRST_CALL_VA = 0x14068F792
FIRST_CALL = bytes.fromhex("E8 B9 0B D9 FF")
SECOND_ARGUMENT_VA = 0x14068F7B4
SECOND_ARGUMENT = bytes.fromhex(
    "0F 28 EE 41 0F 57 EB 48 8B 8D 40 03 00 00"
)
SECOND_STACK_ARGUMENT_VA = 0x14068F7DC
SECOND_STACK_ARGUMENT = bytes.fromhex("F3 0F 11 6C 24 20")
SECOND_CALL_VA = 0x14068F7F9
SECOND_CALL = bytes.fromhex("E8 52 0B D9 FF")


def slot_bytes(factor: float) -> bytes:
    result = struct.pack("<f", factor) + DEDICATED_MARKER
    if len(result) != DEDICATED_SLOT_SIZE:
        raise VerificationError("内部错误：海关专用槽长度不正确。")
    return result


def owned_ranges(image: PEImage) -> tuple[OwnedRange, ...]:
    return (
        OwnedRange(
            "海关专用倍率 MULSS RIP 位移",
            image.va_to_offset(FACTOR_INSTRUCTION_VA + 4, 4),
            4,
        ),
        OwnedRange(
            "海关卸货专用倍率槽",
            image.va_to_offset(DEDICATED_FACTOR_VA, DEDICATED_SLOT_SIZE),
            DEDICATED_SLOT_SIZE,
        ),
    )


def verify(image: PEImage) -> tuple[str, int, float]:
    assert_bytes(image, CONTEXT_BEFORE_VA, CONTEXT_BEFORE, "海关类型检查上下文")
    assert_bytes(image, FACTOR_INSTRUCTION_VA, FACTOR_PREFIX, "海关 3.0 MULSS ")
    assert_bytes(image, SECOND_CHECK_VA, SECOND_CHECK, "海关子类型检查")
    assert_bytes(
        image,
        SECOND_FACTOR_INSTRUCTION_VA,
        FACTOR_PREFIX,
        "海关 4.0 MULSS ",
    )
    assert_bytes(image, CAPTURE_CONTEXT_VA, CAPTURE_CONTEXT, "海关 XMM6 数据流")
    assert_bytes(image, FIRST_ARGUMENT_VA, FIRST_ARGUMENT, "第一次转移参数")
    assert_bytes(image, FIRST_CALL_VA, FIRST_CALL, "第一次货物调用")
    assert_bytes(image, SECOND_ARGUMENT_VA, SECOND_ARGUMENT, "负向参数构造")
    assert_bytes(
        image,
        SECOND_STACK_ARGUMENT_VA,
        SECOND_STACK_ARGUMENT,
        "第二次转移参数",
    )
    assert_bytes(image, SECOND_CALL_VA, SECOND_CALL, "第二次货物调用")

    if image.read(ORIGINAL_FACTOR_VA, 4) != struct.pack("<f", ORIGINAL_FACTOR):
        raise VerificationError("海关原版 3.0 常量不匹配。")
    if image.read(SECOND_FACTOR_VA, 4) != struct.pack("<f", 4.0):
        raise VerificationError("海关后续 4.0 常量不匹配。")
    if rip_target(image, SECOND_FACTOR_INSTRUCTION_VA) != SECOND_FACTOR_VA:
        raise VerificationError("海关后续 4.0 读取目标不匹配。")

    target = rip_target(image, FACTOR_INSTRUCTION_VA)
    if target not in (ORIGINAL_FACTOR_VA, DEDICATED_FACTOR_VA):
        raise VerificationError(
            f"海关倍率读取已指向未知地址 0x{target:X}。"
        )
    slot = image.read(DEDICATED_FACTOR_VA, DEDICATED_SLOT_SIZE)
    factor = struct.unpack_from("<f", slot)[0]
    if target == ORIGINAL_FACTOR_VA and slot == b"\x00" * DEDICATED_SLOT_SIZE:
        state = "original"
    elif (
        target == DEDICATED_FACTOR_VA
        and slot[4:] == DEDICATED_MARKER
        and math.isfinite(factor)
        and factor > 0.0
    ):
        state = "patched"
    else:
        state = "unknown"
    return state, target, factor


def load_factor(config_path: Path) -> tuple[float, float]:
    config = read_json_object(config_path)
    multiplier = config_number(
        config,
        "transfer_rate_multiplier",
        minimum=0.0,
        minimum_inclusive=False,
        maximum=1_000_000_000.0,
    )
    factor = f32(ORIGINAL_FACTOR * multiplier, "海关专用倍率")
    if factor <= 0.0:
        raise ConfigError("海关专用倍率转换结果必须大于 0。")
    return multiplier, factor


def status_builder(image: PEImage, config_path: Path) -> PatchStatus:
    state, target, factor = verify(image)
    label = {
        "original": "原版海关卸货倍率",
        "patched": "已启用海关卸货专用倍率",
        "unknown": "未知或部分状态",
    }[state]
    effective_factor = ORIGINAL_FACTOR if state == "original" else factor
    lines = [
        f"海关倍率指令：0x{FACTOR_INSTRUCTION_VA:X} -> 0x{target:X}",
        f"当前海关专用基础倍率：{effective_factor:.9g}",
        f"当前相对原版倍率：{effective_factor / ORIGINAL_FACTOR:.9g}x",
        f"专用槽：0x{DEDICATED_FACTOR_VA:X}",
        "XMM6 捕获和两次货物修改调用签名：已验证",
    ]
    try:
        multiplier, configured_factor = load_factor(config_path)
        lines.append(
            f"配置目标：{multiplier:.9g}x（基础倍率 {configured_factor:.9g}）"
        )
    except ConfigError as exc:
        lines.append(f"配置状态：不可用（{exc}）")
    return PatchStatus(state, label, tuple(lines))


def plan_builder(image: PEImage, config_path: Path) -> PatchPlan:
    state, _, _ = verify(image)
    if state not in ("original", "patched"):
        raise VerificationError("海关卸货补丁处于未知或部分状态，拒绝覆盖。")
    multiplier, factor = load_factor(config_path)
    after = bytearray(image.data)
    set_rip_target(after, image, FACTOR_INSTRUCTION_VA, DEDICATED_FACTOR_VA)
    put_bytes(after, image, DEDICATED_FACTOR_VA, slot_bytes(factor))
    after_state, after_target, after_factor = verify(PEImage(bytes(after)))
    if after_state != "patched" or after_target != DEDICATED_FACTOR_VA:
        raise VerificationError("内部错误：海关卸货补丁生成后无法识别。")
    return PatchPlan(
        after=bytes(after),
        owned_ranges=owned_ranges(image),
        source_state=state,
        summary=(
            f"请求倍率：{multiplier:.9g}x",
            f"海关专用基础倍率：{after_factor:.9g}",
            "仅修改静态确认会进入 XMM6 转移参数的海关专用 3.0 读取点。",
        ),
    )


def main() -> int:
    return run_patcher(
        patch_id=PATCH_ID,
        patch_name=PATCH_NAME,
        description="修改车辆向海关卸货路径中真正进入货物转移参数的专用倍率。",
        script_file=__file__,
        config_name=CONFIG_NAME,
        status_builder=status_builder,
        plan_builder=plan_builder,
        range_builder=owned_ranges,
    )


if __name__ == "__main__":
    raise SystemExit(main())
