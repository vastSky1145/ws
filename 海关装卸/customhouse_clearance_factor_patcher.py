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
    run_patcher,
)


PATCH_ID = "customhouse-clearance-factor"
PATCH_NAME = "海关装卸倍率完整生效"
CONFIG_NAME = "customhouse_clearance_factor_config.json"

# Steam build 23935965。
# FUN_14068B330 的海关专用卸货/边境结算阶段有两条固定速率旁路。
# 原版两条旁路都执行 progress += PowerTime(0.001)，不读取描述对象 +0x828
# 中的 $VEHICLE_UNLOADING_FACTOR。本补丁只替换两处累加与存储，并保留
# 原有的边境交易事件、阵营结算、集装箱处理和后续状态跳转。
HOOK_ONE_VA = 0x14069074C
HOOK_ONE_SIZE = 0x12
HOOK_ONE_ORIGINAL = bytes.fromhex(
    "F3 41 0F 58 85 9C 17 00 00 "
    "F3 41 0F 11 85 9C 17 00 00"
)

HOOK_TWO_VA = 0x1406916DD
HOOK_TWO_SIZE = 0x17
HOOK_TWO_ORIGINAL = bytes.fromhex(
    "48 8B 9D 40 03 00 00 "
    "F3 0F 58 83 9C 17 00 00 "
    "F3 0F 11 83 9C 17 00 00"
)

# 这些位置是原始 .text 内、相邻函数之间的 16 字节 0xCC 对齐填充。
# 已逐段确认：没有函数、指令、跳转目标或数据引用落入其中；也不与当前
# 脚本套件内其他补丁的拥有范围重叠。拆分叶函数可避免依赖节尾扩展。
SLOT_SIZE = 0x10
SLOT_VAS = (
    0x1400C88D0,
    0x140155040,
    0x140155950,
    0x1401B0790,
    0x14025AEC0,
    0x1405FBD10,
    0x140618140,
    0x14084F526,
    0x140864670,
)
ORIGINAL_SLOT = b"\xCC" * SLOT_SIZE
CAP_VA = SLOT_VAS[8] + 0xC
SLOT_MARKER = b"CHF"

MAX_CONFIGURABLE_FACTOR = 10_000.0
DEFAULT_MAX_FACTOR = 10_000.0

# 两处 type == 0x14 的入口、固定 PowerTime(0.001) 调用和返回后的比较。
# 这些上下文不属于补丁拥有范围，只用于拒绝错误构建或错误数据流。
TYPE_CHECK_ONE_VA = 0x14068FEFC
TYPE_CHECK_ONE = bytes.fromhex(
    "49 8B 86 18 03 00 00 83 B8 60 03 00 00 14 0F 84 1B 08 00 00"
)
FIXED_ONE_PREFIX_VA = 0x14069072B
FIXED_ONE_PREFIX = bytes.fromhex(
    "41 B4 01 45 33 C9 45 33 C0 F3 0F 10 3D C0 93 27 00 "
    "0F 28 CF 48 8D 0D 9A 47 34 00 FF 15 DC B8 1D 00"
)
HOOK_ONE_CONTINUE_VA = 0x14069075E
HOOK_ONE_CONTINUE = bytes.fromhex(
    "F3 44 0F 10 3D F1 97 27 00 41 0F 2F C7"
)

TYPE_CHECK_TWO_VA = 0x140690D8A
TYPE_CHECK_TWO = bytes.fromhex(
    "49 8B 82 18 03 00 00 44 8B 80 60 03 00 00 "
    "41 83 F8 14 0F 84 25 09 00 00"
)
FIXED_TWO_PREFIX_VA = 0x1406916C7
FIXED_TWO_PREFIX = bytes.fromhex(
    "45 33 C9 45 33 C0 0F 28 CF 48 8D 0D 09 38 34 00 "
    "FF 15 4B A9 1D 00"
)
HOOK_TWO_CONTINUE_VA = 0x1406916F4
HOOK_TWO_CONTINUE = bytes.fromhex("41 0F 2F C7 0F 86 BE 04 00 00")

POWER_TIME_ARGUMENT_VA = 0x140909AFC
ONE_VA = 0x140909F58


def _rel32(opcode: bytes, source_va: int, target_va: int) -> bytes:
    size = len(opcode) + 4
    displacement = target_va - (source_va + size)
    if not -(1 << 31) <= displacement < (1 << 31):
        raise RuntimeError("内部错误：相对跳转超出 rel32 范围。")
    return opcode + struct.pack("<i", displacement)


def _jmp(source_va: int, target_va: int) -> bytes:
    return _rel32(b"\xE9", source_va, target_va)


def _call(source_va: int, target_va: int) -> bytes:
    return _rel32(b"\xE8", source_va, target_va)


def _jcc(opcode: int, source_va: int, target_va: int) -> bytes:
    return _rel32(bytes((0x0F, opcode)), source_va, target_va)


def _pad(code: bytes, size: int, fill: int) -> bytes:
    if len(code) > size:
        raise RuntimeError(
            f"内部错误：机器码长度 {len(code)} 超过拥有范围 {size}。"
        )
    return code + bytes((fill,)) * (size - len(code))


HOOK_ONE_PATCHED = _pad(
    bytes.fromhex("49 8B D6 49 8B CD")
    + _call(HOOK_ONE_VA + 6, SLOT_VAS[0]),
    HOOK_ONE_SIZE,
    0x90,
)

HOOK_TWO_PATCHED = _pad(
    bytes.fromhex(
        "48 8B 9D 40 03 00 00 "  # 保留原版 MOV RBX,[RBP+340h]
        "48 8B 54 24 68 "        # RDX = 海关运行时对象
        "48 89 D9"               # RCX = 车辆运行时对象
    )
    + _call(HOOK_TWO_VA + 15, SLOT_VAS[0]),
    HOOK_TWO_SIZE,
    0x90,
)


def _rip_f32(prefix: bytes, instruction_va: int, target_va: int) -> bytes:
    size = len(prefix) + 4
    displacement = target_va - (instruction_va + size)
    if not -(1 << 31) <= displacement < (1 << 31):
        raise RuntimeError("内部错误：RIP 相对读取超出范围。")
    return prefix + struct.pack("<i", displacement)


# RCX=车辆，RDX=海关，XMM0=PowerTime(0.001)。
# NaN/非正倍率走 fallback（等效 1.0）；+Infinity 和过大有限值由 MINSS
# 限制到配置上限。叶函数不改栈、不调用函数、不触碰非易失寄存器。
FIXED_SLOTS = (
    _pad(
        bytes.fromhex("48 8B 82 18 03 00 00")
        + _jmp(SLOT_VAS[0] + 7, SLOT_VAS[1]),
        SLOT_SIZE,
        0xCC,
    ),
    _pad(
        bytes.fromhex("F3 0F 10 88 28 08 00 00")
        + _jmp(SLOT_VAS[1] + 8, SLOT_VAS[2]),
        SLOT_SIZE,
        0xCC,
    ),
    _pad(
        bytes.fromhex("0F 2E C9")
        + _jcc(0x8A, SLOT_VAS[2] + 3, SLOT_VAS[7])  # JP：NaN
        + _jmp(SLOT_VAS[2] + 9, SLOT_VAS[3]),
        SLOT_SIZE,
        0xCC,
    ),
    _pad(
        bytes.fromhex("0F 57 D2 0F 2F CA")
        + _jmp(SLOT_VAS[3] + 6, SLOT_VAS[4]),
        SLOT_SIZE,
        0xCC,
    ),
    _pad(
        _jcc(0x86, SLOT_VAS[4], SLOT_VAS[7])  # JBE：factor <= 0
        + _jmp(SLOT_VAS[4] + 6, SLOT_VAS[5]),
        SLOT_SIZE,
        0xCC,
    ),
    _pad(
        _rip_f32(bytes.fromhex("F3 0F 5D 0D"), SLOT_VAS[5], CAP_VA)
        + _jmp(SLOT_VAS[5] + 8, SLOT_VAS[6]),
        SLOT_SIZE,
        0xCC,
    ),
    _pad(
        bytes.fromhex("F3 0F 59 C1")
        + _jmp(SLOT_VAS[6] + 4, SLOT_VAS[7]),
        SLOT_SIZE,
        0xCC,
    ),
    _pad(
        bytes.fromhex("F3 0F 58 81 9C 17 00 00")
        + _jmp(SLOT_VAS[7] + 8, SLOT_VAS[8]),
        SLOT_SIZE,
        0xCC,
    ),
)

SLOT_EIGHT_PREFIX = bytes.fromhex("F3 0F 11 81 9C 17 00 00 C3") + SLOT_MARKER


def build_slot_eight(maximum_factor: float) -> bytes:
    result = SLOT_EIGHT_PREFIX + struct.pack("<f", maximum_factor)
    if len(result) != SLOT_SIZE:
        raise VerificationError("内部错误：末段机器码长度不正确。")
    return result


def decode_slot_eight(region: bytes) -> float | None:
    if len(region) != SLOT_SIZE or not region.startswith(SLOT_EIGHT_PREFIX):
        return None
    maximum_factor = struct.unpack_from("<f", region, 0xC)[0]
    if not math.isfinite(maximum_factor):
        return None
    if not 1.0 <= maximum_factor <= MAX_CONFIGURABLE_FACTOR:
        return None
    return maximum_factor


def _self_test_templates() -> None:
    if len(HOOK_ONE_ORIGINAL) != HOOK_ONE_SIZE:
        raise RuntimeError("第一处原版入口模板长度错误。")
    if len(HOOK_TWO_ORIGINAL) != HOOK_TWO_SIZE:
        raise RuntimeError("第二处原版入口模板长度错误。")
    if len(HOOK_ONE_PATCHED) != HOOK_ONE_SIZE:
        raise RuntimeError("第一处补丁入口模板长度错误。")
    if len(HOOK_TWO_PATCHED) != HOOK_TWO_SIZE:
        raise RuntimeError("第二处补丁入口模板长度错误。")
    if len(FIXED_SLOTS) != len(SLOT_VAS) - 1:
        raise RuntimeError("拆分叶函数段数错误。")
    if any(len(region) != SLOT_SIZE for region in FIXED_SLOTS):
        raise RuntimeError("拆分叶函数固定段长度错误。")
    if decode_slot_eight(build_slot_eight(DEFAULT_MAX_FACTOR)) is None:
        raise RuntimeError("拆分叶函数动态末段自检失败。")


_self_test_templates()


def owned_ranges(image: PEImage) -> tuple[OwnedRange, ...]:
    ranges = [
        OwnedRange(
            "第一条海关固定放行旁路",
            image.va_to_offset(HOOK_ONE_VA, HOOK_ONE_SIZE),
            HOOK_ONE_SIZE,
        ),
        OwnedRange(
            "第二条海关固定放行旁路",
            image.va_to_offset(HOOK_TWO_VA, HOOK_TWO_SIZE),
            HOOK_TWO_SIZE,
        ),
    ]
    for index, va in enumerate(SLOT_VAS):
        ranges.append(
            OwnedRange(
                f"海关倍率叶函数段 {index + 1}",
                image.va_to_offset(va, SLOT_SIZE),
                SLOT_SIZE,
            )
        )
    return tuple(ranges)


def verify_context(image: PEImage) -> None:
    assert_bytes(image, TYPE_CHECK_ONE_VA, TYPE_CHECK_ONE, "第一处海关类型分流")
    assert_bytes(image, FIXED_ONE_PREFIX_VA, FIXED_ONE_PREFIX, "第一处固定计时调用")
    assert_bytes(image, HOOK_ONE_CONTINUE_VA, HOOK_ONE_CONTINUE, "第一处放行阈值比较")
    assert_bytes(image, TYPE_CHECK_TWO_VA, TYPE_CHECK_TWO, "第二处海关类型分流")
    assert_bytes(image, FIXED_TWO_PREFIX_VA, FIXED_TWO_PREFIX, "第二处固定计时调用")
    assert_bytes(image, HOOK_TWO_CONTINUE_VA, HOOK_TWO_CONTINUE, "第二处放行阈值比较")
    assert_bytes(
        image,
        POWER_TIME_ARGUMENT_VA,
        struct.pack("<f", 0.001),
        "海关固定计时参数 0.001",
    )
    assert_bytes(image, ONE_VA, struct.pack("<f", 1.0), "海关放行阈值 1.0")


def verify(image: PEImage) -> tuple[str, float | None]:
    verify_context(image)
    hook_one = image.read(HOOK_ONE_VA, HOOK_ONE_SIZE)
    hook_two = image.read(HOOK_TWO_VA, HOOK_TWO_SIZE)
    slots = tuple(image.read(va, SLOT_SIZE) for va in SLOT_VAS)

    if (
        hook_one == HOOK_ONE_ORIGINAL
        and hook_two == HOOK_TWO_ORIGINAL
        and all(region == ORIGINAL_SLOT for region in slots)
    ):
        return "original", None

    current_maximum = decode_slot_eight(slots[-1])
    if (
        hook_one == HOOK_ONE_PATCHED
        and hook_two == HOOK_TWO_PATCHED
        and slots[:-1] == FIXED_SLOTS
        and current_maximum is not None
    ):
        return "patched", current_maximum

    return "unknown", None


def load_maximum_factor(config_path: Path) -> float:
    config = read_json_object(config_path)
    value = config_number(
        config,
        "maximum_clearance_multiplier",
        minimum=1.0,
        maximum=MAX_CONFIGURABLE_FACTOR,
    )
    result = f32(value, "海关放行倍率安全上限")
    if not 1.0 <= result <= MAX_CONFIGURABLE_FACTOR:
        raise ConfigError(
            "maximum_clearance_multiplier 转换为 float32 后超出 1..10000。"
        )
    return result


def status_builder(image: PEImage, config_path: Path) -> PatchStatus:
    state, current_maximum = verify(image)
    label = {
        "original": "原版固定海关放行速率（忽略卸货倍率）",
        "patched": "海关放行阶段已使用卸货倍率",
        "unknown": "未知、部分安装或代码间隙被占用",
    }[state]
    lines = [
        "覆盖：两条 type 0x14 海关专用固定放行旁路",
        "倍率来源：建筑 $VEHICLE_UNLOADING_FACTOR（描述对象 +0x828）",
        "公式：progress += PowerTime(0.001) × min(有效正数 factor, 配置上限)",
        "NaN 或非正倍率回退为 1.0；正无穷和过大有限值限制到配置上限",
        "装货阶段仍使用原版 $VEHICLE_LOADING_FACTOR；边境事件和结算代码保持原版",
    ]
    if current_maximum is not None:
        lines.append(f"当前安全上限：{current_maximum:.9g}")
    try:
        configured = load_maximum_factor(config_path)
        lines.append(f"配置目标安全上限：{configured:.9g}")
    except ConfigError as exc:
        lines.append(f"配置状态：不可用（{exc}）")
    return PatchStatus(state, label, tuple(lines))


def plan_builder(image: PEImage, config_path: Path) -> PatchPlan:
    state, _ = verify(image)
    if state not in ("original", "patched"):
        raise VerificationError(
            "海关装卸倍率补丁处于未知或部分状态，拒绝覆盖。"
        )

    maximum_factor = load_maximum_factor(config_path)
    after = bytearray(image.data)
    put_bytes(after, image, HOOK_ONE_VA, HOOK_ONE_PATCHED)
    put_bytes(after, image, HOOK_TWO_VA, HOOK_TWO_PATCHED)
    for va, region in zip(SLOT_VAS[:-1], FIXED_SLOTS):
        put_bytes(after, image, va, region)
    put_bytes(after, image, SLOT_VAS[-1], build_slot_eight(maximum_factor))

    after_state, decoded = verify(PEImage(bytes(after)))
    if after_state != "patched" or decoded != maximum_factor:
        raise VerificationError("内部错误：补丁生成后无法通过完整自检。")

    return PatchPlan(
        after=bytes(after),
        owned_ranges=owned_ranges(image),
        source_state=state,
        summary=(
            f"海关放行倍率安全上限：{maximum_factor:.9g}",
            "当前 INI 中的 9999 倍率会按 9999 生效，不会被默认上限削弱。",
            "同时覆盖铁路编组旁路和通用/集装箱旁路。",
            "不修改 INI、实际货物容量、边境价格、交易事件或普通建筑逻辑。",
        ),
    )


def main() -> int:
    return run_patcher(
        patch_id=PATCH_ID,
        patch_name=PATCH_NAME,
        description=(
            "让海关固定放行/边境结算阶段读取 $VEHICLE_UNLOADING_FACTOR，"
            "并对异常或过大倍率做安全处理。"
        ),
        script_file=__file__,
        config_name=CONFIG_NAME,
        status_builder=status_builder,
        plan_builder=plan_builder,
        range_builder=owned_ranges,
    )


if __name__ == "__main__":
    raise SystemExit(main())
