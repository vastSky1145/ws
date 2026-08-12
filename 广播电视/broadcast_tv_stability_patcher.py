from __future__ import annotations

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
    put_bytes,
    read_json_object,
    run_patcher,
    sha256,
)


PATCH_ID = "broadcast-tv-stability"
PATCH_NAME = "广播电视稳定性"
CONFIG_NAME = "broadcast_tv_stability_config.json"

# Steam build 23935965.
FUNCTION_VA = 0x1404C1FB0
FUNCTION_SIZE = 0xD6
ORIGINAL_FUNCTION_SHA256 = (
    "3F1674545F832F547AA0B785014398B5620DB69057CB2C27854E963775A71425"
)

# 保留原函数的栈帧和后半段节目效果缩放，只替换前半段听众率计算。
HOOK_VA = FUNCTION_VA
HOOK_SIZE = 0x18
HOOK_ORIGINAL = bytes.fromhex(
    "48 83 EC 38 48 8B 82 50 01 00 00 0F 57 C9 "
    "0F 28 EA 0F 29 74 24 20 0F 2F"
)
HOOK_PATCHED = bytes.fromhex(
    "48 83 EC 38 "              # SUB RSP,38h
    "0F 29 74 24 20 "           # 保存非易失 XMM6
    "E8 52 9A 3A 00 "           # CALL 14086BA10h
    "F3 0F 10 35 AA 8B 44 00 "  # XMM6 = 100.0f
    "EB 50"                     # 跳到原函数 1404C2018h
)

# .text 节末尾的 0 填充区；仍在可执行的 SizeOfRawData 范围内。
# 这里只放置不改栈、不调用其他函数的叶函数，异常展开可安全返回原函数。
CAVE_VA = 0x14086BA10
CAVE_SIZE = 0xC0
CAVE_CODE_SIZE = 0xBE

# 将现有 .text 磁盘填充明确纳入 VirtualSize，避免依赖加载器对
# VirtualSize < SizeOfRawData 的边缘处理；不改变文件大小或节布局。
TEXT_VIRTUAL_SIZE_OFFSET = 0x230
TEXT_VIRTUAL_SIZE_ORIGINAL = 0x86AA03
TEXT_VIRTUAL_SIZE_PATCHED = 0x86AC00

# 逻辑：
#   M = clamp(M, 0, min($PROFESORS_NEEDED, absolute_max_host_rounds))
#   g = 0.037 * subtype_scaled_W / $WORKERS_NEEDED
#   非有限/非正输入 -> R=0；g>=1 -> R=100；否则保留原版逐轮递推。
CAVE_TEMPLATE = bytes.fromhex(
    "0F 57 C9 0F 2E D2 0F 8A B1 00 00 00 0F 57 ED 0F "
    "2F D5 0F 86 A5 00 00 00 48 8B 82 50 01 00 00 48 "
    "85 C0 0F 84 95 00 00 00 48 8B 88 18 03 00 00 48 "
    "85 C9 0F 84 85 00 00 00 8B 81 10 08 00 00 85 C0 "
    "7E 7B 3D 00 01 00 00 7E 05 B8 00 01 00 00 F3 0F "
    "2A E0 F3 0F 5D D4 8B 81 0C 08 00 00 85 C0 7E 5D "
    "F3 0F 2A C0 F3 0F 5E D8 F3 0F 59 1D F8 EA 09 00 "
    "F3 0F 5E 1D E8 F0 09 00 0F 2E DB 7A 40 0F 2F DD "
    "76 3B F3 0F 10 05 BE E4 09 00 0F 2F D8 73 26 0F "
    "57 E4 F3 0F 10 05 C6 F0 09 00 F3 0F 5C C1 F3 0F "
    "59 C3 F3 0F 58 C8 F3 0F 58 25 9A E4 09 00 0F 2F "
    "D4 77 DF EB 08 F3 0F 10 0D A3 F0 09 00 C3"
)

MAX_ROUNDS_IMMEDIATE_OFFSETS = (0x43, 0x4A)
DEFAULT_MAX_ROUNDS = 256
MAX_CONFIGURABLE_ROUNDS = 4096

ONE_VA = 0x140909F58
THREE_POINT_SEVEN_VA = 0x14090A578
HUNDRED_VA = 0x14090AB70


if len(HOOK_ORIGINAL) != HOOK_SIZE or len(HOOK_PATCHED) != HOOK_SIZE:
    raise RuntimeError("广播电视补丁入口模板长度错误。")
if len(CAVE_TEMPLATE) != CAVE_CODE_SIZE:
    raise RuntimeError("广播电视补丁叶函数模板长度错误。")
for _offset in MAX_ROUNDS_IMMEDIATE_OFFSETS:
    if struct.unpack_from("<I", CAVE_TEMPLATE, _offset)[0] != DEFAULT_MAX_ROUNDS:
        raise RuntimeError("广播电视补丁轮数参数偏移错误。")


def owned_ranges(image: PEImage) -> tuple[OwnedRange, ...]:
    return (
        OwnedRange(
            ".text VirtualSize",
            TEXT_VIRTUAL_SIZE_OFFSET,
            4,
        ),
        OwnedRange(
            "广播听众率函数入口",
            image.va_to_offset(HOOK_VA, HOOK_SIZE),
            HOOK_SIZE,
        ),
        OwnedRange(
            "广播听众率有界叶函数",
            image.va_to_offset(CAVE_VA, CAVE_SIZE),
            CAVE_SIZE,
        ),
    )


def load_max_rounds(config_path: Path) -> int:
    config = read_json_object(config_path)
    key = "absolute_max_host_rounds"
    if key not in config:
        raise ConfigError(f"配置缺少 {key}。")
    value = config[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{key} 必须是整数。")
    if not 1 <= value <= MAX_CONFIGURABLE_ROUNDS:
        raise ConfigError(
            f"{key} 必须在 1 到 {MAX_CONFIGURABLE_ROUNDS} 之间。"
        )
    return value


def build_cave(max_rounds: int) -> bytes:
    region = bytearray(CAVE_TEMPLATE)
    for offset in MAX_ROUNDS_IMMEDIATE_OFFSETS:
        struct.pack_into("<I", region, offset, max_rounds)
    region.extend(b"\xCC" * (CAVE_SIZE - len(region)))
    if len(region) != CAVE_SIZE:
        raise VerificationError("内部错误：广播叶函数区域长度不匹配。")
    decoded = decode_cave(bytes(region))
    if decoded != max_rounds:
        raise VerificationError("内部错误：广播叶函数参数自检失败。")
    return bytes(region)


def decode_cave(region: bytes) -> int | None:
    if len(region) != CAVE_SIZE:
        return None
    if region[CAVE_CODE_SIZE:] != b"\xCC" * (CAVE_SIZE - CAVE_CODE_SIZE):
        return None

    first, second = (
        struct.unpack_from("<I", region, offset)[0]
        for offset in MAX_ROUNDS_IMMEDIATE_OFFSETS
    )
    if first != second or not 1 <= first <= MAX_CONFIGURABLE_ROUNDS:
        return None

    normalized = bytearray(region[:CAVE_CODE_SIZE])
    expected = bytearray(CAVE_TEMPLATE)
    for offset in MAX_ROUNDS_IMMEDIATE_OFFSETS:
        struct.pack_into("<I", normalized, offset, DEFAULT_MAX_ROUNDS)
    return first if normalized == expected else None


def verify_constants(image: PEImage) -> None:
    assert_bytes(image, ONE_VA, struct.pack("<f", 1.0), "广播常量 1.0")
    assert_bytes(
        image,
        THREE_POINT_SEVEN_VA,
        struct.pack("<f", 3.7),
        "广播常量 3.7",
    )
    assert_bytes(
        image,
        HUNDRED_VA,
        struct.pack("<f", 100.0),
        "广播常量 100.0",
    )


def verify(image: PEImage) -> tuple[str, int | None]:
    verify_constants(image)
    function = image.read(FUNCTION_VA, FUNCTION_SIZE)
    hook = function[:HOOK_SIZE]

    # 补丁只拥有入口；入口之后的原版节目计算必须完整保留。
    normalized = HOOK_ORIGINAL + function[HOOK_SIZE:]
    if sha256(normalized) != ORIGINAL_FUNCTION_SHA256:
        raise VerificationError(
            "广播听众率函数入口之后的原版代码签名不匹配；拒绝覆盖。"
        )

    cave = image.read(CAVE_VA, CAVE_SIZE)
    decoded = decode_cave(cave)
    virtual_size = struct.unpack_from(
        "<I", image.data, TEXT_VIRTUAL_SIZE_OFFSET
    )[0]
    if (
        virtual_size == TEXT_VIRTUAL_SIZE_ORIGINAL
        and hook == HOOK_ORIGINAL
        and cave == b"\x00" * CAVE_SIZE
    ):
        return "original", None
    if (
        virtual_size == TEXT_VIRTUAL_SIZE_PATCHED
        and hook == HOOK_PATCHED
        and decoded is not None
    ):
        return "patched", decoded
    return "unknown", None


def status_builder(image: PEImage, config_path: Path) -> PatchStatus:
    state, current_max = verify(image)
    if state == "original":
        label = "原版广播/电视听众率算法（存在高生产力溢出风险）"
    elif state == "patched":
        label = "已应用广播/电视有界稳定算法"
    else:
        label = "未知或部分安装状态"

    lines = [
        f"函数：0x{FUNCTION_VA:X}，原始大小 0x{FUNCTION_SIZE:X}",
        f"叶函数：0x{CAVE_VA:X}，代码大小 0x{CAVE_CODE_SIZE:X}",
        ".text VirtualSize：补丁状态下扩展到现有 RawSize 0x86AC00",
        "主持人轮数：min(M, $PROFESORS_NEEDED, absolute_max_host_rounds)",
        "覆盖率：无效/非正输入为 0%，每轮系数 >= 1 时直接饱和为 100%",
        "正常范围：0 < g < 1 时保留原版 float32 逐轮递推",
    ]
    if current_max is not None:
        lines.append(f"当前绝对轮数上限：{current_max}")
    try:
        configured = load_max_rounds(config_path)
        lines.append(f"配置目标绝对轮数上限：{configured}")
    except ConfigError as exc:
        lines.append(f"配置状态：不可用（{exc}）")
    return PatchStatus(state, label, tuple(lines))


def plan_builder(image: PEImage, config_path: Path) -> PatchPlan:
    state, _ = verify(image)
    if state not in ("original", "patched"):
        raise VerificationError("广播电视补丁处于未知或部分状态，拒绝覆盖。")

    max_rounds = load_max_rounds(config_path)
    after = bytearray(image.data)
    struct.pack_into(
        "<I", after, TEXT_VIRTUAL_SIZE_OFFSET, TEXT_VIRTUAL_SIZE_PATCHED
    )
    put_bytes(after, image, HOOK_VA, HOOK_PATCHED)
    put_bytes(after, image, CAVE_VA, build_cave(max_rounds))

    after_state, decoded = verify(PEImage(bytes(after)))
    if after_state != "patched" or decoded != max_rounds:
        raise VerificationError("内部错误：广播电视补丁生成后无法识别。")

    return PatchPlan(
        after=bytes(after),
        owned_ranges=owned_ranges(image),
        source_state=state,
        summary=(
            f"absolute_max_host_rounds：{max_rounds}",
            "实际轮数还会受每座建筑的 $PROFESORS_NEEDED 限制。",
            "g>=1 或 +Infinity：R=100%；g<=0、NaN 或无主持人：R=0%。",
            "六个节目滑块、七项频道矩阵和居民教育逻辑均保持原版。",
        ),
    )


def main() -> int:
    return run_patcher(
        patch_id=PATCH_ID,
        patch_name=PATCH_NAME,
        description="修复极高生产力下广播/电视听众率的超长循环、发散和 NaN。",
        script_file=__file__,
        config_name=CONFIG_NAME,
        status_builder=status_builder,
        plan_builder=plan_builder,
        range_builder=owned_ranges,
    )


if __name__ == "__main__":
    raise SystemExit(main())
