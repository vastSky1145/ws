from __future__ import annotations

import math
import struct
import sys
from dataclasses import dataclass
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
    f32,
    put_bytes,
    put_f32,
    read_json_object,
    rip_target,
    run_patcher,
    set_rip_target,
)


PATCH_ID = "walking-limit"
PATCH_NAME = "居民步行距离"
CONFIG_NAME = "walking_limit_config.json"
PATCH_KEY = "walking_workplace_limit"
ORIGINAL_LIMIT = 480.0

FUNCTION_SIGNATURES = {
    0x14012E1C0: bytes.fromhex("48 8B C4 55 56 57 41 54 41 55 41 56 41 57 48 8D"),
    0x14012E6D0: bytes.fromhex("48 8B C4 55 57 41 54 41 56 41 57 48 8D A8 98 FC"),
    0x140579610: bytes.fromhex("40 53 56 57 41 55 48 81 EC C8 00 00 00 48 8B 42"),
    0x14043EFB0: bytes.fromhex("48 8B C4 48 89 48 08 55 53 56 57 41 54 41 55 41"),
}

INLINE_IMMEDIATE_INSTRUCTION_VA = 0x14012E2CD
INLINE_IMMEDIATE_PREFIX = bytes.fromhex("C7 44 24 7C")
INLINE_LIMIT_VA = 0x14012E2D1
ORIGINAL_POOL_LIMIT_VA = 0x14090AF20
DEDICATED_LIMIT_VA = 0x140991CC0
DEDICATED_SLOT_SIZE = 0x10
DEDICATED_MARKER = b"WALKv3" + b"\x00" * 6


@dataclass(frozen=True)
class Reader:
    label: str
    va: int
    prefix: bytes = bytes.fromhex("F3 0F 10 05")


READERS = (
    Reader("building walking-list pooled builder", 0x14012E79F),
    Reader("building panel overlay primary", 0x14043F0EA),
    Reader("building panel overlay fallback", 0x14043F8D5),
)


def slot_bytes(limit: float) -> bytes:
    result = struct.pack("<f", limit) + DEDICATED_MARKER
    if len(result) != DEDICATED_SLOT_SIZE:
        raise VerificationError("内部错误：步行距离专用槽长度不正确。")
    return result


def owned_ranges(image: PEImage) -> tuple[OwnedRange, ...]:
    ranges = [
        OwnedRange(
            "inline walking limit float",
            image.va_to_offset(INLINE_LIMIT_VA, 4),
            4,
        )
    ]
    ranges.extend(
        OwnedRange(
            f"{reader.label} RIP 位移",
            image.va_to_offset(reader.va + 4, 4),
            4,
        )
        for reader in READERS
    )
    ranges.append(
        OwnedRange(
            "步行距离专用常量槽",
            image.va_to_offset(DEDICATED_LIMIT_VA, DEDICATED_SLOT_SIZE),
            DEDICATED_SLOT_SIZE,
        )
    )
    return tuple(ranges)


def verify(image: PEImage) -> tuple[str, float, tuple[int, ...], float]:
    for va, signature in FUNCTION_SIGNATURES.items():
        assert_bytes(image, va, signature, f"步行距离函数 0x{va:X} ")
    assert_bytes(
        image,
        INLINE_IMMEDIATE_INSTRUCTION_VA,
        INLINE_IMMEDIATE_PREFIX,
        "inline 480m 指令",
    )
    if image.read(ORIGINAL_POOL_LIMIT_VA, 4) != struct.pack("<f", ORIGINAL_LIMIT):
        raise VerificationError("步行距离原版共享 480.0 常量不匹配。")

    targets: list[int] = []
    for reader in READERS:
        assert_bytes(image, reader.va, reader.prefix, f"{reader.label} ")
        target = rip_target(image, reader.va)
        if target not in (ORIGINAL_POOL_LIMIT_VA, DEDICATED_LIMIT_VA):
            raise VerificationError(
                f"{reader.label} 指向未知地址 0x{target:X}。"
            )
        targets.append(target)

    inline = image.f32(INLINE_LIMIT_VA)
    slot = image.read(DEDICATED_LIMIT_VA, DEDICATED_SLOT_SIZE)
    dedicated = struct.unpack_from("<f", slot)[0]
    if (
        image.read(INLINE_LIMIT_VA, 4) == struct.pack("<f", ORIGINAL_LIMIT)
        and all(target == ORIGINAL_POOL_LIMIT_VA for target in targets)
        and slot == b"\x00" * DEDICATED_SLOT_SIZE
    ):
        state = "original"
    elif (
        all(target == DEDICATED_LIMIT_VA for target in targets)
        and slot[4:] == DEDICATED_MARKER
        and math.isfinite(inline)
        and inline > 0.0
        and image.read(INLINE_LIMIT_VA, 4) == slot[:4]
    ):
        state = "patched"
    else:
        state = "unknown"
    return state, inline, tuple(targets), dedicated


def load_limit(config_path: Path) -> float:
    config = read_json_object(config_path)
    entries = config.get("entries")
    if not isinstance(entries, dict):
        raise ConfigError("配置缺少 entries 对象。")
    unknown = [key for key in entries if key != PATCH_KEY and not str(key).startswith("_")]
    if unknown:
        raise ConfigError("entries 包含未知键：" + ", ".join(map(str, unknown)))
    raw = entries.get(PATCH_KEY)
    if not isinstance(raw, dict):
        raise ConfigError(f"配置缺少 entries.{PATCH_KEY} 对象。")
    value = raw.get("value_meters", raw.get("value"))
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"entries.{PATCH_KEY}.value_meters 必须是数字。")
    number = float(value)
    if not math.isfinite(number) or not 0.0 < number <= 1_000_000.0:
        raise ConfigError("步行距离必须是 0 到 1,000,000 米之间的有限正数。")
    return f32(number, "步行距离")


def status_builder(image: PEImage, config_path: Path) -> PatchStatus:
    state, inline, targets, dedicated = verify(image)
    label = {
        "original": "原版 480 米步行距离",
        "patched": "已启用步行距离专用常量",
        "unknown": "未知或部分状态",
    }[state]
    lines = [
        f"inline builder：{inline:.9g} m（0x{INLINE_LIMIT_VA:X}）",
        f"专用常量：{dedicated:.9g} m（0x{DEDICATED_LIMIT_VA:X}）",
    ]
    for reader, target in zip(READERS, targets):
        lines.append(f"{reader.label}：0x{reader.va:X} -> 0x{target:X}")
    try:
        configured = load_limit(config_path)
        lines.append(f"配置目标：{configured:.9g} m")
    except ConfigError as exc:
        lines.append(f"配置状态：不可用（{exc}）")
    return PatchStatus(state, label, tuple(lines))


def plan_builder(image: PEImage, config_path: Path) -> PatchPlan:
    state, _, _, _ = verify(image)
    if state not in ("original", "patched"):
        raise VerificationError("步行距离补丁处于未知或部分状态，拒绝覆盖。")
    limit = load_limit(config_path)
    after = bytearray(image.data)
    put_f32(after, image, INLINE_LIMIT_VA, limit)
    for reader in READERS:
        set_rip_target(after, image, reader.va, DEDICATED_LIMIT_VA)
    put_bytes(after, image, DEDICATED_LIMIT_VA, slot_bytes(limit))
    after_state, after_inline, _, after_dedicated = verify(PEImage(bytes(after)))
    if after_state != "patched":
        raise VerificationError("内部错误：步行距离补丁生成后无法识别。")
    return PatchPlan(
        after=bytes(after),
        owned_ranges=owned_ranges(image),
        source_state=state,
        summary=(
            f"步行距离：{after_inline:.9g} m",
            f"专用常量：{after_dedicated:.9g} m",
            "同时覆盖两条 walking-list 重建路径和建筑面板/蓝图预览的两个读取点。",
        ),
    )


def main() -> int:
    return run_patcher(
        patch_id=PATCH_ID,
        patch_name=PATCH_NAME,
        description="修改居民前往工作建筑的步行距离及其面板/蓝图预览。",
        script_file=__file__,
        config_name=CONFIG_NAME,
        status_builder=status_builder,
        plan_builder=plan_builder,
        range_builder=owned_ranges,
    )


if __name__ == "__main__":
    raise SystemExit(main())
