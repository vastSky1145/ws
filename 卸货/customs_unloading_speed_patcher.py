from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path


IMAGE_BASE = 0x140000000
EXPECTED_FILE_SIZE = 10_308_096
EXPECTED_ORIGINAL_SHA256 = (
    "7C81B9C0F29FEA906EC35FA47B8008BBF9626355C1A89611D14082096341323B"
)

EXE_NAME = "SOVIET64.exe"
DEFAULT_EXE = Path(r"E:\SteamLibrary\steamapps\common\SovietRepublic\SOVIET64.exe")
DEFAULT_CONFIG = Path(__file__).resolve().with_name(
    "customs_unloading_speed_config.json"
)
BACKUP_SUFFIX = ".customs-unloading-speed-v2.bak"

# Corrected data-flow target:
#
#   +68F280  cmp  dword ptr [rcx+360h],14h
#   +68F287  jne  +68F2A2
#   +68F289  mulss xmm6,dword ptr [3.0f]   <- this patch redirects the read
#   +68F291  cmp  dword ptr [rcx+364h],1Fh
#   +68F298  jne  +68F2A2
#   +68F29A  mulss xmm6,dword ptr [4.0f]
#
# XMM6 later becomes the fifth argument of both cargo mutation calls at
# +68F672 and +68F6D9. The old 0.95 patch only changed XMM0/XMM8 after XMM6
# had already been saved, so it could not change the transfer amount.
FACTOR_INSTRUCTION_VA = 0x14068F289
FACTOR_INSTRUCTION_SIZE = 8
FACTOR_INSTRUCTION_PREFIX = bytes.fromhex("F3 0F 59 35")
ORIGINAL_FACTOR_VA = 0x14090A45C
ORIGINAL_FACTOR = 3.0

# Reuse the mapped .data slot reserved by the failed v1 customs experiment.
# A distinct ownership marker prevents either patcher from silently treating
# the other format as its own.
DEDICATED_FACTOR_VA = 0x1409934C4
DEDICATED_SLOT_SIZE = 0x10
DEDICATED_MARKER = b"CUSPDv2" + b"\x00" * 5

# Immutable context around the customs-only factor site. The four-byte RIP
# displacement inside the target instruction is intentionally checked via its
# resolved target instead of as fixed bytes.
CONTEXT_BEFORE_VA = 0x14068F274
CONTEXT_BEFORE = bytes.fromhex(
    "48 8B 8B 18 03 00 00 "
    "48 85 C9 "
    "74 22 "
    "83 B9 60 03 00 00 14 "
    "75 19"
)
CONTEXT_AFTER_VA = 0x14068F291
CONTEXT_AFTER = bytes.fromhex(
    "83 B9 64 03 00 00 1F "
    "75 08 "
    "F3 0F 59 35 8E B3 27 00"
)

# Data-flow proof bytes: XMM6 is assigned before the obsolete 0.95 block, and
# both transfer calls receive XMM6 (the second uses its sign-flipped copy).
CAPTURE_CONTEXT_VA = 0x14068F5FB
CAPTURE_CONTEXT = bytes.fromhex(
    "F3 44 0F 10 40 08 "  # movss xmm8,[rax+8]
    "F3 44 0F 5D C7 "     # minss xmm8,xmm7
    "41 0F 28 F0"         # movaps xmm6,xmm8
)
FIRST_ARGUMENT_VA = 0x14068F65A
FIRST_ARGUMENT = bytes.fromhex("F3 0F 11 74 24 20")
FIRST_CALL_VA = 0x14068F672
FIRST_CALL = bytes.fromhex("E8 39 0C D9 FF")
SECOND_ARGUMENT_VA = 0x14068F694
SECOND_ARGUMENT = bytes.fromhex(
    "0F 28 EE "           # movaps xmm5,xmm6
    "41 0F 57 EB "        # xorps xmm5,xmm11 (sign bit)
    "48 8B 8D 40 03 00 00"
)
SECOND_STACK_ARGUMENT_VA = 0x14068F6BC
SECOND_STACK_ARGUMENT = bytes.fromhex("F3 0F 11 6C 24 20")
SECOND_CALL_VA = 0x14068F6D9
SECOND_CALL = bytes.fromhex("E8 D2 0B D9 FF")

# Old failed experiment and the global 0.95 experiment must be restored before
# installing v2. This avoids stacking a known-ineffective patch or leaving its
# unrelated global side effects active.
OLD_BRANCH_VA = 0x14068F622
OLD_BRANCH_ORIGINAL = bytes.fromhex("75 0D")
OLD_HOOK_VA = 0x14068F624
OLD_HOOK_ORIGINAL = bytes.fromhex(
    "41 0F 28 C6 F3 41 0F 5D C0 44 0F 28 C0"
)
GLOBAL_095_VA = 0x140909F40
GLOBAL_095_ORIGINAL = bytes.fromhex("33 33 73 3F")

STATE_VANILLA = "vanilla"
STATE_PATCHED = "patched"
STATE_UNKNOWN = "unknown"


def read_u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def read_u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def read_u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def rva_to_file_offset(data: bytes, rva: int) -> int:
    pe_offset = read_u32(data, 0x3C)
    if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise ValueError("不是有效的 PE 文件。")

    number_of_sections = read_u16(data, pe_offset + 6)
    optional_header_size = read_u16(data, pe_offset + 20)
    optional_header_offset = pe_offset + 24
    if read_u16(data, optional_header_offset) != 0x20B:
        raise ValueError("只支持 64 位 PE32+ 文件。")
    if read_u64(data, optional_header_offset + 24) != IMAGE_BASE:
        raise ValueError("EXE ImageBase 与目标构建不一致。")

    section_offset = optional_header_offset + optional_header_size
    for index in range(number_of_sections):
        base = section_offset + index * 40
        virtual_size = read_u32(data, base + 8)
        virtual_address = read_u32(data, base + 12)
        raw_size = read_u32(data, base + 16)
        raw_pointer = read_u32(data, base + 20)
        mapped_size = max(virtual_size, raw_size)
        if virtual_address <= rva < virtual_address + mapped_size:
            offset = raw_pointer + (rva - virtual_address)
            if offset >= len(data):
                raise ValueError(f"RVA 0x{rva:X} 超出文件映射范围。")
            return offset
    raise ValueError(f"RVA 0x{rva:X} 不在任何 PE 节中。")


def va_to_file_offset(data: bytes, va: int) -> int:
    return rva_to_file_offset(data, va - IMAGE_BASE)


def read_at(data: bytes, va: int, size: int) -> bytes:
    offset = va_to_file_offset(data, va)
    result = data[offset : offset + size]
    if len(result) != size:
        raise ValueError(f"无法完整读取 0x{va:X} 的 {size} 字节。")
    return result


def write_at(data: bytearray, va: int, value: bytes) -> None:
    offset = va_to_file_offset(data, va)
    data[offset : offset + len(value)] = value


def instruction_target(instruction: bytes) -> int:
    if len(instruction) != FACTOR_INSTRUCTION_SIZE:
        raise ValueError("海关倍率指令长度不正确。")
    displacement = struct.unpack_from("<i", instruction, 4)[0]
    return FACTOR_INSTRUCTION_VA + FACTOR_INSTRUCTION_SIZE + displacement


def instruction_for_target(target_va: int) -> bytes:
    displacement = target_va - (
        FACTOR_INSTRUCTION_VA + FACTOR_INSTRUCTION_SIZE
    )
    if not -(1 << 31) <= displacement < (1 << 31):
        raise ValueError("专用常量超出 RIP 相对寻址范围。")
    return FACTOR_INSTRUCTION_PREFIX + struct.pack("<i", displacement)


def slot_bytes(factor: float) -> bytes:
    result = struct.pack("<f", factor) + DEDICATED_MARKER
    if len(result) != DEDICATED_SLOT_SIZE:
        raise AssertionError("内部错误：专用槽长度不正确。")
    return result


def verify_supported_build(data: bytes) -> None:
    if len(data) != EXPECTED_FILE_SIZE:
        raise ValueError(
            f"文件大小不匹配：当前 {len(data):,} 字节，"
            f"受支持构建为 {EXPECTED_FILE_SIZE:,} 字节。"
        )

    fixed_ranges = (
        (CONTEXT_BEFORE_VA, CONTEXT_BEFORE, "海关类型检查上下文"),
        (CONTEXT_AFTER_VA, CONTEXT_AFTER, "海关子类型上下文"),
        (CAPTURE_CONTEXT_VA, CAPTURE_CONTEXT, "XMM6 数据流上下文"),
        (FIRST_ARGUMENT_VA, FIRST_ARGUMENT, "第一次转移参数"),
        (FIRST_CALL_VA, FIRST_CALL, "第一次货物调用"),
        (SECOND_ARGUMENT_VA, SECOND_ARGUMENT, "负向参数构造"),
        (
            SECOND_STACK_ARGUMENT_VA,
            SECOND_STACK_ARGUMENT,
            "第二次转移参数",
        ),
        (SECOND_CALL_VA, SECOND_CALL, "第二次货物调用"),
    )
    for va, expected, label in fixed_ranges:
        actual = read_at(data, va, len(expected))
        if actual != expected:
            raise ValueError(
                f"{label}不匹配（0x{va:X}）："
                f"期望 {expected.hex(' ').upper()}，"
                f"实际 {actual.hex(' ').upper()}。拒绝修改未知版本。"
            )

    instruction = read_at(
        data, FACTOR_INSTRUCTION_VA, FACTOR_INSTRUCTION_SIZE
    )
    if instruction[:4] != FACTOR_INSTRUCTION_PREFIX:
        raise ValueError("海关专用 MULSS 指令签名不匹配。")
    target = instruction_target(instruction)
    if target not in (ORIGINAL_FACTOR_VA, DEDICATED_FACTOR_VA):
        raise ValueError(
            f"海关倍率读取已指向未知地址 0x{target:X}；拒绝覆盖。"
        )

    read_at(data, DEDICATED_FACTOR_VA, DEDICATED_SLOT_SIZE)


def detect_state(data: bytes) -> str:
    verify_supported_build(data)
    instruction = read_at(
        data, FACTOR_INSTRUCTION_VA, FACTOR_INSTRUCTION_SIZE
    )
    target = instruction_target(instruction)
    slot = read_at(data, DEDICATED_FACTOR_VA, DEDICATED_SLOT_SIZE)
    if target == ORIGINAL_FACTOR_VA and slot == b"\x00" * DEDICATED_SLOT_SIZE:
        return STATE_VANILLA
    if target == DEDICATED_FACTOR_VA and slot[4:] == DEDICATED_MARKER:
        return STATE_PATCHED
    return STATE_UNKNOWN


def old_patch_issues(data: bytes) -> list[str]:
    issues: list[str] = []
    branch = read_at(data, OLD_BRANCH_VA, len(OLD_BRANCH_ORIGINAL))
    hook = read_at(data, OLD_HOOK_VA, len(OLD_HOOK_ORIGINAL))
    global_095 = read_at(data, GLOBAL_095_VA, len(GLOBAL_095_ORIGINAL))
    if branch != OLD_BRANCH_ORIGINAL:
        issues.append(
            "检测到旧版 JNE→JMP 海关 0.95 实验；请先用旧脚本 restore。"
        )
    if hook != OLD_HOOK_ORIGINAL:
        issues.append(
            "检测到旧版可配置 0.95 限幅代码；请先用旧脚本 restore。"
        )
    if global_095 != GLOBAL_095_ORIGINAL:
        current = struct.unpack("<f", global_095)[0]
        issues.append(
            "全局 0.95 常量不是原版"
            f"（当前 float={current!r}）；请先恢复全局 0.95 实验。"
        )
    return issues


def load_multiplier(config_path: Path) -> tuple[float, float]:
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(f"找不到配置文件：{config_path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"配置 JSON 无法解析（第 {exc.lineno} 行）：{exc.msg}"
        ) from exc

    if "transfer_rate_multiplier" not in config:
        raise ValueError("配置缺少 transfer_rate_multiplier。")
    try:
        multiplier = float(config["transfer_rate_multiplier"])
    except (TypeError, ValueError) as exc:
        raise ValueError("transfer_rate_multiplier 必须是数字。") from exc
    if not math.isfinite(multiplier) or multiplier <= 0:
        raise ValueError("transfer_rate_multiplier 必须是有限正数。")
    if multiplier > 1_000_000_000:
        raise ValueError("transfer_rate_multiplier 最大允许 1,000,000,000。")

    requested = ORIGINAL_FACTOR * multiplier
    try:
        packed = struct.pack("<f", requested)
    except OverflowError as exc:
        raise ValueError("倍率换算后超出 32 位浮点范围。") from exc
    factor = struct.unpack("<f", packed)[0]
    if not math.isfinite(factor) or factor <= 0:
        raise ValueError("海关专用倍率换算结果无效。")
    return multiplier, factor


def game_is_running() -> bool:
    try:
        result = subprocess.run(
            [
                "tasklist",
                "/FI",
                f"IMAGENAME eq {EXE_NAME}",
                "/FO",
                "CSV",
                "/NH",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return EXE_NAME.casefold() in result.stdout.casefold()


def require_game_stopped(exe_path: Path) -> None:
    if exe_path.name.casefold() == EXE_NAME.casefold() and game_is_running():
        raise RuntimeError("请先完全退出游戏，再修改 SOVIET64.exe。")


def ensure_backup(exe_path: Path, before: bytes) -> Path:
    backup_path = exe_path.with_name(exe_path.name + BACKUP_SUFFIX)
    if backup_path.exists():
        backup_data = backup_path.read_bytes()
        if len(backup_data) != len(before):
            raise ValueError(
                f"已有备份大小异常，拒绝覆盖：{backup_path}"
            )
        return backup_path
    shutil.copy2(exe_path, backup_path)
    if backup_path.read_bytes() != before:
        raise OSError("备份写入后校验失败。")
    return backup_path


def changed_offsets(before: bytes, after: bytes) -> set[int]:
    if len(before) != len(after):
        raise AssertionError("内部错误：补丁前后文件长度不同。")
    return {
        index
        for index, (old, new) in enumerate(zip(before, after))
        if old != new
    }


def audit_changes(
    before: bytes, after: bytes, allowed_ranges: list[tuple[int, int]]
) -> int:
    allowed: set[int] = set()
    for offset, size in allowed_ranges:
        allowed.update(range(offset, offset + size))
    changed = changed_offsets(before, after)
    unexpected = sorted(changed - allowed)
    if unexpected:
        preview = ", ".join(f"0x{offset:X}" for offset in unexpected[:12])
        raise AssertionError(f"内部错误：发现越界修改：{preview}")
    return len(changed)


def write_ranges_transactionally(
    path: Path,
    before: bytes,
    after: bytes,
    ranges: list[tuple[int, int]],
) -> None:
    try:
        with path.open("r+b") as handle:
            for offset, size in ranges:
                handle.seek(offset)
                handle.write(after[offset : offset + size])
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        try:
            with path.open("r+b") as handle:
                for offset, size in ranges:
                    handle.seek(offset)
                    handle.write(before[offset : offset + size])
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            pass
        raise

    actual = path.read_bytes()
    if actual != after:
        try:
            with path.open("r+b") as handle:
                for offset, size in ranges:
                    handle.seek(offset)
                    handle.write(before[offset : offset + size])
                handle.flush()
                os.fsync(handle.fileno())
        except Exception as rollback_error:
            raise OSError(
                "写入后校验失败，且自动回滚也失败；请使用完整备份。"
            ) from rollback_error
        raise OSError("写入后校验失败，已自动回滚。")


def state_details(data: bytes) -> str:
    instruction = read_at(
        data, FACTOR_INSTRUCTION_VA, FACTOR_INSTRUCTION_SIZE
    )
    target = instruction_target(instruction)
    slot = read_at(data, DEDICATED_FACTOR_VA, DEDICATED_SLOT_SIZE)
    return (
        f"指令={instruction.hex(' ').upper()}\n"
        f"读取目标=0x{target:X}\n"
        f"专用槽={slot.hex(' ').upper()}"
    )


def print_config_target(config_path: Path) -> None:
    try:
        multiplier, factor = load_multiplier(config_path)
    except ValueError as exc:
        print(f"配置目标：不可用（{exc}）")
        return
    print(f"配置目标：{multiplier:.9g}x")
    print(f"配置后的海关专用基础倍率：{factor:.9g}（原版 3）")


def command_inspect(exe_path: Path, config_path: Path) -> int:
    data = exe_path.read_bytes()
    state = detect_state(data)
    names = {
        STATE_VANILLA: "原版 v2 状态（未应用）",
        STATE_PATCHED: "已应用校正版 v2",
        STATE_UNKNOWN: "未知/冲突状态",
    }
    print(f"目标：{exe_path}")
    print(f"状态：{names[state]}")
    print(f"EXE SHA256：{sha256(data)}")
    print(
        "完整原版哈希："
        + (
            "匹配"
            if sha256(data) == EXPECTED_ORIGINAL_SHA256
            else "不匹配（可能含其他互不冲突的补丁）"
        )
    )
    print(f"倍率指令：0x{FACTOR_INSTRUCTION_VA:X}")
    print(f"专用常量槽：0x{DEDICATED_FACTOR_VA:X}")
    backup = exe_path.with_name(exe_path.name + BACKUP_SUFFIX)
    print(f"v2 备份：{'存在' if backup.exists() else '尚未创建'}")

    if state == STATE_PATCHED:
        factor = struct.unpack(
            "<f", read_at(data, DEDICATED_FACTOR_VA, 4)
        )[0]
        print(f"当前海关专用基础倍率：{factor:.9g}")
        print(f"当前请求倍率：约 {factor / ORIGINAL_FACTOR:.9g}x")
    elif state == STATE_VANILLA:
        print("当前海关专用基础倍率：3（1x）")
    else:
        print(state_details(data))

    issues = old_patch_issues(data)
    if issues:
        print("旧实验状态：")
        for issue in issues:
            print(f"  - {issue}")
    else:
        print("旧实验状态：已全部恢复")

    print_config_target(config_path)
    return 0 if state != STATE_UNKNOWN else 2


def command_patch(
    exe_path: Path, config_path: Path, dry_run: bool
) -> int:
    before = exe_path.read_bytes()
    state = detect_state(before)
    if state == STATE_UNKNOWN:
        raise ValueError(
            "检测到未知或冲突状态，拒绝覆盖：\n" + state_details(before)
        )
    issues = old_patch_issues(before)
    if issues:
        raise ValueError("\n".join(issues))

    multiplier, factor = load_multiplier(config_path)
    after = bytearray(before)
    write_at(after, DEDICATED_FACTOR_VA, slot_bytes(factor))
    write_at(
        after,
        FACTOR_INSTRUCTION_VA,
        instruction_for_target(DEDICATED_FACTOR_VA),
    )
    after_bytes = bytes(after)
    if detect_state(after_bytes) != STATE_PATCHED:
        raise AssertionError("内部错误：补丁后状态无法识别。")

    instruction_offset = va_to_file_offset(before, FACTOR_INSTRUCTION_VA)
    slot_offset = va_to_file_offset(before, DEDICATED_FACTOR_VA)
    ranges = [
        (slot_offset, DEDICATED_SLOT_SIZE),
        (instruction_offset + 4, 4),
    ]
    changed_count = audit_changes(before, after_bytes, ranges)

    print(f"目标：{exe_path}")
    print(f"配置：{config_path}")
    print(f"操作：{'更新' if state == STATE_PATCHED else '安装'}校正版 v2")
    print(f"请求倍率：{multiplier:.9g}x")
    print(f"海关专用基础倍率：3 → {factor:.9g}")
    print(f"局部字节差异：{changed_count} 个")
    if dry_run:
        print("DRY-RUN：所有校验通过，未写入 EXE，也未创建备份。")
        return 0

    require_game_stopped(exe_path)
    backup_path = ensure_backup(exe_path, before)
    write_ranges_transactionally(exe_path, before, after_bytes, ranges)
    final = exe_path.read_bytes()
    if detect_state(final) != STATE_PATCHED:
        raise OSError("写入后状态校验失败。")
    print(f"补丁完成。完整备份：{backup_path}")
    print(f"补丁后 SHA256：{sha256(final)}")
    return 0


def command_restore(exe_path: Path, dry_run: bool) -> int:
    before = exe_path.read_bytes()
    state = detect_state(before)
    if state == STATE_UNKNOWN:
        raise ValueError(
            "检测到未知或冲突状态，拒绝自动还原：\n"
            + state_details(before)
        )
    if state == STATE_VANILLA:
        print("当前已经是未应用 v2 的状态，无需还原。")
        return 0

    after = bytearray(before)
    write_at(
        after,
        FACTOR_INSTRUCTION_VA,
        instruction_for_target(ORIGINAL_FACTOR_VA),
    )
    write_at(after, DEDICATED_FACTOR_VA, b"\x00" * DEDICATED_SLOT_SIZE)
    after_bytes = bytes(after)
    if detect_state(after_bytes) != STATE_VANILLA:
        raise AssertionError("内部错误：局部还原后状态不正确。")

    instruction_offset = va_to_file_offset(before, FACTOR_INSTRUCTION_VA)
    slot_offset = va_to_file_offset(before, DEDICATED_FACTOR_VA)
    ranges = [
        (instruction_offset + 4, 4),
        (slot_offset, DEDICATED_SLOT_SIZE),
    ]
    changed_count = audit_changes(before, after_bytes, ranges)
    print(f"目标：{exe_path}")
    print(f"操作：局部还原校正版 v2")
    print(f"局部字节差异：{changed_count} 个")
    if dry_run:
        print("DRY-RUN：还原校验通过，未写入 EXE。")
        return 0

    require_game_stopped(exe_path)
    write_ranges_transactionally(exe_path, before, after_bytes, ranges)
    final = exe_path.read_bytes()
    if detect_state(final) != STATE_VANILLA:
        raise OSError("还原后状态校验失败。")
    print("校正版 v2 已局部还原；其他不相交的 EXE 修改未被覆盖。")
    print(f"还原后 SHA256：{sha256(final)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "SOVIET64.exe 海关卸货速度校正版 v2："
            "修改真正进入 XMM6 转移参数的海关专用倍率。"
        )
    )
    parser.add_argument(
        "--exe",
        type=Path,
        default=DEFAULT_EXE,
        help=f"目标 EXE（默认：{DEFAULT_EXE}）",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG,
        help=f"JSON 配置（默认：{DEFAULT_CONFIG}）",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("inspect", help="只读检查状态")

    patch_parser = subparsers.add_parser("patch", help="应用或更新 v2")
    patch_parser.add_argument(
        "--dry-run", action="store_true", help="只演算，不写入"
    )

    restore_parser = subparsers.add_parser("restore", help="局部还原 v2")
    restore_parser.add_argument(
        "--dry-run", action="store_true", help="只演算，不写入"
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    exe_path = args.exe.resolve()
    config_path = args.config.resolve()
    if not exe_path.is_file():
        raise ValueError(f"找不到目标 EXE：{exe_path}")

    if args.command == "inspect":
        return command_inspect(exe_path, config_path)
    if args.command == "patch":
        return command_patch(exe_path, config_path, args.dry_run)
    if args.command == "restore":
        return command_restore(exe_path, args.dry_run)
    parser.error("未知命令")
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, RuntimeError, OSError, AssertionError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        raise SystemExit(1)
