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
from typing import Any


IMAGE_BASE = 0x140000000
EXPECTED_FILE_SIZE = 10_308_096
EXPECTED_ORIGINAL_SHA256 = (
    "7C81B9C0F29FEA906EC35FA47B8008BBF9626355C1A89611D14082096341323B"
)

EXE_NAME = "SOVIET64.exe"
DEFAULT_EXE = Path(r"E:\SteamLibrary\steamapps\common\SovietRepublic\SOVIET64.exe")
DEFAULT_CONFIG = Path(__file__).resolve().with_name("customs_unloading_config.json")
BACKUP_SUFFIX = ".customs-unloading-speed.bak"

# Vehicle -> building unloading path in this exact game build:
#
#   minss  xmm8, xmm7                  ; normal calculated unloading amount
#   cmp    dword ptr [rax+360h], 14h   ; 14h == $TYPE_CUSTOMHOUSE
#   jne    skip_customs_cap
#   movaps xmm0, xmm14                 ; xmm14 == 0.95f
#   minss  xmm0, xmm8
#   movaps xmm8, xmm0                  ; customs amount = min(normal, 0.95)
#
# The configurable patch preserves the customs-only branch, but replaces the
# 13-byte cap block with:
#
#   minss  xmm8, dword ptr [rip+CUSTOM_CAP_VA]
#   movaps xmm0, xmm8
#
# CUSTOM_CAP_VA is a verified, unreferenced 16-byte slot in this build's .data
# section.  This avoids changing the global 0.95f constant, which has many
# unrelated references.  The MOVAPS preserves the original block's observable
# register result: both xmm8 and xmm0 contain the limited transfer amount.
CUSTOMS_BRANCH_VA = 0x14068F622
CUSTOMS_BRANCH_ORIGINAL = bytes.fromhex("75 0D")
CUSTOMS_BRANCH_LEGACY = bytes.fromhex("EB 0D")

HOOK_VA = 0x14068F624
HOOK_ORIGINAL = bytes.fromhex(
    "41 0F 28 C6 "
    "F3 41 0F 5D C0 "
    "44 0F 28 C0"
)
HOOK_SIZE = len(HOOK_ORIGINAL)

CUSTOM_CAP_VA = 0x1409934C4
CUSTOM_CAP_SLOT_SIZE = 0x10
CUSTOM_CAP_MARKER = b"CUCAPv1" + b"\x00" * 5

CONTEXT_PREFIX_VA = 0x14068F60A
CONTEXT_PREFIX = bytes.fromhex(
    "48 83 BB 18 03 00 00 00 "
    "74 1D "
    "48 8B 83 18 03 00 00 "
    "83 B8 60 03 00 00 14"
)

ORIGINAL_CUSTOMS_CAP = struct.unpack("<f", bytes.fromhex("33 33 73 3F"))[0]
STATE_VANILLA = "vanilla"
STATE_PATCHED = "patched"
STATE_LEGACY = "legacy"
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
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("目标不是有效的 PE 文件。")

    pe_offset = read_u32(data, 0x3C)
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\0\0":
        raise ValueError("目标不是有效的 PE 文件。")
    if read_u16(data, pe_offset + 4) != 0x8664:
        raise ValueError("目标不是 64 位 x86-64 程序。")

    section_count = read_u16(data, pe_offset + 6)
    optional_size = read_u16(data, pe_offset + 20)
    optional_offset = pe_offset + 24
    if optional_offset + optional_size > len(data):
        raise ValueError("PE 可选头不完整。")
    if read_u16(data, optional_offset) != 0x20B:
        raise ValueError("目标不是 PE32+ 程序。")
    if read_u64(data, optional_offset + 24) != IMAGE_BASE:
        raise ValueError("ImageBase 与受支持的 SOVIET64.exe 构建不匹配。")

    section_table = optional_offset + optional_size
    for index in range(section_count):
        entry = section_table + index * 40
        if entry + 40 > len(data):
            raise ValueError("PE 节表不完整。")
        virtual_size = read_u32(data, entry + 8)
        virtual_address = read_u32(data, entry + 12)
        raw_size = read_u32(data, entry + 16)
        raw_pointer = read_u32(data, entry + 20)
        mapped_size = max(virtual_size, raw_size)
        if virtual_address <= rva < virtual_address + mapped_size:
            offset = raw_pointer + (rva - virtual_address)
            if offset >= len(data):
                break
            return offset
    raise ValueError(f"RVA 0x{rva:X} 不在任何已映射的 PE 节内。")


def va_to_file_offset(data: bytes, va: int) -> int:
    return rva_to_file_offset(data, va - IMAGE_BASE)


def read_at(data: bytes, va: int, size: int) -> bytes:
    offset = va_to_file_offset(data, va)
    end = offset + size
    if end > len(data):
        raise ValueError(f"读取 VA 0x{va:X} 时超出文件范围。")
    return bytes(data[offset:end])


def write_at(data: bytearray, va: int, raw: bytes) -> None:
    offset = va_to_file_offset(data, va)
    end = offset + len(raw)
    if end > len(data):
        raise ValueError(f"写入 VA 0x{va:X} 时超出文件范围。")
    data[offset:end] = raw


def rel32(src_next_va: int, dst_va: int) -> bytes:
    displacement = dst_va - src_next_va
    if not -(2**31) <= displacement < 2**31:
        raise ValueError(f"rel32 位移超出范围：{displacement}")
    return struct.pack("<i", displacement)


def hook_patch_bytes() -> bytes:
    instruction = (
        b"\xF3\x44\x0F\x5D\x05"
        + rel32(HOOK_VA + 9, CUSTOM_CAP_VA)
    )
    if len(instruction) != 9:
        raise AssertionError("内部错误：MINSS 指令长度不正确。")
    preserve_xmm0 = bytes.fromhex("41 0F 28 C0")  # movaps xmm0,xmm8
    result = instruction + preserve_xmm0
    if len(result) != HOOK_SIZE:
        raise AssertionError("内部错误：海关限幅补丁长度不正确。")
    return result


def custom_cap_slot_bytes(cap: float) -> bytes:
    raw = struct.pack("<f", cap) + CUSTOM_CAP_MARKER
    if len(raw) != CUSTOM_CAP_SLOT_SIZE:
        raise AssertionError("内部错误：专用常量槽长度不正确。")
    return raw


def verify_supported_build(data: bytes) -> None:
    if len(data) != EXPECTED_FILE_SIZE:
        raise ValueError(
            f"文件大小不匹配：当前 {len(data):,} 字节，"
            f"受支持构建为 {EXPECTED_FILE_SIZE:,} 字节。"
        )

    # Parsing these VAs also checks the PE header, ImageBase and section mapping.
    prefix = read_at(data, CONTEXT_PREFIX_VA, len(CONTEXT_PREFIX))
    if prefix != CONTEXT_PREFIX:
        raise ValueError(
            "海关卸货代码的固定上下文不匹配；拒绝修改未知游戏版本。"
        )
    read_at(data, CUSTOMS_BRANCH_VA, len(CUSTOMS_BRANCH_ORIGINAL))
    read_at(data, HOOK_VA, HOOK_SIZE)
    read_at(data, CUSTOM_CAP_VA, CUSTOM_CAP_SLOT_SIZE)


def detect_state(data: bytes) -> str:
    verify_supported_build(data)
    branch = read_at(data, CUSTOMS_BRANCH_VA, 2)
    hook = read_at(data, HOOK_VA, HOOK_SIZE)
    slot = read_at(data, CUSTOM_CAP_VA, CUSTOM_CAP_SLOT_SIZE)

    if (
        branch == CUSTOMS_BRANCH_ORIGINAL
        and hook == HOOK_ORIGINAL
        and slot == b"\x00" * CUSTOM_CAP_SLOT_SIZE
    ):
        return STATE_VANILLA
    if (
        branch == CUSTOMS_BRANCH_ORIGINAL
        and hook == hook_patch_bytes()
        and slot[4:] == CUSTOM_CAP_MARKER
    ):
        return STATE_PATCHED
    if (
        branch == CUSTOMS_BRANCH_LEGACY
        and hook == HOOK_ORIGINAL
        and slot == b"\x00" * CUSTOM_CAP_SLOT_SIZE
    ):
        return STATE_LEGACY
    return STATE_UNKNOWN


def state_details(data: bytes) -> str:
    branch = read_at(data, CUSTOMS_BRANCH_VA, 2).hex(" ").upper()
    hook = read_at(data, HOOK_VA, HOOK_SIZE).hex(" ").upper()
    slot = read_at(data, CUSTOM_CAP_VA, CUSTOM_CAP_SLOT_SIZE).hex(" ").upper()
    return (
        f"分支 0x{CUSTOMS_BRANCH_VA:X}: {branch}\n"
        f"代码 0x{HOOK_VA:X}: {hook}\n"
        f"常量槽 0x{CUSTOM_CAP_VA:X}: {slot}"
    )


def read_config(path: Path) -> tuple[float, float]:
    try:
        raw: Any = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"JSON 格式错误（第 {exc.lineno} 行，第 {exc.colno} 列）：{exc.msg}"
        ) from exc

    if not isinstance(raw, dict) or "value_multiplier" not in raw:
        raise ValueError("配置文件必须包含 value_multiplier。")
    value = raw["value_multiplier"]
    if isinstance(value, bool):
        raise ValueError("value_multiplier 必须是正数，不能是 true/false。")
    try:
        multiplier = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("value_multiplier 必须是正数。") from exc
    if not math.isfinite(multiplier) or multiplier <= 0:
        raise ValueError(
            f"value_multiplier 必须是有限正数，当前为 {multiplier!r}。"
        )

    requested_cap = ORIGINAL_CUSTOMS_CAP * multiplier
    try:
        packed_cap = struct.pack("<f", requested_cap)
    except OverflowError as exc:
        raise ValueError("倍率过大，无法保存为游戏使用的 32 位浮点数。") from exc
    cap = struct.unpack("<f", packed_cap)[0]
    if not math.isfinite(cap) or cap <= 0:
        raise ValueError("倍率换算后超出有效的 32 位浮点数范围。")
    return multiplier, cap


def current_cap(data: bytes) -> float:
    return struct.unpack("<f", read_at(data, CUSTOM_CAP_VA, 4))[0]


def game_is_running() -> bool:
    completed = subprocess.run(
        [
            "tasklist",
            "/FI",
            f"IMAGENAME eq {EXE_NAME}",
            "/FO",
            "CSV",
            "/NH",
        ],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if completed.returncode != 0:
        raise RuntimeError("无法检查游戏进程；为避免写入运行中的 EXE，操作已取消。")
    return EXE_NAME.casefold() in completed.stdout.casefold()


def require_game_stopped(exe_path: Path) -> None:
    if exe_path.name.casefold() == EXE_NAME.casefold() and game_is_running():
        raise RuntimeError("请先完全退出游戏，再修改 SOVIET64.exe。")


def local_vanilla_copy(data: bytes) -> bytes:
    clean = bytearray(data)
    write_at(clean, CUSTOMS_BRANCH_VA, CUSTOMS_BRANCH_ORIGINAL)
    write_at(clean, HOOK_VA, HOOK_ORIGINAL)
    write_at(clean, CUSTOM_CAP_VA, b"\x00" * CUSTOM_CAP_SLOT_SIZE)
    if detect_state(clean) != STATE_VANILLA:
        raise AssertionError("内部错误：无法构造局部原版状态。")
    return bytes(clean)


def audit_allowed_ranges(
    before: bytes,
    after: bytes,
    ranges: list[tuple[int, int]],
) -> int:
    if len(before) != len(after):
        raise AssertionError("内部审计失败：文件长度发生变化。")

    ordered = sorted(ranges)
    cursor = 0
    changed_count = 0
    for offset, size in ordered:
        if offset < cursor or size < 0 or offset + size > len(before):
            raise AssertionError("内部审计失败：写入范围无效或互相重叠。")
        if before[cursor:offset] != after[cursor:offset]:
            raise AssertionError("内部审计失败：允许范围以外出现修改。")
        changed_count += sum(
            old != new
            for old, new in zip(
                before[offset : offset + size],
                after[offset : offset + size],
            )
        )
        cursor = offset + size
    if before[cursor:] != after[cursor:]:
        raise AssertionError("内部审计失败：允许范围以外出现修改。")
    return changed_count


def transactional_write_ranges(
    path: Path,
    before: bytes,
    after: bytes,
    ranges: list[tuple[int, int]],
) -> None:
    audit_allowed_ranges(before, after, ranges)
    if path.read_bytes() != before:
        raise RuntimeError("写入前目标文件发生变化；操作已取消，请重新运行。")

    try:
        with path.open("r+b", buffering=0) as handle:
            for offset, size in ranges:
                handle.seek(offset)
                if handle.read(size) != before[offset : offset + size]:
                    raise RuntimeError("写入过程中目标字节发生变化；操作已取消。")
                handle.seek(offset)
                written = handle.write(after[offset : offset + size])
                if written != size:
                    raise OSError("局部写入不完整。")
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        # Best-effort rollback of every owned range. The emergency backup is
        # created before this function is called when applying a patch.
        try:
            with path.open("r+b", buffering=0) as handle:
                for offset, size in reversed(ranges):
                    handle.seek(offset)
                    handle.write(before[offset : offset + size])
                handle.flush()
                os.fsync(handle.fileno())
        except OSError:
            pass
        raise

    written_data = path.read_bytes()
    if written_data != after:
        try:
            with path.open("r+b", buffering=0) as handle:
                for offset, size in reversed(ranges):
                    handle.seek(offset)
                    handle.write(before[offset : offset + size])
                handle.flush()
                os.fsync(handle.fileno())
        except OSError:
            pass
        raise RuntimeError("写入后完整校验失败；已尝试回滚。")


def ensure_backup(exe_path: Path, current: bytes) -> Path:
    backup_path = exe_path.with_name(exe_path.name + BACKUP_SUFFIX)
    clean = local_vanilla_copy(current)

    if backup_path.exists():
        backup = backup_path.read_bytes()
        backup_state = detect_state(backup)
        if backup_state != STATE_VANILLA:
            raise ValueError(
                f"现有备份不是受支持的局部原版状态：{backup_path}"
            )
        print(f"备份：保留现有有效备份 {backup_path}")
        if backup != clean:
            print("提示：现有备份不包含后来产生的其他 EXE 修改；本工具还原时不会覆盖它们。")
        return backup_path

    if detect_state(current) == STATE_VANILLA:
        shutil.copy2(exe_path, backup_path)
    else:
        with backup_path.open("xb") as handle:
            handle.write(clean)
            handle.flush()
            os.fsync(handle.fileno())
        shutil.copystat(exe_path, backup_path)
    if backup_path.read_bytes() != clean:
        raise RuntimeError("创建备份后的校验失败；未写入游戏 EXE。")
    print(f"备份：已创建 {backup_path}")
    return backup_path


def print_config_target(config_path: Path) -> None:
    if not config_path.exists():
        print(f"配置：未找到 {config_path}")
        return
    try:
        multiplier, cap = read_config(config_path)
    except (OSError, ValueError) as exc:
        print(f"配置：无效（{exc}）")
        return
    print(f"配置：{config_path}")
    print(f"目标倍率：{multiplier:.9g}x（海关单次专用上限 {cap:.9g}）")


def cmd_inspect(exe_path: Path, config_path: Path) -> int:
    data = exe_path.read_bytes()
    state = detect_state(data)
    state_names = {
        STATE_VANILLA: "原版（未应用本补丁）",
        STATE_PATCHED: "已应用 JSON 可配置补丁",
        STATE_LEGACY: "旧版无上限补丁（75 -> EB）",
        STATE_UNKNOWN: "未知/冲突状态",
    }

    print(f"目标：{exe_path}")
    print(f"状态：{state_names[state]}")
    print(f"原版哈希：{'匹配' if sha256(data) == EXPECTED_ORIGINAL_SHA256 else '不匹配（可能含其他修改）'}")
    print(
        f"代码：0x{HOOK_VA:X}，专用常量槽：0x{CUSTOM_CAP_VA:X}"
    )
    backup_path = exe_path.with_name(exe_path.name + BACKUP_SUFFIX)
    print(f"备份：{'存在' if backup_path.exists() else '尚未创建'}")

    if state == STATE_PATCHED:
        cap = current_cap(data)
        if math.isfinite(cap) and cap > 0:
            print(f"当前倍率：约 {cap / ORIGINAL_CUSTOMS_CAP:.9g}x")
            print(f"当前海关单次专用上限：{cap:.9g}")
        else:
            print(f"当前专用上限无效：{cap!r}")
    elif state == STATE_VANILLA:
        print(f"当前倍率：1x（原版海关单次上限 {ORIGINAL_CUSTOMS_CAP:.9g}）")
    elif state == STATE_LEGACY:
        print("当前效果：完全跳过海关专用上限；运行 patch 可直接升级。")
    else:
        print(state_details(data))

    print_config_target(config_path)
    return 0 if state != STATE_UNKNOWN else 2


def cmd_patch(exe_path: Path, config_path: Path, dry_run: bool) -> int:
    multiplier, cap = read_config(config_path)
    before = exe_path.read_bytes()
    state = detect_state(before)
    if state == STATE_UNKNOWN:
        raise ValueError(
            "检测到未知或冲突补丁，拒绝覆盖：\n" + state_details(before)
        )

    after = bytearray(before)
    # Also converts the earlier one-byte "JNE -> JMP" version back to the
    # original conditional branch before installing the configurable block.
    write_at(after, CUSTOMS_BRANCH_VA, CUSTOMS_BRANCH_ORIGINAL)
    write_at(after, CUSTOM_CAP_VA, custom_cap_slot_bytes(cap))
    write_at(after, HOOK_VA, hook_patch_bytes())

    branch_offset = va_to_file_offset(before, CUSTOMS_BRANCH_VA)
    hook_offset = va_to_file_offset(before, HOOK_VA)
    slot_offset = va_to_file_offset(before, CUSTOM_CAP_VA)
    ranges = [
        (slot_offset, CUSTOM_CAP_SLOT_SIZE),  # constant first
        (hook_offset, HOOK_SIZE),             # then activate code
        (branch_offset, 2),                   # legacy migration, if needed
    ]
    changed_count = audit_allowed_ranges(before, after, ranges)
    if detect_state(after) != STATE_PATCHED or current_cap(after) != cap:
        raise AssertionError("内部补丁校验失败。")

    action = {
        STATE_VANILLA: "安装",
        STATE_PATCHED: "更新配置值",
        STATE_LEGACY: "从旧版无上限补丁升级",
    }[state]
    print(f"目标：{exe_path}")
    print(f"配置：{config_path}")
    print(f"操作：{action}")
    print(f"倍率：{multiplier:.9g}x")
    print(f"海关单次专用上限：{cap:.9g}（原版为 {ORIGINAL_CUSTOMS_CAP:.9g}）")
    print(f"局部字节差异：{changed_count} 个")
    if dry_run:
        print("DRY-RUN：校验通过，未写入 EXE，也未创建备份。")
        return 0

    require_game_stopped(exe_path)
    ensure_backup(exe_path, before)
    transactional_write_ranges(exe_path, before, bytes(after), ranges)

    written = exe_path.read_bytes()
    if detect_state(written) != STATE_PATCHED or current_cap(written) != cap:
        raise RuntimeError("写入后的补丁状态或配置值校验失败。")
    print("结果：补丁已应用；重新启动游戏后生效。")
    return 0


def cmd_restore(exe_path: Path) -> int:
    before = exe_path.read_bytes()
    state = detect_state(before)
    if state == STATE_UNKNOWN:
        raise ValueError(
            "检测到未知或冲突补丁，拒绝覆盖：\n" + state_details(before)
        )
    if state == STATE_VANILLA:
        print("当前已经是局部原版状态，无需还原。")
        return 0

    require_game_stopped(exe_path)
    after = local_vanilla_copy(before)
    branch_offset = va_to_file_offset(before, CUSTOMS_BRANCH_VA)
    hook_offset = va_to_file_offset(before, HOOK_VA)
    slot_offset = va_to_file_offset(before, CUSTOM_CAP_VA)
    ranges = [
        (hook_offset, HOOK_SIZE),              # deactivate code first
        (branch_offset, 2),                    # also restores legacy patch
        (slot_offset, CUSTOM_CAP_SLOT_SIZE),
    ]
    changed_count = audit_allowed_ranges(before, after, ranges)
    transactional_write_ranges(exe_path, before, after, ranges)

    restored = exe_path.read_bytes()
    if detect_state(restored) != STATE_VANILLA:
        raise RuntimeError("局部还原后的校验失败。")
    print(f"已局部还原：{exe_path}")
    print(f"恢复字节数：{changed_count}")
    print("其他互不相关的 EXE 修改未被覆盖；完整备份仍然保留。")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "通过 JSON 调整 SOVIET64.exe 的车辆 -> 海关卸货专用速度上限。"
        )
    )
    parser.add_argument(
        "command",
        choices=("inspect", "patch", "restore"),
        help="inspect=查看；patch=应用/更新；restore=局部还原",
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
        help=f"JSON 配置（默认：脚本旁的 {DEFAULT_CONFIG.name}）",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="仅供 patch 使用：完整演算和校验，但不写入文件",
    )
    args = parser.parse_args()

    if args.dry_run and args.command != "patch":
        parser.error("--dry-run 只能与 patch 一起使用")

    exe_path = args.exe.resolve()
    config_path = args.config.resolve()
    try:
        if args.command == "inspect":
            return cmd_inspect(exe_path, config_path)
        if args.command == "patch":
            return cmd_patch(exe_path, config_path, args.dry_run)
        if args.command == "restore":
            return cmd_restore(exe_path)
        raise AssertionError(args.command)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
