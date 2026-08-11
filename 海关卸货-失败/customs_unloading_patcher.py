from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import struct
import subprocess
from pathlib import Path


IMAGE_BASE = 0x140000000
EXPECTED_FILE_SIZE = 10_308_096
EXPECTED_ORIGINAL_SHA256 = (
    "7C81B9C0F29FEA906EC35FA47B8008BBF9626355C1A89611D14082096341323B"
)
EXPECTED_PATCHED_SHA256 = (
    "02D5458270702E1B56204C70E6559D5F2EC7649631CB13EBDDD4B68DAEA54B53"
)

EXE_NAME = "SOVIET64.exe"
DEFAULT_EXE = Path(r"E:\SteamLibrary\steamapps\common\SovietRepublic\SOVIET64.exe")
BACKUP_SUFFIX = ".customs-unloading.bak"

# Customs unloading path in this exact build:
#
#   cmp  dword ptr [rax+360h], 14h   ; 14h == $TYPE_CUSTOMHOUSE
#   jne  skip_customs_cap
#   movaps xmm0, xmm14               ; xmm14 == 0.95f
#   minss  xmm0, xmm8
#   movaps xmm8, xmm0                ; amount = min(normal_amount, 0.95)
#
# Changing JNE (75 0D) to JMP (EB 0D) skips only the customs-specific cap.
# The normal amount, including the configured unloading factor, is retained.
PATCH_RVA = 0x68F622
ORIGINAL_BRANCH = 0x75
PATCHED_BRANCH = 0xEB
BRANCH_DISPLACEMENT = 0x0D

CONTEXT_RVA = 0x68F60A
EXPECTED_CONTEXT = bytes.fromhex(
    "48 83 BB 18 03 00 00 00 "
    "74 1D "
    "48 8B 83 18 03 00 00 "
    "83 B8 60 03 00 00 14 "
    "75 0D "
    "41 0F 28 C6 "
    "F3 41 0F 5D C0 "
    "44 0F 28 C0"
)
PATCH_INDEX_IN_CONTEXT = PATCH_RVA - CONTEXT_RVA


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
    if data[pe_offset : pe_offset + 4] != b"PE\0\0":
        raise ValueError("不是有效的 PE 文件。")

    number_of_sections = read_u16(data, pe_offset + 6)
    optional_header_size = read_u16(data, pe_offset + 20)
    optional_header_offset = pe_offset + 24
    if read_u16(data, optional_header_offset) != 0x20B:
        raise ValueError("只支持 64 位 PE32+ 文件。")
    if read_u64(data, optional_header_offset + 24) != IMAGE_BASE:
        raise ValueError("ImageBase 与目标构建不匹配。")

    section_table = optional_header_offset + optional_header_size
    for index in range(number_of_sections):
        entry = section_table + index * 40
        virtual_size = read_u32(data, entry + 8)
        virtual_address = read_u32(data, entry + 12)
        raw_size = read_u32(data, entry + 16)
        raw_pointer = read_u32(data, entry + 20)
        if virtual_address <= rva < virtual_address + max(virtual_size, raw_size):
            return raw_pointer + (rva - virtual_address)
    raise ValueError(f"RVA 0x{rva:X} 不在任何 PE 节内。")


def verify_local_signature(data: bytes) -> tuple[int, str]:
    if len(data) != EXPECTED_FILE_SIZE:
        raise ValueError(
            f"文件大小不匹配：{len(data)}，预期 {EXPECTED_FILE_SIZE}。"
        )

    context_offset = rva_to_file_offset(data, CONTEXT_RVA)
    patch_offset = rva_to_file_offset(data, PATCH_RVA)
    context = data[context_offset : context_offset + len(EXPECTED_CONTEXT)]
    if len(context) != len(EXPECTED_CONTEXT):
        raise ValueError("补丁上下文读取不完整。")

    # Only the JNE/JMP opcode is allowed to differ.
    if (
        context[:PATCH_INDEX_IN_CONTEXT]
        != EXPECTED_CONTEXT[:PATCH_INDEX_IN_CONTEXT]
        or context[PATCH_INDEX_IN_CONTEXT + 1 :]
        != EXPECTED_CONTEXT[PATCH_INDEX_IN_CONTEXT + 1 :]
    ):
        raise ValueError("海关卸货代码上下文不匹配；拒绝修改未知游戏版本。")

    branch = data[patch_offset]
    if data[patch_offset + 1] != BRANCH_DISPLACEMENT:
        raise ValueError("分支位移不匹配；拒绝修改。")
    if branch == ORIGINAL_BRANCH:
        state = "original"
    elif branch == PATCHED_BRANCH:
        state = "patched"
    else:
        raise ValueError(
            f"补丁位置已有未知字节 0x{branch:02X}；拒绝覆盖其他补丁。"
        )
    return patch_offset, state


def verify_exact_hash(data: bytes, state: str) -> str:
    digest = sha256(data)
    expected = (
        EXPECTED_ORIGINAL_SHA256 if state == "original" else EXPECTED_PATCHED_SHA256
    )
    if digest != expected:
        raise ValueError(
            "整体 SHA256 不匹配。该工具不会覆盖带有其他 EXE 修改的版本。\n"
            f"当前：{digest}\n预期：{expected}"
        )
    return digest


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
    return EXE_NAME.casefold() in completed.stdout.casefold()


def require_game_stopped(exe_path: Path) -> None:
    if exe_path.name.casefold() == EXE_NAME.casefold() and game_is_running():
        raise RuntimeError("请先完全退出游戏，再修改 SOVIET64.exe。")


def write_one_byte(
    path: Path,
    offset: int,
    expected: int,
    replacement: int,
) -> None:
    changed = False
    try:
        with path.open("r+b", buffering=0) as handle:
            handle.seek(offset)
            current = handle.read(1)
            if current != bytes([expected]):
                raise ValueError(
                    f"写入前字节变化：当前 {current.hex().upper()}，"
                    f"预期 {expected:02X}。"
                )
            handle.seek(offset)
            if handle.write(bytes([replacement])) != 1:
                raise OSError("单字节写入不完整。")
            handle.flush()
            os.fsync(handle.fileno())
            changed = True
    except Exception:
        if changed:
            # Best-effort immediate rollback. The full backup remains available
            # even if this second write also fails.
            with path.open("r+b", buffering=0) as handle:
                handle.seek(offset)
                handle.write(bytes([expected]))
                handle.flush()
                os.fsync(handle.fileno())
        raise


def describe(exe_path: Path) -> None:
    data = exe_path.read_bytes()
    patch_offset, state = verify_local_signature(data)
    digest = sha256(data)
    expected = (
        EXPECTED_ORIGINAL_SHA256 if state == "original" else EXPECTED_PATCHED_SHA256
    )
    print(f"文件：{exe_path}")
    print(f"状态：{'原版（尚未应用）' if state == 'original' else '已应用海关卸货补丁'}")
    print(f"补丁 RVA：0x{PATCH_RVA:X}")
    print(f"文件偏移：0x{patch_offset:X}")
    print(
        f"当前字节：{data[patch_offset]:02X} {data[patch_offset + 1]:02X}"
    )
    print(f"SHA256：{digest}")
    print(f"整体哈希：{'匹配' if digest == expected else '不匹配（不会允许写入）'}")


def make_patched(data: bytes) -> bytes:
    patch_offset, state = verify_local_signature(data)
    if state == "patched":
        return data
    verify_exact_hash(data, state)
    result = bytearray(data)
    result[patch_offset] = PATCHED_BRANCH
    verify_local_signature(result)
    if sha256(result) != EXPECTED_PATCHED_SHA256:
        raise AssertionError("内部补丁审计失败：修改后 SHA256 非预期。")
    changed = [
        index
        for index, (before, after) in enumerate(zip(data, result))
        if before != after
    ]
    if changed != [patch_offset]:
        raise AssertionError(f"内部补丁审计失败：意外修改 {changed!r}")
    return bytes(result)


def patch(exe_path: Path, dry_run: bool) -> None:
    before = exe_path.read_bytes()
    patch_offset, state = verify_local_signature(before)
    if state == "patched":
        verify_exact_hash(before, state)
        print("补丁已经应用，无需重复修改。")
        describe(exe_path)
        return

    after = make_patched(before)
    print(f"将修改 1 个字节：文件偏移 0x{patch_offset:X}，75 -> EB")
    print(f"修改前 SHA256：{sha256(before)}")
    print(f"修改后 SHA256：{sha256(after)}")
    if dry_run:
        print("DRY-RUN：审计通过，未写入文件。")
        return

    require_game_stopped(exe_path)
    backup_path = exe_path.with_name(exe_path.name + BACKUP_SUFFIX)
    if backup_path.exists():
        backup = backup_path.read_bytes()
        _, backup_state = verify_local_signature(backup)
        verify_exact_hash(backup, backup_state)
        if backup_state != "original":
            raise ValueError(f"现有备份不是原版：{backup_path}")
        print(f"保留现有有效备份：{backup_path}")
    else:
        shutil.copy2(exe_path, backup_path)
        print(f"已创建完整备份：{backup_path}")

    write_one_byte(
        exe_path,
        patch_offset,
        expected=ORIGINAL_BRANCH,
        replacement=PATCHED_BRANCH,
    )
    written = exe_path.read_bytes()
    _, written_state = verify_local_signature(written)
    verify_exact_hash(written, written_state)
    print(f"补丁已应用：{exe_path}")


def restore(exe_path: Path) -> None:
    require_game_stopped(exe_path)
    current = exe_path.read_bytes()
    _, state = verify_local_signature(current)
    verify_exact_hash(current, state)
    if state == "original":
        print("当前已经是原版，无需恢复。")
        return

    backup_path = exe_path.with_name(exe_path.name + BACKUP_SUFFIX)
    if not backup_path.exists():
        raise FileNotFoundError(f"找不到完整备份：{backup_path}")
    backup = backup_path.read_bytes()
    _, backup_state = verify_local_signature(backup)
    verify_exact_hash(backup, backup_state)
    if backup_state != "original":
        raise ValueError("备份文件不是受支持的原版。")

    patch_offset, _ = verify_local_signature(current)
    write_one_byte(
        exe_path,
        patch_offset,
        expected=PATCHED_BRANCH,
        replacement=ORIGINAL_BRANCH,
    )
    restored = exe_path.read_bytes()
    _, restored_state = verify_local_signature(restored)
    verify_exact_hash(restored, restored_state)
    print(f"已从完整备份恢复：{exe_path}")
    print(f"SHA256：{sha256(restored)}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "移除当前 SOVIET64.exe 构建中海关卸货路径的硬编码 0.95 单次上限。"
        )
    )
    parser.add_argument(
        "--exe",
        type=Path,
        default=DEFAULT_EXE,
        help=f"目标 EXE（默认：{DEFAULT_EXE}）",
    )
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--status", action="store_true", help="只检查当前状态")
    action.add_argument(
        "--dry-run",
        action="store_true",
        help="计算并审计补丁，但不写入文件",
    )
    action.add_argument(
        "--apply",
        action="store_true",
        help="创建完整备份并应用 1 字节补丁",
    )
    action.add_argument(
        "--restore",
        action="store_true",
        help="从完整备份恢复原版 EXE",
    )
    args = parser.parse_args()

    exe_path = args.exe.resolve()
    try:
        if args.status:
            describe(exe_path)
        elif args.restore:
            restore(exe_path)
        else:
            patch(exe_path, dry_run=args.dry_run)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.exit(1, f"错误：{exc}\n")


if __name__ == "__main__":
    main()
