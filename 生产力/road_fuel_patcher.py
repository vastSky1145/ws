from __future__ import annotations

import argparse
import hashlib
import json
import math
import shutil
import struct
from pathlib import Path


IMAGE_BASE = 0x140000000
EXPECTED_FILE_SIZE = 10_308_096
EXE_NAME = "SOVIET64.exe"
BACKUP_SUFFIX = ".road-fuel.bak"

# Road-category (descriptor +0x294 == 1) automatic base-consumption formula:
#   rate = (engine_power_kw / 1000) / 150 * 0.7
#
# Redirect only this instruction's RIP-relative denominator.  Do not edit the
# shared 150.0 or 0.7 constants because both are used by unrelated systems.
DIV_INSTRUCTION_VA = 0x1403EFFD6
DIV_INSTRUCTION_SIZE = 8
ORIGINAL_DENOMINATOR_VA = 0x14090AC38
ORIGINAL_DENOMINATOR = 150.0

# Sixteen bytes of mapped, zero-filled alignment padding immediately before the
# dedicated road-speed patch pool.  The fuel patch owns only the first 4 bytes.
FUEL_DENOMINATOR_VA = 0x140991C70

EXPECTED_DIV_PREFIX = bytes.fromhex("F30F5E05")
EXPECTED_CONTEXT = bytes.fromhex(
    "F30F5E055AAC5100F30F101D869E5100F30F59C3F30F118588880000"
)


def read_u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def read_u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def read_u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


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
        raise ValueError("EXE ImageBase 与目标版本不一致。")

    section_offset = optional_header_offset + optional_header_size
    for index in range(number_of_sections):
        base = section_offset + index * 40
        virtual_size = read_u32(data, base + 8)
        virtual_address = read_u32(data, base + 12)
        raw_size = read_u32(data, base + 16)
        raw_pointer = read_u32(data, base + 20)
        mapped_size = max(virtual_size, raw_size)
        if virtual_address <= rva < virtual_address + mapped_size:
            return raw_pointer + (rva - virtual_address)
    raise ValueError(f"RVA 0x{rva:X} 不在任何节中。")


def va_to_file_offset(data: bytes, va: int) -> int:
    return rva_to_file_offset(data, va - IMAGE_BASE)


def rip_target(instruction_va: int, instruction: bytes) -> int:
    displacement = struct.unpack_from("<i", instruction, 4)[0]
    return instruction_va + len(instruction) + displacement


def displacement_to(target_va: int) -> int:
    return target_va - (DIV_INSTRUCTION_VA + DIV_INSTRUCTION_SIZE)


def verify_build(data: bytes) -> tuple[int, int, int]:
    if len(data) != EXPECTED_FILE_SIZE:
        raise ValueError(
            f"文件大小不匹配：{len(data)}，期望 {EXPECTED_FILE_SIZE}。"
        )

    instruction_offset = va_to_file_offset(data, DIV_INSTRUCTION_VA)
    pool_offset = va_to_file_offset(data, FUEL_DENOMINATOR_VA)
    instruction = data[
        instruction_offset : instruction_offset + DIV_INSTRUCTION_SIZE
    ]
    if instruction[:4] != EXPECTED_DIV_PREFIX:
        raise ValueError(
            "道路油耗 DIVSS 指令签名不匹配；拒绝修改未知游戏版本。"
        )

    target = rip_target(DIV_INSTRUCTION_VA, instruction)
    if target not in (ORIGINAL_DENOMINATOR_VA, FUEL_DENOMINATOR_VA):
        raise ValueError(
            f"道路油耗除数已被其他补丁重定向到 0x{target:X}；拒绝覆盖。"
        )

    # Verify the immutable bytes surrounding the displacement.  When patched,
    # only bytes 4..7 differ from EXPECTED_CONTEXT.
    context = data[instruction_offset : instruction_offset + len(EXPECTED_CONTEXT)]
    if context[:4] != EXPECTED_CONTEXT[:4] or context[8:] != EXPECTED_CONTEXT[8:]:
        raise ValueError("道路油耗公式上下文不匹配；拒绝修改。")

    return instruction_offset, pool_offset, target


def parse_multiplier(config_path: Path) -> float:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if "road_fuel_multiplier" not in config:
        raise ValueError("配置缺少 road_fuel_multiplier。")
    value = config["road_fuel_multiplier"]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("road_fuel_multiplier 必须是数字。")
    multiplier = float(value)
    if not math.isfinite(multiplier) or not 0.0 <= multiplier <= 100.0:
        raise ValueError("road_fuel_multiplier 必须在 0 到 100 之间。")
    return multiplier


def denominator_for(multiplier: float) -> float:
    if multiplier == 0.0:
        return math.inf
    return ORIGINAL_DENOMINATOR / multiplier


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def describe(data: bytes) -> None:
    instruction_offset, pool_offset, target = verify_build(data)
    pool_value = struct.unpack_from("<f", data, pool_offset)[0]
    state = "原版公式" if target == ORIGINAL_DENOMINATOR_VA else "已重定向"
    print(f"状态: {state}")
    print(f"指令 VA: 0x{DIV_INSTRUCTION_VA:X}")
    print(f"当前除数目标: 0x{target:X}")
    print(f"专用常量 VA: 0x{FUEL_DENOMINATOR_VA:X}")
    print(f"专用常量值: {pool_value!r}")
    if target == ORIGINAL_DENOMINATOR_VA:
        print("道路燃油倍率: 1.0")
    elif math.isinf(pool_value):
        print("道路燃油倍率: 0.0")
    elif pool_value > 0.0:
        print(f"道路燃油倍率: {ORIGINAL_DENOMINATOR / pool_value:.9g}")
    else:
        print("道路燃油倍率: 无效专用常量")
    print(
        "指令字节: "
        + data[instruction_offset : instruction_offset + DIV_INSTRUCTION_SIZE].hex()
    )
    print(f"SHA256: {sha256(data)}")


def patch(exe_path: Path, config_path: Path, dry_run: bool) -> None:
    before = exe_path.read_bytes()
    instruction_offset, pool_offset, _ = verify_build(before)
    multiplier = parse_multiplier(config_path)
    denominator = denominator_for(multiplier)

    after = bytearray(before)
    struct.pack_into(
        "<i",
        after,
        instruction_offset + 4,
        displacement_to(FUEL_DENOMINATOR_VA),
    )
    struct.pack_into("<f", after, pool_offset, denominator)
    verify_build(after)

    allowed = set(range(instruction_offset + 4, instruction_offset + 8))
    allowed.update(range(pool_offset, pool_offset + 4))
    changed = {
        index
        for index, (old, new) in enumerate(zip(before, after))
        if old != new
    }
    unexpected = changed - allowed
    if unexpected:
        raise AssertionError(f"内部审计失败，出现意外修改：{sorted(unexpected)[:8]}")

    print(f"配置倍率: {multiplier:.9g}")
    print(f"专用除数: {denominator!r}")
    print(f"本次实际改变字节数: {len(changed)}")
    print(f"修改前 SHA256: {sha256(before)}")
    print(f"修改后 SHA256: {sha256(after)}")
    if dry_run:
        print("DRY-RUN：未写入文件。")
        return

    backup_path = exe_path.with_name(exe_path.name + BACKUP_SUFFIX)
    if not backup_path.exists():
        shutil.copy2(exe_path, backup_path)
        print(f"已创建备份: {backup_path}")
    else:
        verify_build(backup_path.read_bytes())
        print(f"保留现有备份: {backup_path}")

    temporary = exe_path.with_name(exe_path.name + ".road-fuel.tmp")
    temporary.write_bytes(after)
    temporary.replace(exe_path)
    print(f"已修改: {exe_path}")


def restore(exe_path: Path) -> None:
    backup_path = exe_path.with_name(exe_path.name + BACKUP_SUFFIX)
    if not backup_path.exists():
        raise FileNotFoundError(f"找不到备份: {backup_path}")
    backup = backup_path.read_bytes()
    verify_build(backup)
    shutil.copy2(backup_path, exe_path)
    print(f"已从备份恢复: {exe_path}")
    print(f"SHA256: {sha256(backup)}")


def main() -> None:
    script_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="修改 2026-06-10 版 SOVIET64.exe 的道路车辆基础燃油倍率。"
    )
    parser.add_argument(
        "--exe",
        type=Path,
        default=script_dir / EXE_NAME,
        help="SOVIET64.exe 路径",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=script_dir / "road_fuel_config.json",
        help="JSON 配置路径",
    )
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--status", action="store_true", help="只检查当前状态")
    action.add_argument("--dry-run", action="store_true", help="计算并审计，但不写入")
    action.add_argument("--apply", action="store_true", help="备份后应用补丁")
    action.add_argument("--restore", action="store_true", help="从道路油耗备份恢复")
    args = parser.parse_args()

    if args.restore:
        restore(args.exe)
    elif args.status:
        describe(args.exe.read_bytes())
    else:
        patch(args.exe, args.config, dry_run=args.dry_run)


if __name__ == "__main__":
    main()
