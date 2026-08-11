from __future__ import annotations

import argparse
import hashlib
import json
import math
import shutil
import struct
import sys
from dataclasses import dataclass
from pathlib import Path


IMAGE_BASE = 0x140000000
EXPECTED_FILE_SIZE = 10_308_096
EXE_NAME = "SOVIET64.exe"
CONFIG_NAME = "vehicle_acceleration_config.json"
BACKUP_SUFFIX = ".vehicle-acceleration.bak"

# FUN_140698B40 calculates an equivalent 0 -> 100 km/h time:
#
#   effective_power = engine_power_kw * effective_power_multiplier
#   usable_power = max(total_mass_t * minimum_power_per_ton, effective_power)
#   time_0_to_100 = 27.700001 / sqrt(usable_power / (5 * total_mass_t))
#
# For powered road vehicles, the original effective-power multiplier is 3.2.
# The minimum-power fallback is 0.025 per tonne.
#
# Both original constants are shared by unrelated code.  This patch changes only
# the two RIP-relative reads inside FUN_140698B40 and redirects them to two
# dedicated floats in otherwise unused mapped alignment padding.


@dataclass(frozen=True)
class PatchSite:
    key: str
    label: str
    instruction_va: int
    instruction_prefix: bytes
    original_constant_va: int
    dedicated_constant_va: int
    original_value: float


PATCH_SITES = (
    PatchSite(
        key="effective_power_multiplier",
        label="道路车辆有效功率倍率",
        instruction_va=0x140698B7E,
        instruction_prefix=bytes.fromhex("F30F5905"),
        original_constant_va=0x14090A4B8,
        dedicated_constant_va=0x140991C74,
        original_value=3.2,
    ),
    PatchSite(
        key="minimum_power_per_ton",
        label="每吨保底功率系数",
        instruction_va=0x140698B89,
        instruction_prefix=bytes.fromhex("F30F590D"),
        original_constant_va=0x140909BE4,
        dedicated_constant_va=0x140991C78,
        original_value=0.025,
    ),
)

INSTRUCTION_SIZE = 8
EXPECTED_BETWEEN_SITES = bytes.fromhex("0F28CE")
# maxss xmm1,xmm0; xorps xmm0,xmm0; cvtss2sd xmm0,xmm1; xorps xmm1,xmm1
EXPECTED_AFTER_SITES = bytes.fromhex("F30F5FC80F57C0F30F5AC10F57C9")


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
    return instruction_va + INSTRUCTION_SIZE + displacement


def displacement_to(site: PatchSite, target_va: int) -> int:
    displacement = target_va - (site.instruction_va + INSTRUCTION_SIZE)
    if not -(1 << 31) <= displacement < (1 << 31):
        raise ValueError("专用常量超出 RIP 相对寻址范围。")
    return displacement


def read_f32(data: bytes, offset: int) -> float:
    return struct.unpack_from("<f", data, offset)[0]


def f32(value: float) -> float:
    try:
        packed = struct.pack("<f", value)
    except OverflowError as exc:
        raise ValueError(f"数值无法保存为 32 位 float：{value!r}") from exc
    result = struct.unpack("<f", packed)[0]
    if not math.isfinite(result):
        raise ValueError(f"数值转换为 32 位 float 后不是有限值：{value!r}")
    return result


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def verify_build(data: bytes) -> list[dict[str, int]]:
    if len(data) != EXPECTED_FILE_SIZE:
        raise ValueError(
            f"文件大小不匹配：{len(data)}，期望 {EXPECTED_FILE_SIZE}。"
        )

    results: list[dict[str, int]] = []
    for site in PATCH_SITES:
        instruction_offset = va_to_file_offset(data, site.instruction_va)
        pool_offset = va_to_file_offset(data, site.dedicated_constant_va)
        instruction = data[
            instruction_offset : instruction_offset + INSTRUCTION_SIZE
        ]
        if len(instruction) != INSTRUCTION_SIZE:
            raise ValueError(f"{site.label} 指令读取不完整。")
        if instruction[:4] != site.instruction_prefix:
            raise ValueError(
                f"{site.label} 指令签名不匹配；拒绝修改未知游戏版本。"
            )
        target = rip_target(site.instruction_va, instruction)
        allowed_targets = {
            site.original_constant_va,
            site.dedicated_constant_va,
        }
        if target not in allowed_targets:
            raise ValueError(
                f"{site.label} 已被其他补丁重定向到 0x{target:X}；拒绝覆盖。"
            )
        results.append(
            {
                "instruction_offset": instruction_offset,
                "pool_offset": pool_offset,
                "target": target,
            }
        )

    first_offset = results[0]["instruction_offset"]
    second_offset = results[1]["instruction_offset"]
    between = data[first_offset + INSTRUCTION_SIZE : second_offset]
    after = data[
        second_offset + INSTRUCTION_SIZE :
        second_offset + INSTRUCTION_SIZE + len(EXPECTED_AFTER_SITES)
    ]
    if between != EXPECTED_BETWEEN_SITES or after != EXPECTED_AFTER_SITES:
        raise ValueError("加速度公式周边指令不匹配；拒绝修改未知游戏版本。")

    if results[1]["pool_offset"] != results[0]["pool_offset"] + 4:
        raise ValueError("专用常量区映射异常。")
    return results


def state_name(results: list[dict[str, int]]) -> str:
    original = all(
        result["target"] == site.original_constant_va
        for site, result in zip(PATCH_SITES, results)
    )
    patched = all(
        result["target"] == site.dedicated_constant_va
        for site, result in zip(PATCH_SITES, results)
    )
    if original:
        return "original"
    if patched:
        return "patched"
    return "partial"


def parse_config(config_path: Path) -> dict[str, float]:
    try:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise FileNotFoundError(f"找不到配置文件：{config_path}") from None
    if not isinstance(raw, dict):
        raise ValueError("配置文件根节点必须是 JSON 对象。")

    values: dict[str, float] = {}
    for site in PATCH_SITES:
        if site.key not in raw:
            raise ValueError(f"配置缺少 {site.key}。")
        value = raw[site.key]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{site.key} 必须是数字。")
        number = float(value)
        if not math.isfinite(number):
            raise ValueError(f"{site.key} 必须是有限数字。")
        if site.key == "effective_power_multiplier":
            if not 0.0 <= number <= 1_000_000.0:
                raise ValueError(
                    "effective_power_multiplier 必须在 0 到 1000000 之间。"
                )
        else:
            if not 0.0 < number <= 1_000_000.0:
                raise ValueError(
                    "minimum_power_per_ton 必须大于 0，且不超过 1000000。"
                )
        values[site.key] = f32(number)
    return values


def describe(data: bytes) -> None:
    results = verify_build(data)
    state = state_name(results)
    state_text = {
        "original": "原版读取点",
        "patched": "已启用专用加速度常量",
        "partial": "部分重定向（可重新应用补丁修复）",
    }[state]
    print(f"状态：{state_text}")
    for site, result in zip(PATCH_SITES, results):
        target = result["target"]
        current_offset = va_to_file_offset(data, target)
        current_value = read_f32(data, current_offset)
        dedicated_value = read_f32(data, result["pool_offset"])
        source = "专用常量" if target == site.dedicated_constant_va else "原版共享常量"
        print(f"\n{site.label} ({site.key})")
        print(f"  指令 VA：0x{site.instruction_va:X}")
        print(f"  当前来源：{source} 0x{target:X}")
        print(f"  当前生效值：{current_value:.9g}")
        print(f"  专用槽位：0x{site.dedicated_constant_va:X}")
        print(f"  专用槽位当前值：{dedicated_value:.9g}")
    print("\n核心公式：")
    print("  usable_power = max(M * minimum_power_per_ton, P * effective_power_multiplier)")
    print("  T100 = 27.700001 / sqrt(usable_power / (5 * M))")
    print(f"\nEXE SHA256：{sha256(data)}")


def patch(exe_path: Path, config_path: Path, dry_run: bool) -> None:
    before = exe_path.read_bytes()
    results = verify_build(before)
    current_state = state_name(results)
    values = parse_config(config_path)
    after = bytearray(before)

    allowed: set[int] = set()
    for site, result in zip(PATCH_SITES, results):
        struct.pack_into(
            "<i",
            after,
            result["instruction_offset"] + 4,
            displacement_to(site, site.dedicated_constant_va),
        )
        struct.pack_into(
            "<f",
            after,
            result["pool_offset"],
            values[site.key],
        )
        allowed.update(
            range(result["instruction_offset"] + 4, result["instruction_offset"] + 8)
        )
        allowed.update(range(result["pool_offset"], result["pool_offset"] + 4))

    after_results = verify_build(after)
    if state_name(after_results) != "patched":
        raise AssertionError("内部审计失败：读取点没有全部重定向到专用常量。")

    changed = {
        index
        for index, (old, new) in enumerate(zip(before, after))
        if old != new
    }
    unexpected = changed - allowed
    if unexpected:
        raise AssertionError(
            f"内部审计失败，出现意外修改：{sorted(unexpected)[:8]}"
        )

    print("准备应用的配置：")
    for site in PATCH_SITES:
        print(f"  {site.key} = {values[site.key]:.9g}")
    print(f"本次实际改变字节数：{len(changed)}")
    print(f"修改前 SHA256：{sha256(before)}")
    print(f"修改后 SHA256：{sha256(after)}")
    if dry_run:
        print("DRY-RUN：已完成签名、寻址和修改范围审计，未写入文件。")
        return

    backup_path = exe_path.with_name(exe_path.name + BACKUP_SUFFIX)
    if not backup_path.exists():
        if current_state != "original":
            raise ValueError(
                "当前 EXE 已经包含本补丁或处于部分重定向状态，但找不到原始备份。"
                "为避免把已修改文件误当成备份，已停止。"
            )
        shutil.copy2(exe_path, backup_path)
        print(f"已创建备份：{backup_path}")
    else:
        backup_results = verify_build(backup_path.read_bytes())
        if state_name(backup_results) != "original":
            raise ValueError(
                f"现有备份不是未安装本补丁的状态：{backup_path}。"
                "为避免覆盖正确备份，已停止。"
            )
        print(f"保留现有备份：{backup_path}")

    temporary = exe_path.with_name(exe_path.name + ".vehicle-acceleration.tmp")
    temporary.write_bytes(after)
    temporary.replace(exe_path)
    print(f"已修改：{exe_path}")


def restore(exe_path: Path) -> None:
    backup_path = exe_path.with_name(exe_path.name + BACKUP_SUFFIX)
    if not backup_path.exists():
        raise FileNotFoundError(f"找不到备份：{backup_path}")
    backup = backup_path.read_bytes()
    results = verify_build(backup)
    if state_name(results) != "original":
        raise ValueError("备份本身已包含本补丁，拒绝用它执行恢复。")
    shutil.copy2(backup_path, exe_path)
    print(f"已从备份恢复：{exe_path}")
    print(f"SHA256：{sha256(backup)}")


def main() -> None:
    script_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description=(
            "修改当前目标构建 SOVIET64.exe 的道路车辆有效功率倍率和每吨保底功率系数。"
        )
    )
    parser.add_argument(
        "--exe",
        type=Path,
        default=script_dir / EXE_NAME,
        help="SOVIET64.exe 路径（默认与脚本同目录）",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=script_dir / CONFIG_NAME,
        help=f"JSON 配置路径（默认 {CONFIG_NAME}）",
    )
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--status", action="store_true", help="只检查当前状态")
    action.add_argument("--dry-run", action="store_true", help="演算和审计，但不写入")
    action.add_argument("--apply", action="store_true", help="创建备份并应用补丁")
    action.add_argument("--restore", action="store_true", help="从本补丁备份恢复")
    args = parser.parse_args()

    if args.restore:
        restore(args.exe)
    elif args.status:
        describe(args.exe.read_bytes())
    else:
        patch(args.exe, args.config, dry_run=args.dry_run)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, AssertionError, struct.error) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        raise SystemExit(1) from None
