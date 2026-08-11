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
BACKUP_SUFFIX = ".productivity.bak"

# Citizen productivity function in the 2026-06-10 build.
FUNCTION_VA = 0x1408240B0
FUNCTION_SIZE = 0x113
ORIGINAL_FUNCTION_SHA256 = (
    "A42CCC6CD9E49F7093174CBB8A412F99CFEAE1F59EA18BF979067DCEFDC9E114"
)

# The replacement is position-independent. Its RIP-relative operands point to
# the private float table at offsets 0xA0..0xC0 within the same function.
PATCH_TEMPLATE = bytes.fromhex(
    "488B42204885C0742F488B80180300004885C0742383B8600300004C751A"
    "F30F1082D8000000F30F59058E000000F30F58058A000000EB5C"
    "F30F1082D8000000F30F590558000000"
    "F30F108ADC000000F30F590D4C000000F30F58C1"
    "F30F108AE0000000F30F590D3C000000F30F58C1F30F580534000000"
    "F30F108AE4000000F30F590D2C000000F30F580D20000000F30F59C1"
    "F30F5F051C000000C30F1F00"
    "6666663F9A99993E0000803ECDCCACBE6666263F3333333F9A99993E"
    "CDCCCC3E9A99193F"
)
PATCH_CODE_PREFIX_SIZE = 0xA0

PARAMETER_OFFSETS = {
    "happiness_weight": 0xA0,
    "satiety_weight": 0xA4,
    "health_weight": 0xA8,
    "base_offset": 0xAC,
    "loyalty_base": 0xB0,
    "loyalty_weight": 0xB4,
    "minimum_productivity": 0xB8,
    "special_happiness_weight": 0xBC,
    "special_base": 0xC0,
}

DEFAULT_PARAMETERS = {
    "happiness_weight": 0.9,
    "satiety_weight": 0.3,
    "health_weight": 0.25,
    "base_offset": -0.3375,
    "loyalty_base": 0.65,
    "loyalty_weight": 0.7,
    "minimum_productivity": 0.3,
    "special_happiness_weight": 0.4,
    "special_base": 0.6,
}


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
        raise ValueError("EXE ImageBase 与目标版本不一致。")

    section_offset = optional_header_offset + optional_header_size
    for index in range(number_of_sections):
        base = section_offset + index * 40
        virtual_address = read_u32(data, base + 12)
        raw_size = read_u32(data, base + 16)
        raw_pointer = read_u32(data, base + 20)
        if virtual_address <= rva < virtual_address + raw_size:
            return raw_pointer + (rva - virtual_address)
    raise ValueError(f"RVA 0x{rva:X} 不在任何文件映射节中。")


def va_to_file_offset(data: bytes, va: int) -> int:
    return rva_to_file_offset(data, va - IMAGE_BASE)


def read_patch_parameters(function: bytes) -> dict[str, float]:
    return {
        name: struct.unpack_from("<f", function, offset)[0]
        for name, offset in PARAMETER_OFFSETS.items()
    }


def validate_parameters(parameters: dict[str, float]) -> None:
    for name, value in parameters.items():
        if not math.isfinite(value):
            raise ValueError(f"{name} 必须是有限数字。")
        lower, upper = (0.0, 1000000000.0) if name == "minimum_productivity" else (-100.0, 100.0)
        if not lower <= value <= upper:
            raise ValueError(f"{name} 必须在 {lower:g} 到 {upper:g} 之间。")


def identify_function(function: bytes) -> tuple[str, dict[str, float] | None]:
    if sha256(function) == ORIGINAL_FUNCTION_SHA256:
        return "original", None

    prefix_matches = (
        function[:PATCH_CODE_PREFIX_SIZE]
        == PATCH_TEMPLATE[:PATCH_CODE_PREFIX_SIZE]
    )
    tail_matches = function[len(PATCH_TEMPLATE) :] == b"\xCC" * (
        FUNCTION_SIZE - len(PATCH_TEMPLATE)
    )
    if prefix_matches and tail_matches:
        parameters = read_patch_parameters(function)
        validate_parameters(parameters)
        return "patched", parameters
    return "unknown", None


def verify_build(data: bytes) -> tuple[int, str, dict[str, float] | None]:
    if len(data) != EXPECTED_FILE_SIZE:
        raise ValueError(
            f"文件大小不匹配：{len(data)}，期望 {EXPECTED_FILE_SIZE}。"
        )

    function_offset = va_to_file_offset(data, FUNCTION_VA)
    function = data[function_offset : function_offset + FUNCTION_SIZE]
    if len(function) != FUNCTION_SIZE:
        raise ValueError("生产力函数超出文件边界。")

    state, parameters = identify_function(function)
    if state == "unknown":
        raise ValueError(
            "生产力函数既不是已知原版，也不是本脚本生成的补丁；"
            "拒绝覆盖未知游戏版本或其他补丁。"
        )
    return function_offset, state, parameters


def parse_config(config_path: Path) -> dict[str, float]:
    config = json.loads(config_path.read_text(encoding="utf-8-sig"))
    parameters: dict[str, float] = {}
    for name in PARAMETER_OFFSETS:
        if name not in config:
            raise ValueError(f"配置缺少 {name}。")
        value = config[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{name} 必须是数字。")
        parameters[name] = float(value)
    validate_parameters(parameters)
    return parameters


def build_patch_region(parameters: dict[str, float]) -> bytes:
    region = bytearray(PATCH_TEMPLATE)
    for name, offset in PARAMETER_OFFSETS.items():
        struct.pack_into("<f", region, offset, parameters[name])
    region.extend(b"\xCC" * (FUNCTION_SIZE - len(region)))
    if len(region) != FUNCTION_SIZE:
        raise AssertionError("内部错误：补丁区域大小不正确。")
    state, decoded = identify_function(region)
    if state != "patched" or decoded is None:
        raise AssertionError("内部错误：生成的补丁未通过自检。")
    return bytes(region)


def default_exe_path(script_dir: Path) -> Path:
    same_directory = script_dir / EXE_NAME
    parent_directory = script_dir.parent / EXE_NAME
    if same_directory.exists() or not parent_directory.exists():
        return same_directory
    return parent_directory


def print_formula(parameters: dict[str, float]) -> None:
    print("普通工作场所公式：")
    print(
        "  P = max({minimum_productivity:g}, "
        "(H*{happiness_weight:g} + S*{satiety_weight:g} + "
        "V*{health_weight:g} + ({base_offset:g})) * "
        "({loyalty_base:g} + L*{loyalty_weight:g}))".format(**parameters)
    )
    print("特殊类型 0x4C 工作场所公式：")
    print(
        "  P = max({minimum_productivity:g}, "
        "H*{special_happiness_weight:g} + {special_base:g})".format(
            **parameters
        )
    )


def describe(data: bytes) -> None:
    function_offset, state, parameters = verify_build(data)
    print("状态：" + ("原版生产力函数" if state == "original" else "已应用生产力补丁"))
    print(f"函数 VA：0x{FUNCTION_VA:X}")
    print(f"函数文件偏移：0x{function_offset:X}")
    print(f"函数区域 SHA256：{sha256(data[function_offset:function_offset + FUNCTION_SIZE])}")
    print(f"EXE SHA256：{sha256(data)}")
    effective = DEFAULT_PARAMETERS if parameters is None else parameters
    print("参数：")
    for name in PARAMETER_OFFSETS:
        print(f"  {name} = {effective[name]:.9g}")
    print_formula(effective)


def patch(exe_path: Path, config_path: Path, dry_run: bool) -> None:
    before = exe_path.read_bytes()
    function_offset, state, _ = verify_build(before)
    parameters = parse_config(config_path)
    patch_region = build_patch_region(parameters)

    after = bytearray(before)
    after[function_offset : function_offset + FUNCTION_SIZE] = patch_region
    _, after_state, after_parameters = verify_build(after)
    if after_state != "patched" or after_parameters is None:
        raise AssertionError("内部错误：写入后的补丁状态不正确。")

    allowed = set(range(function_offset, function_offset + FUNCTION_SIZE))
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

    print("写入参数：")
    for name in PARAMETER_OFFSETS:
        print(f"  {name} = {after_parameters[name]:.9g}")
    print_formula(after_parameters)
    print(f"修改前状态：{state}")
    print(f"本次实际改变字节数：{len(changed)}")
    print(f"修改前 SHA256：{sha256(before)}")
    print(f"修改后 SHA256：{sha256(after)}")
    if dry_run:
        print("DRY-RUN：未写入文件。")
        return

    backup_path = exe_path.with_name(exe_path.name + BACKUP_SUFFIX)
    # if not backup_path.exists():
    #     if state != "original":
    #         raise RuntimeError(
    #             "当前 EXE 已有生产力补丁，但找不到原版生产力备份；"
    #             "为避免创建无效备份，已拒绝写入。"
    #         )
    #     shutil.copy2(exe_path, backup_path)
    #     print(f"已创建备份：{backup_path}")
    if not backup_path.exists():
        if state == "original":
            shutil.copy2(exe_path, backup_path)
            print(f"已创建原版备份：{backup_path}")
        else:
            print(
                "警告：当前 EXE 已有生产力补丁，但不存在原版备份。"
                "将直接更新补丁参数，本脚本将无法通过 --restore 恢复原版。"
            )
    else:
        backup = backup_path.read_bytes()
        _, backup_state, _ = verify_build(backup)
        if backup_state != "original":
            raise ValueError("现有生产力备份不是原版函数；拒绝覆盖或使用该备份。")
        print(f"保留现有备份：{backup_path}")

    temporary = exe_path.with_name(exe_path.name + ".productivity.tmp")
    temporary.write_bytes(after)
    temporary.replace(exe_path)
    print(f"已修改：{exe_path}")


def restore(exe_path: Path) -> None:
    backup_path = exe_path.with_name(exe_path.name + BACKUP_SUFFIX)
    if not backup_path.exists():
        raise FileNotFoundError(f"找不到备份：{backup_path}")
    backup = backup_path.read_bytes()
    _, backup_state, _ = verify_build(backup)
    if backup_state != "original":
        raise ValueError("备份中的生产力函数不是已知原版；拒绝恢复。")
    shutil.copy2(backup_path, exe_path)
    print(f"已从备份恢复：{exe_path}")
    print(f"SHA256：{sha256(backup)}")


def main() -> None:
    script_dir = Path(__file__).resolve().parent
    # 回退两个文件夹
    script_dir = script_dir.parent.parent
    parser = argparse.ArgumentParser(
        description="修改 2026-06-10 版 SOVIET64.exe 的公民生产力公式参数。"
    )
    parser.add_argument(
        "--exe",
        type=Path,
        default=default_exe_path(script_dir),
        help="SOVIET64.exe 路径",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=script_dir / "productivity_config.json",
        help="JSON 配置路径",
    )
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--status", action="store_true", help="只检查当前状态")
    action.add_argument("--dry-run", action="store_true", help="演算和审计，但不写入")
    action.add_argument("--apply", action="store_true", help="备份后应用补丁")
    action.add_argument("--restore", action="store_true", help="从生产力备份恢复")
    args = parser.parse_args()

    if args.restore:
        restore(args.exe)
    elif args.status:
        describe(args.exe.read_bytes())
    else:
        patch(args.exe, args.config, dry_run=args.dry_run)


if __name__ == "__main__":
    main()
