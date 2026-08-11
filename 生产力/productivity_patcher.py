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
    f32,
    read_json_object,
    run_patcher,
    sha256,
)


PATCH_ID = "productivity"
PATCH_NAME = "公民生产力公式"
CONFIG_NAME = "productivity_config.json"
FUNCTION_VA = 0x140824290
FUNCTION_SIZE = 0x113
ORIGINAL_FUNCTION_SHA256 = (
    "4B02EE4496849AEA7F4C7BB53C6D79A527BFA08B8D1088EDAEC9DC7A567D9192"
)

# 位置无关替换函数；所有 RIP 操作数都指向同一函数内 0xA0..0xC0 的参数表。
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


def owned_ranges(image: PEImage) -> tuple[OwnedRange, ...]:
    return (
        OwnedRange(
            "生产力函数",
            image.va_to_offset(FUNCTION_VA, FUNCTION_SIZE),
            FUNCTION_SIZE,
        ),
    )


def read_parameters(function: bytes) -> dict[str, float]:
    return {
        name: struct.unpack_from("<f", function, offset)[0]
        for name, offset in PARAMETER_OFFSETS.items()
    }


def validate_parameters(parameters: dict[str, float]) -> None:
    for name, value in parameters.items():
        if not math.isfinite(value):
            raise ConfigError(f"{name} 必须是有限数字。")
        if name == "minimum_productivity":
            if not 0.0 <= value <= 1_000_000_000.0:
                raise ConfigError(
                    "minimum_productivity 必须在 0 到 1,000,000,000 之间。"
                )
        elif not -100.0 <= value <= 100.0:
            raise ConfigError(f"{name} 必须在 -100 到 100 之间。")


def identify(function: bytes) -> tuple[str, dict[str, float] | None]:
    if len(function) != FUNCTION_SIZE:
        raise VerificationError("生产力函数读取不完整。")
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
        parameters = read_parameters(function)
        try:
            validate_parameters(parameters)
        except ConfigError as exc:
            raise VerificationError(f"已安装生产力补丁的参数无效：{exc}") from exc
        return "patched", parameters
    return "unknown", None


def verify(image: PEImage) -> tuple[str, dict[str, float] | None, bytes]:
    function = image.read(FUNCTION_VA, FUNCTION_SIZE)
    state, parameters = identify(function)
    if state == "unknown":
        raise VerificationError(
            "生产力函数既不是当前原版，也不是本脚本生成的补丁。"
        )
    return state, parameters, function


def load_parameters(config_path: Path) -> dict[str, float]:
    config = read_json_object(config_path)
    parameters: dict[str, float] = {}
    for name in PARAMETER_OFFSETS:
        if name not in config:
            raise ConfigError(f"配置缺少 {name}。")
        value = config[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ConfigError(f"{name} 必须是数字。")
        parameters[name] = f32(float(value), name)
    validate_parameters(parameters)
    return parameters


def build_region(parameters: dict[str, float]) -> bytes:
    region = bytearray(PATCH_TEMPLATE)
    for name, offset in PARAMETER_OFFSETS.items():
        struct.pack_into("<f", region, offset, parameters[name])
    region.extend(b"\xCC" * (FUNCTION_SIZE - len(region)))
    if len(region) != FUNCTION_SIZE:
        raise VerificationError("内部错误：生产力替换函数长度错误。")
    state, decoded = identify(bytes(region))
    if state != "patched" or decoded is None:
        raise VerificationError("内部错误：生产力替换函数自检失败。")
    return bytes(region)


def formula_lines(parameters: dict[str, float]) -> tuple[str, str]:
    normal = (
        "普通公式：P=max({minimum_productivity:g}, "
        "(H*{happiness_weight:g}+S*{satiety_weight:g}+V*{health_weight:g}"
        "+({base_offset:g}))*({loyalty_base:g}+L*{loyalty_weight:g}))"
    ).format(**parameters)
    special = (
        "特殊 0x4C：P=max({minimum_productivity:g}, "
        "H*{special_happiness_weight:g}+{special_base:g})"
    ).format(**parameters)
    return normal, special


def status_builder(image: PEImage, config_path: Path) -> PatchStatus:
    state, parameters, function = verify(image)
    effective = DEFAULT_PARAMETERS if parameters is None else parameters
    label = "原版生产力函数" if state == "original" else "已应用生产力公式补丁"
    lines = [
        f"函数：0x{FUNCTION_VA:X}，大小 0x{FUNCTION_SIZE:X}",
        f"函数 SHA256：{sha256(function)}",
    ]
    lines.extend(f"{name} = {effective[name]:.9g}" for name in PARAMETER_OFFSETS)
    lines.extend(formula_lines(effective))
    try:
        configured = load_parameters(config_path)
        lines.append(
            f"配置目标 minimum_productivity：{configured['minimum_productivity']:.9g}"
        )
    except ConfigError as exc:
        lines.append(f"配置状态：不可用（{exc}）")
    return PatchStatus(state, label, tuple(lines))


def plan_builder(image: PEImage, config_path: Path) -> PatchPlan:
    state, _, _ = verify(image)
    parameters = load_parameters(config_path)
    region = build_region(parameters)
    after = bytearray(image.data)
    offset = image.va_to_offset(FUNCTION_VA, FUNCTION_SIZE)
    after[offset : offset + FUNCTION_SIZE] = region
    after_state, decoded, _ = verify(PEImage(bytes(after)))
    if after_state != "patched" or decoded is None:
        raise VerificationError("内部错误：生产力补丁生成后无法识别。")
    summary = [f"{name}：{decoded[name]:.9g}" for name in PARAMETER_OFFSETS]
    summary.extend(formula_lines(decoded))
    return PatchPlan(
        after=bytes(after),
        owned_ranges=owned_ranges(image),
        source_state=state,
        summary=tuple(summary),
    )


def main() -> int:
    return run_patcher(
        patch_id=PATCH_ID,
        patch_name=PATCH_NAME,
        description="替换当前构建中的公民生产力函数并使用 JSON 参数表。",
        script_file=__file__,
        config_name=CONFIG_NAME,
        status_builder=status_builder,
        plan_builder=plan_builder,
        range_builder=owned_ranges,
    )


if __name__ == "__main__":
    raise SystemExit(main())
