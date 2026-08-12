#!/usr/bin/env python3
"""《工人与资源：苏维埃共和国》广播/电视节目效果计算器。

公式来自 Steam build 23935965 的 SOVIET64.exe 静态逆向，并模拟本目录
“广播电视稳定性补丁”的有界 float32 行为。
本工具只计算，不读取或修改游戏文件。
"""

from __future__ import annotations

import argparse
import math
import struct
from dataclasses import dataclass


@dataclass(frozen=True)
class ProgramSliders:
    alcohol: float = 50.0
    sports: float = 50.0
    culture: float = 100.0
    education: float = 0.0
    propaganda: float = 0.0
    anti_religion: float = 0.0


def _percent(value: float, name: str) -> float:
    if not 0.0 <= value <= 100.0:
        raise ValueError(f"{name} 必须在 0 到 100 之间，实际为 {value}")
    return value / 100.0


def _f32(value: float) -> float:
    """按 SSE 单精度结果舍入；过大有限值模拟为有符号无穷。"""
    try:
        return struct.unpack("<f", struct.pack("<f", float(value)))[0]
    except OverflowError:
        return math.copysign(math.inf, value)


def audience_rating(
    kind: str,
    staff_effective: float,
    hosts_effective: float,
    staff_capacity: float,
    host_capacity: int | None = None,
    absolute_max_host_rounds: int = 256,
) -> float:
    """返回稳定性补丁下的听众/观众率（严格限制在 0..100）。"""
    if staff_capacity <= 0:
        raise ValueError("普通员工容量必须大于 0")
    if host_capacity is None:
        host_capacity = {"radio": 50, "tv": 70}[kind]
    if host_capacity <= 0:
        raise ValueError("主持人容量必须大于 0")
    if absolute_max_host_rounds <= 0:
        raise ValueError("绝对主持人轮数上限必须大于 0")
    if math.isnan(staff_effective) or math.isnan(hosts_effective):
        return 0.0
    if staff_effective <= 0 or hosts_effective <= 0:
        return 0.0

    subtype_factor = _f32({"radio": 0.8, "tv": 1.25}[kind])
    scaled_staff = _f32(_f32(staff_effective) * subtype_factor)
    per_round = _f32(scaled_staff / _f32(staff_capacity))
    per_round = _f32(per_round * _f32(3.7))
    per_round = _f32(per_round / _f32(100.0))

    if math.isnan(per_round) or per_round <= 0:
        return 0.0
    if math.isinf(per_round) or per_round >= 1.0:
        return 100.0

    bounded_hosts = min(
        hosts_effective,
        float(host_capacity),
        float(absolute_max_host_rounds),
    )
    rounds = math.ceil(bounded_hosts)
    rating = _f32(0.0)
    for _ in range(rounds):
        remaining = _f32(_f32(100.0) - rating)
        step = _f32(remaining * per_round)
        rating = _f32(rating + step)
    return min(max(float(rating), 0.0), 100.0)


def _host_loyalty_correction(host_loyalty: float) -> float:
    loyalty = _percent(host_loyalty, "主持人平均忠诚度")
    if loyalty < 0.5:
        return -0.10 * (1.0 - 2.0 * loyalty)
    if loyalty > 0.5:
        return 0.05 * (2.0 * loyalty - 1.0)
    return 0.0


def channel_effects(
    rating_percent: float,
    sliders: ProgramSliders,
    host_loyalty: float,
) -> dict[str, float]:
    """返回台站的七项最终频道系数；数值 0.01 对应界面基准 1%。"""
    q = rating_percent / 100.0

    # 酒精、体育在 UI 的 50% 是中性点；内部范围为 -1..+1。
    alcohol = 2.0 * _percent(sliders.alcohol, "偏好酒精") - 1.0
    sports = 2.0 * _percent(sliders.sports, "热衷体育") - 1.0
    culture = _percent(sliders.culture, "文化享受")
    education = _percent(sliders.education, "教育强度")
    propaganda = _percent(sliders.propaganda, "苏维埃宣传")

    # UI 的“反宗教宣传”0..100% 在内部存为 0..-1。
    anti_religion = -_percent(sliders.anti_religion, "反宗教宣传")

    base = {
        "幸福感": (
            0.012 * alcohol
            + 0.018 * sports
            + 0.050 * culture
            + 0.020 * education
        )
        * (1.0 - propaganda),
        "酒精成瘾": 0.030 * alcohol,
        "体育热情": 0.072 * sports,
        "文化享受": 0.070 * culture
        - 0.032 * propaganda
        - 0.025 * abs(anti_religion),
        "教育": 0.050 * education,
        "政府忠诚度": 0.075 * propaganda
        - 0.025 * culture
        + _host_loyalty_correction(host_loyalty),
        "宗教同情": 0.100 * anti_religion - 0.035 * alcohol,
    }
    return {name: q * value for name, value in base.items()}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="计算广播/电视听众率与七项节目频道效果。"
    )
    parser.add_argument("--kind", choices=("radio", "tv"), default="radio")
    parser.add_argument("--staff-effective", type=float, default=90.0)
    parser.add_argument("--hosts-effective", type=float, default=45.0)
    parser.add_argument("--staff-capacity", type=float, default=100.0)
    parser.add_argument(
        "--host-capacity",
        type=int,
        help="主持人/演员容量；默认广播 50、电视 70",
    )
    parser.add_argument("--max-host-rounds", type=int, default=256)
    parser.add_argument("--host-loyalty", type=float, default=50.0)
    parser.add_argument("--alcohol", type=float, default=50.0)
    parser.add_argument("--sports", type=float, default=50.0)
    parser.add_argument("--culture", type=float, default=100.0)
    parser.add_argument("--education", type=float, default=0.0)
    parser.add_argument("--propaganda", type=float, default=0.0)
    parser.add_argument("--anti-religion", type=float, default=0.0)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    sliders = ProgramSliders(
        alcohol=args.alcohol,
        sports=args.sports,
        culture=args.culture,
        education=args.education,
        propaganda=args.propaganda,
        anti_religion=args.anti_religion,
    )
    try:
        rating = audience_rating(
            args.kind,
            args.staff_effective,
            args.hosts_effective,
            args.staff_capacity,
            args.host_capacity,
            args.max_host_rounds,
        )
        effects = channel_effects(rating, sliders, args.host_loyalty)
    except ValueError as error:
        raise SystemExit(f"参数错误：{error}") from error

    kind_name = "广播" if args.kind == "radio" else "电视"
    print(f"类型：{kind_name}")
    print(f"听众/观众率：{rating:.6f}%")
    effective_host_capacity = args.host_capacity or (
        50 if args.kind == "radio" else 70
    )
    print(
        "主持人轮数上限："
        f"min({effective_host_capacity}, {args.max_host_rounds})"
    )
    print("最终频道效果（游戏界面百分比口径）：")
    for name, value in effects.items():
        print(f"  {name:<8} {value * 100:+.6f}%")
    print("\n注意：居民一次完整收听时，多数属性还会乘 0.3 和 (1-当前值)。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
