"""旧路径兼容入口；实际道路油耗补丁已迁移到“道路耗油量”目录。"""

from __future__ import annotations

import runpy
import sys
from pathlib import Path


TARGET = Path(__file__).resolve().parent.parent / "道路耗油量" / "road_fuel_patcher.py"

if __name__ == "__main__":
    print(
        "提示：道路油耗补丁已迁移到“脚本\\道路耗油量”；"
        "当前旧路径仍会转发执行。",
        file=sys.stderr,
    )
    runpy.run_path(str(TARGET), run_name="__main__")
