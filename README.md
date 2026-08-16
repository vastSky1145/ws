# Soviet Republic EXE 补丁脚本

适用游戏构建：Steam `buildid 23935965`。检查日期：2026-08-12。

## 目录约定

有效补丁脚本位于：

```text
SovietRepublic\脚本\功能目录\patcher.py
```

默认目标位于脚本的爷爷目录：

```text
SovietRepublic\SOVIET64.exe
```

路径根据 `__file__` 解析，不依赖当前工作目录。需要操作 EXE 副本时，可显式传入 `--exe`。

## 统一命令

每个有效补丁都支持：

```text
python patcher.py status
python patcher.py dry-run
python patcher.py apply
python patcher.py restore
```

- `status`：只读检查构建、签名和补丁状态。
- `dry-run`：读取配置并生成完整修改结果，但不写 EXE、备份或状态文件。
- `apply`：验证后创建共享完整备份，保存本补丁的局部恢复状态，再原子写入。
- `restore`：只恢复当前补丁拥有的字节，不覆盖其他补丁。

通用选项：

```text
--exe PATH
--config PATH
--verbose
```

旧命令仍作为兼容别名：`inspect` 等价于 `status`，`patch` 等价于 `apply`；旧式 `--status`、`--dry-run`、`--apply`、`--restore` 也仍可使用。

## 有效补丁

| 目录 | 脚本 | 配置 |
|---|---|---|
| 农业产量 | `farm_patcher.py` | `farm_config.json` |
| 卸货 | `customs_unloading_speed_patcher.py` | `customs_unloading_speed_config.json` |
| 海关装卸 | `customhouse_clearance_factor_patcher.py` | `customhouse_clearance_factor_config.json` |
| 步行距离 | `walking_limit_patcher.py` | `walking_limit_config.json` |
| 生产力 | `productivity_patcher.py` | `productivity_config.json` |
| 车辆加速度 | `vehicle_acceleration_patcher.py` | `vehicle_acceleration_config.json` |
| 道路耗油量 | `road_fuel_patcher.py` | `road_fuel_config.json` |
| 道路限速 | `road_speed_patcher.py` | `road_speed_config.json` |
| 广播电视 | `broadcast_tv_stability_patcher.py` | `broadcast_tv_stability_config.json` |

道路油耗的旧路径 `生产力\road_fuel_patcher.py` 仅作为转发兼容入口保留。

## 安全文件

首次应用任意统一补丁时，会在目标 EXE 旁创建：

```text
SOVIET64.exe.script-suite.bak
```

每个已安装补丁另有独立状态：

```text
SOVIET64.exe.<patch-id>.state.json
```

恢复时必须验证当前拥有范围仍与状态记录一致；检测到外部篡改会拒绝写入。

## 退出码

- `0`：成功。
- `2`：命令或配置错误。
- `3`：构建、签名或补丁状态不受支持。
- `4`：游戏仍在运行或补丁锁冲突。
- `5`：局部恢复状态缺失、损坏或不一致。
- `10`：文件读写或内部错误。

## 排除目录

以下三个失败实验没有纳入公共入口，也没有修改：

- `全局卸货-失败`
- `海关卸货-失败`
- `海关卸货2-失败`
