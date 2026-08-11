#!/usr/bin/env python3
"""
Farm Patcher — SOVIET64.exe 农田生长 + 收获速度修改
====================================================

策略:
  growth  — 直接修改 .rdata 常量 rate_0.019 (1引用, 仅影响农田)
  harvest — 蹦床钩子 mulss xmm10,xmm6 (共享常量 100+ 引用, 不可直接改)

用法:
  py farm_patcher.py inspect
  py farm_patcher.py patch
  py farm_patcher.py restore
"""
import json, struct, sys, shutil
from pathlib import Path

EXE = Path("SOVIET64.exe")
BACKUP = Path("SOVIET64.exe.farm.bak")
CONFIG_FILE = Path("farm_config.json")

IMAGE_BASE = 0x140000000
RDATA_VA = 0x14086C000
RDATA_RAW = 0x86A800
TEXT_VA = 0x140001000
TEXT_RAW = 0x400

# ============================================================
# 补丁入口定义
# ============================================================

PATCH_ENTRIES = {
    "growth": {
        "desc": "农田生长速度 (基于 rate_0.019 常量)",
        "type": "rdata_float",
        "va": 0x140909B80,
        "raw": 0x908380,
        "default": 10.0,
    },
    "harvest": {
        "desc": "农田收获速度 (蹦床: mulss xmm10,xmm6)",
        "type": "trampoline",
        "hook_rva": 0x16EA68,
        "trampoline_rva": 0x86B303,
        "return_rva": 0x16EA6D,
        "original_bytes": bytes([0xF3, 0x44, 0x0F, 0x59, 0xD6]),
        "default": 3.0,
    },
}

DEFAULT_CONFIG = {
    "growth_multiplier": 10.0,
    "harvest_multiplier": 3.0,
    "description": "农田生长/收获速度倍率。1.0 = 原始值。",
}


# ============================================================
# 工具函数
# ============================================================

def rva2raw(rva):
    return TEXT_RAW + (rva - (TEXT_VA - IMAGE_BASE))

def write_jmp_rel32(buf, offset, target_va, source_va):
    disp = target_va - (source_va + 5)
    buf[offset] = 0xE9
    buf[offset + 1:offset + 5] = struct.pack("<i", disp)

def read_config():
    if not CONFIG_FILE.exists():
        CONFIG_FILE.write_text(json.dumps(DEFAULT_CONFIG, indent=2, ensure_ascii=False), encoding="utf-8")
    return json.loads(CONFIG_FILE.read_text(encoding="utf-8"))

def read_val_raw(path, raw_off):
    with open(path, "rb") as f:
        f.seek(raw_off)
        return struct.unpack("<f", f.read(4))[0]


# ============================================================
# 生长: .rdata 常量直接修改
# ============================================================

def growth_get_status(data):
    entry = PATCH_ENTRIES["growth"]
    raw = entry["raw"]
    if raw + 4 > len(data):
        return "unknown"
    cur = struct.unpack("<f", data[raw:raw + 4])[0]
    if not BACKUP.exists():
        return "vanilla"
    base = read_val_raw(BACKUP, raw)
    return "patched" if abs(cur - base) > 0.000001 else "vanilla"

def growth_inspect(cfg):
    entry = PATCH_ENTRIES["growth"]
    mult = cfg.get("growth_multiplier", entry["default"])
    cur_val = read_val_raw(EXE, entry["raw"])
    status = "vanilla"
    base_str = ""
    if BACKUP.exists():
        base_val = read_val_raw(BACKUP, entry["raw"])
        status = "patched" if abs(cur_val - base_val) > 0.000001 else "vanilla"
        base_str = f"  vanilla={base_val:.8f}"
    print(f"  growth  : VA=0x{entry['va']:09X}  rate={cur_val:.8f}  [{status}]  目标={mult}x{base_str}")

def growth_patch(cfg, data):
    entry = PATCH_ENTRIES["growth"]
    mult = cfg.get("growth_multiplier", entry["default"])
    if mult <= 0:
        raise ValueError("growth_multiplier must be > 0")
    base_val = read_val_raw(BACKUP, entry["raw"]) if BACKUP.exists() else struct.unpack("<f", data[entry["raw"]:entry["raw"] + 4])[0]
    new_val = base_val * mult
    data[entry["raw"]:entry["raw"] + 4] = struct.pack("<f", new_val)
    print(f"  [GROWTH]  {base_val:.8f} -> {new_val:.8f}  (x{mult})")

def growth_force_vanilla(data):
    """Unconditionally write the base value (or 0.019 if no backup)."""
    entry = PATCH_ENTRIES["growth"]
    base = 0.019
    if BACKUP.exists():
        base = read_val_raw(BACKUP, entry["raw"])
    data[entry["raw"]:entry["raw"] + 4] = struct.pack("<f", base)


# ============================================================
# 收获: 蹦床 (trampoline)
# ============================================================

def harvest_get_status(data):
    entry = PATCH_ENTRIES["harvest"]
    hook_raw = rva2raw(entry["hook_rva"])
    tramp_raw = rva2raw(entry["trampoline_rva"])
    if hook_raw + 5 > len(data) or tramp_raw + 5 > len(data):
        return "unknown"
    is_hooked = data[hook_raw] == 0xE9
    tramp_zero = all(b == 0 for b in data[tramp_raw:tramp_raw + 5])
    if is_hooked and not tramp_zero:
        return "patched"
    if is_hooked and tramp_zero:
        return "partial"
    return "vanilla"

def harvest_build_trampoline(rate):
    tramp = bytearray(23)
    entry = PATCH_ENTRIES["harvest"]
    tramp_va = IMAGE_BASE + entry["trampoline_rva"]
    tramp[0:5] = entry["original_bytes"]
    tramp[5:14] = bytes([0xF3, 0x44, 0x0F, 0x59, 0x1D, 0x05, 0x00, 0x00, 0x00])
    write_jmp_rel32(tramp, 14, IMAGE_BASE + entry["return_rva"], tramp_va + 14)
    tramp[19:23] = struct.pack("<f", float(rate))
    return bytes(tramp)

def harvest_inspect(cfg):
    entry = PATCH_ENTRIES["harvest"]
    mult = cfg.get("harvest_multiplier", entry["default"])
    data = bytearray(EXE.read_bytes())
    status = harvest_get_status(data)
    print(f"  harvest : hook@0x{entry['hook_rva']:06X} -> tramp@0x{entry['trampoline_rva']:06X}  [{status}]  目标={mult}x")
    if status == "patched":
        tramp_raw = rva2raw(entry["trampoline_rva"])
        rate = struct.unpack("<f", data[tramp_raw + 19:tramp_raw + 23])[0]
        print(f"            current rate={rate:.6f}")

def harvest_patch(cfg, data):
    entry = PATCH_ENTRIES["harvest"]
    mult = cfg.get("harvest_multiplier", entry["default"])
    if mult <= 0:
        raise ValueError("harvest_multiplier must be > 0")
    trampoline = harvest_build_trampoline(float(mult))
    tramp_raw = rva2raw(entry["trampoline_rva"])
    data[tramp_raw:tramp_raw + len(trampoline)] = trampoline
    hook_raw = rva2raw(entry["hook_rva"])
    write_jmp_rel32(data, hook_raw, IMAGE_BASE + entry["trampoline_rva"], IMAGE_BASE + entry["hook_rva"])
    print(f"  [HARVEST] hook@0x{entry['hook_rva']:06X} -> tramp@0x{entry['trampoline_rva']:06X}  (x{mult})")

def harvest_force_vanilla(data):
    entry = PATCH_ENTRIES["harvest"]
    hook_raw = rva2raw(entry["hook_rva"])
    data[hook_raw:hook_raw + 5] = entry["original_bytes"]
    tramp_raw = rva2raw(entry["trampoline_rva"])
    data[tramp_raw:tramp_raw + 23] = bytes(23)


# ============================================================
# 命令
# ============================================================

def cmd_inspect():
    cfg = read_config()
    if not EXE.exists():
        print(f"[ERROR] {EXE} not found"); return 1
    print(f"=== Farm Patcher 状态 ===")
    growth_inspect(cfg)
    harvest_inspect(cfg)
    if BACKUP.exists():
        print(f"  backup : {BACKUP} ({BACKUP.stat().st_size} bytes)")

def cmd_patch():
    cfg = read_config()
    if not EXE.exists():
        print(f"[ERROR] {EXE} not found"); return 1

    data = bytearray(EXE.read_bytes())

    if not BACKUP.exists():
        shutil.copy2(EXE, BACKUP)
        print(f"[BACKUP] {BACKUP}")

    growth_patch(cfg, data)
    harvest_patch(cfg, data)

    EXE.write_bytes(bytes(data))
    print(f"[DONE] 补丁已写入 {EXE}")

def cmd_restore():
    if not BACKUP.exists():
        print("[ERROR] No backup found"); return 1
    shutil.copy2(BACKUP, EXE)
    print(f"[RESTORE] Restored from {BACKUP}")

def main():
    if len(sys.argv) < 2:
        print("Usage: py farm_patcher.py <inspect|patch|restore>")
        return 1
    if not EXE.exists():
        print(f"[ERROR] {EXE} not found. Run from game directory.")
        return 1
    cmd = sys.argv[1].lower()
    if cmd == "inspect":
        return cmd_inspect()
    elif cmd == "patch":
        return cmd_patch()
    elif cmd == "restore":
        return cmd_restore()
    else:
        print(f"[ERROR] Unknown: {cmd}"); return 1

if __name__ == "__main__":
    sys.exit(main())
