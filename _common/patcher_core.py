from __future__ import annotations

import argparse
import contextlib
import datetime as _datetime
import hashlib
import json
import math
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import traceback
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Sequence, cast


IMAGE_BASE = 0x140000000
EXE_NAME = "SOVIET64.exe"

# Steam build 23935965, inspected on 2026-08-11.
SUPPORTED_FILE_SIZE = 10_308_608
SUPPORTED_PE_TIMESTAMP = 0x6A3EB6AD
SUPPORTED_ORIGINAL_SHA256 = (
    "296644A9F207D609031FC2AE73FED2DCB34619A1D55A35D1C7B51965CE6841B8"
)
SUPPORTED_SECTIONS = {
    ".text": (0x1000, 0x400, 0x86AC00),
    ".rdata": (0x86C000, 0x86B000, 0x125E00),
    ".data": (0x992000, 0x990E00, 0x1600),
}

STATE_SCHEMA = 1
SHARED_BACKUP_SUFFIX = ".script-suite.bak"
LOCK_SUFFIX = ".patcher.lock"


class PatcherError(Exception):
    exit_code = 10


class ConfigError(PatcherError):
    exit_code = 2


class VerificationError(PatcherError):
    exit_code = 3


class BusyError(PatcherError):
    exit_code = 4


class StateError(PatcherError):
    exit_code = 5


class WriteError(PatcherError):
    exit_code = 10


@dataclass(frozen=True)
class PESection:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_pointer: int
    characteristics: int


class PEImage:
    def __init__(self, data: bytes):
        self.data = bytes(data)
        try:
            pe_offset = struct.unpack_from("<I", self.data, 0x3C)[0]
            if self.data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
                raise VerificationError("目标不是有效的 PE 文件。")
            machine = struct.unpack_from("<H", self.data, pe_offset + 4)[0]
            section_count = struct.unpack_from("<H", self.data, pe_offset + 6)[0]
            self.timestamp = struct.unpack_from("<I", self.data, pe_offset + 8)[0]
            optional_size = struct.unpack_from("<H", self.data, pe_offset + 20)[0]
            optional_offset = pe_offset + 24
            magic = struct.unpack_from("<H", self.data, optional_offset)[0]
            if machine != 0x8664 or magic != 0x20B:
                raise VerificationError("只支持目标游戏的 64 位 PE32+ EXE。")
            self.image_base = struct.unpack_from(
                "<Q", self.data, optional_offset + 24
            )[0]
            table_offset = optional_offset + optional_size
            sections: dict[str, PESection] = {}
            for index in range(section_count):
                base = table_offset + index * 40
                name = (
                    self.data[base : base + 8]
                    .split(b"\x00", 1)[0]
                    .decode("ascii", errors="strict")
                )
                virtual_size, virtual_address, raw_size, raw_pointer = (
                    struct.unpack_from("<IIII", self.data, base + 8)
                )
                characteristics = struct.unpack_from("<I", self.data, base + 36)[0]
                sections[name] = PESection(
                    name=name,
                    virtual_size=virtual_size,
                    virtual_address=virtual_address,
                    raw_size=raw_size,
                    raw_pointer=raw_pointer,
                    characteristics=characteristics,
                )
            self.sections = sections
        except (IndexError, UnicodeDecodeError, struct.error) as exc:
            raise VerificationError("PE 头不完整或已经损坏。") from exc

    def verify_supported_build(self) -> None:
        if len(self.data) != SUPPORTED_FILE_SIZE:
            raise VerificationError(
                f"文件大小不匹配：当前 {len(self.data):,} 字节，"
                f"受支持构建为 {SUPPORTED_FILE_SIZE:,} 字节。"
            )
        if self.image_base != IMAGE_BASE:
            raise VerificationError(
                f"ImageBase 不匹配：0x{self.image_base:X}。"
            )
        if self.timestamp != SUPPORTED_PE_TIMESTAMP:
            raise VerificationError(
                f"PE 时间戳不匹配：0x{self.timestamp:08X}；"
                "拒绝修改未经验证的游戏构建。"
            )
        for name, expected in SUPPORTED_SECTIONS.items():
            section = self.sections.get(name)
            if section is None:
                raise VerificationError(f"目标缺少必要 PE 节：{name}。")
            actual = (
                section.virtual_address,
                section.raw_pointer,
                section.raw_size,
            )
            if actual != expected:
                raise VerificationError(
                    f"{name} 节布局不匹配：当前 {actual!r}，期望 {expected!r}。"
                )

    def va_to_offset(self, va: int, size: int = 1) -> int:
        if size < 0:
            raise VerificationError("内部错误：读取长度不能为负数。")
        rva = va - self.image_base
        for section in self.sections.values():
            delta = rva - section.virtual_address
            if 0 <= delta and delta + size <= section.raw_size:
                offset = section.raw_pointer + delta
                if offset + size > len(self.data):
                    break
                return offset
        raise VerificationError(
            f"VA 0x{va:X} 的 {size} 字节不在文件映射节中。"
        )

    def read(self, va: int, size: int) -> bytes:
        offset = self.va_to_offset(va, size)
        return self.data[offset : offset + size]

    def f32(self, va: int) -> float:
        return struct.unpack("<f", self.read(va, 4))[0]


@dataclass(frozen=True)
class OwnedRange:
    label: str
    offset: int
    size: int


@dataclass(frozen=True)
class PatchStatus:
    state: str
    label: str
    lines: tuple[str, ...] = ()


@dataclass(frozen=True)
class PatchPlan:
    after: bytes
    owned_ranges: tuple[OwnedRange, ...]
    source_state: str
    summary: tuple[str, ...] = ()


@dataclass(frozen=True)
class CliOptions:
    action: str
    restore_dry_run: bool
    exe_path: Path
    config_path: Path
    verbose: bool


StatusBuilder = Callable[[PEImage, Path], PatchStatus]
PlanBuilder = Callable[[PEImage, Path], PatchPlan]
RangeBuilder = Callable[[PEImage], Sequence[OwnedRange]]
StateMigrator = Callable[
    [dict[str, object], PEImage, Sequence[OwnedRange]],
    dict[str, object] | None,
]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def utc_now() -> str:
    return _datetime.datetime.now(_datetime.timezone.utc).isoformat()


def f32(value: float, label: str = "数值", *, finite: bool = True) -> float:
    try:
        packed = struct.pack("<f", float(value))
    except (OverflowError, TypeError, ValueError) as exc:
        raise ConfigError(f"{label} 无法保存为 float32：{value!r}。") from exc
    result = struct.unpack("<f", packed)[0]
    if finite and not math.isfinite(result):
        raise ConfigError(f"{label} 转换为 float32 后不是有限值。")
    return result


def read_json_object(path: Path) -> dict[str, object]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError as exc:
        raise ConfigError(f"找不到配置文件：{path}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(
            f"配置 JSON 无法解析（第 {exc.lineno} 行，第 {exc.colno} 列）："
            f"{exc.msg}"
        ) from exc
    except OSError as exc:
        raise ConfigError(f"无法读取配置文件：{path}（{exc}）") from exc
    if not isinstance(raw, dict):
        raise ConfigError("配置文件根节点必须是 JSON 对象。")
    return raw


def config_number(
    config: dict[str, object],
    key: str,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
    minimum_inclusive: bool = True,
) -> float:
    if key not in config:
        raise ConfigError(f"配置缺少 {key}。")
    value = config[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{key} 必须是数字。")
    number = float(value)
    if not math.isfinite(number):
        raise ConfigError(f"{key} 必须是有限数字。")
    if minimum is not None:
        invalid = number < minimum if minimum_inclusive else number <= minimum
        if invalid:
            relation = "不小于" if minimum_inclusive else "大于"
            raise ConfigError(f"{key} 必须{relation} {minimum:g}。")
    if maximum is not None and number > maximum:
        raise ConfigError(f"{key} 不能超过 {maximum:g}。")
    return number


def assert_bytes(image: PEImage, va: int, expected: bytes, label: str) -> None:
    actual = image.read(va, len(expected))
    if actual != expected:
        raise VerificationError(
            f"{label}签名不匹配（0x{va:X}）："
            f"期望 {expected.hex(' ').upper()}，"
            f"实际 {actual.hex(' ').upper()}。"
        )


def rip_target(
    image: PEImage,
    instruction_va: int,
    instruction_size: int = 8,
    displacement_offset: int = 4,
) -> int:
    instruction = image.read(instruction_va, instruction_size)
    displacement = struct.unpack_from("<i", instruction, displacement_offset)[0]
    return instruction_va + instruction_size + displacement


def set_rip_target(
    buffer: bytearray,
    image: PEImage,
    instruction_va: int,
    target_va: int,
    instruction_size: int = 8,
    displacement_offset: int = 4,
) -> None:
    displacement = target_va - (instruction_va + instruction_size)
    if not -(1 << 31) <= displacement < (1 << 31):
        raise VerificationError(
            f"0x{target_va:X} 超出 0x{instruction_va:X} 的 RIP 相对寻址范围。"
        )
    offset = image.va_to_offset(
        instruction_va + displacement_offset, 4
    )
    struct.pack_into("<i", buffer, offset, displacement)


def put_bytes(buffer: bytearray, image: PEImage, va: int, value: bytes) -> None:
    offset = image.va_to_offset(va, len(value))
    buffer[offset : offset + len(value)] = value


def put_f32(buffer: bytearray, image: PEImage, va: int, value: float) -> None:
    put_bytes(buffer, image, va, struct.pack("<f", value))


def default_paths(script_file: str, config_name: str) -> tuple[Path, Path]:
    script_dir = Path(script_file).resolve().parent
    scripts_dir = script_dir.parent
    game_dir = scripts_dir.parent
    return game_dir / EXE_NAME, script_dir / config_name


def parse_cli(
    description: str,
    script_file: str,
    config_name: str,
    argv: Sequence[str] | None = None,
) -> CliOptions:
    default_exe, default_config = default_paths(script_file, config_name)
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(
        "command",
        nargs="?",
        choices=(
            "status",
            "dry-run",
            "dryrun",
            "apply",
            "restore",
            "inspect",
            "patch",
        ),
        help="status | dry-run | apply | restore",
    )
    parser.add_argument(
        "--exe",
        type=Path,
        default=default_exe,
        help=f"目标 EXE（默认：{default_exe}）",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=default_config,
        help=f"JSON 配置（默认：{default_config}）",
    )
    parser.add_argument(
        "--verbose", action="store_true", help="错误时显示完整 traceback"
    )
    legacy = parser.add_mutually_exclusive_group()
    legacy.add_argument("--status", action="store_true", help=argparse.SUPPRESS)
    legacy.add_argument("--apply", action="store_true", help=argparse.SUPPRESS)
    legacy.add_argument("--restore", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--dry-run", "--dryrun", dest="dry_run_flag", action="store_true",
        help=argparse.SUPPRESS,
    )
    args = parser.parse_args(argv)

    mapping = {
        "inspect": "status",
        "patch": "apply",
        "dryrun": "dry-run",
    }
    positional = mapping.get(args.command, args.command)
    flag_action = None
    for name in ("status", "apply", "restore"):
        if getattr(args, name):
            flag_action = name
            break
    if positional and flag_action and positional != flag_action:
        parser.error("命令位置参数与旧版操作选项互相冲突。")
    action = positional or flag_action
    restore_dry_run = False
    if args.dry_run_flag:
        if action in (None, "apply", "dry-run"):
            action = "dry-run"
        elif action == "restore":
            restore_dry_run = True
        else:
            parser.error("status 不能与 --dry-run 同时使用。")
    if action is None:
        parser.error("必须指定 status、dry-run、apply 或 restore。")

    return CliOptions(
        action=action,
        restore_dry_run=restore_dry_run,
        exe_path=args.exe.expanduser().resolve(),
        config_path=args.config.expanduser().resolve(),
        verbose=bool(args.verbose),
    )


def _validate_ranges(
    ranges: Sequence[OwnedRange], file_size: int
) -> tuple[OwnedRange, ...]:
    if not ranges:
        raise VerificationError("内部错误：补丁没有声明任何拥有范围。")
    ordered = tuple(sorted(ranges, key=lambda item: item.offset))
    previous_end = -1
    labels: set[str] = set()
    for item in ordered:
        if not item.label or item.label in labels:
            raise VerificationError("内部错误：拥有范围标签为空或重复。")
        labels.add(item.label)
        if item.offset < 0 or item.size <= 0 or item.offset + item.size > file_size:
            raise VerificationError(
                f"内部错误：拥有范围 {item.label} 超出文件边界。"
            )
        if item.offset < previous_end:
            raise VerificationError("内部错误：补丁拥有范围互相重叠。")
        previous_end = item.offset + item.size
    return ordered


def changed_offsets(before: bytes, after: bytes) -> set[int]:
    if len(before) != len(after):
        raise VerificationError("内部错误：补丁前后文件长度不同。")
    return {
        index
        for index, (old, new) in enumerate(zip(before, after))
        if old != new
    }


def audit_plan(
    before: bytes,
    after: bytes,
    ranges: Sequence[OwnedRange],
) -> int:
    ordered = _validate_ranges(ranges, len(before))
    allowed: set[int] = set()
    for item in ordered:
        allowed.update(range(item.offset, item.offset + item.size))
    changed = changed_offsets(before, after)
    unexpected = sorted(changed - allowed)
    if unexpected:
        preview = ", ".join(f"0x{offset:X}" for offset in unexpected[:12])
        raise VerificationError(f"内部审计发现越界修改：{preview}。")
    return len(changed)


def _state_path(exe_path: Path, patch_id: str) -> Path:
    return exe_path.with_name(f"{exe_path.name}.{patch_id}.state.json")


def _backup_path(exe_path: Path) -> Path:
    return exe_path.with_name(exe_path.name + SHARED_BACKUP_SUFFIX)


def _lock_path(exe_path: Path) -> Path:
    return exe_path.with_name(exe_path.name + LOCK_SUFFIX)


def _pid_running(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


class PatchLock:
    def __init__(self, path: Path):
        self.path = path
        self.token = uuid.uuid4().hex
        self.acquired = False

    def _try_remove_stale(self) -> bool:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            pid = int(raw.get("pid", -1)) if isinstance(raw, dict) else -1
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            pid = -1
        if _pid_running(pid):
            return False
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            return False
        return True

    def __enter__(self) -> "PatchLock":
        payload = json.dumps(
            {"pid": os.getpid(), "token": self.token, "created_utc": utc_now()},
            ensure_ascii=False,
        ).encode("utf-8")
        for attempt in range(2):
            try:
                fd = os.open(
                    self.path,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
            except FileExistsError:
                if attempt == 0 and self._try_remove_stale():
                    continue
                raise BusyError(f"另一个补丁进程持有锁：{self.path}") from None
            except OSError as exc:
                raise BusyError(f"无法创建补丁锁：{self.path}（{exc}）") from exc
            try:
                os.write(fd, payload)
                os.fsync(fd)
            finally:
                os.close(fd)
            self.acquired = True
            return self
        raise BusyError(f"无法取得补丁锁：{self.path}")

    def __exit__(self, exc_type, exc, tb) -> None:
        if not self.acquired:
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and raw.get("token") == self.token:
                self.path.unlink()
        except FileNotFoundError:
            pass
        except (OSError, json.JSONDecodeError):
            pass


def game_is_running() -> bool:
    if os.name != "nt":
        return False
    try:
        result = subprocess.run(
            ["tasklist", "/FI", f"IMAGENAME eq {EXE_NAME}", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            check=False,
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return EXE_NAME.casefold() in result.stdout.casefold()


def require_game_stopped() -> None:
    if game_is_running():
        raise BusyError("请先完全退出游戏，再修改 SOVIET64.exe。")


def _atomic_replace_bytes(
    path: Path,
    data: bytes,
    *,
    preserve_from: Path | None = None,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if temporary.read_bytes() != data:
            raise WriteError(f"临时文件写后校验失败：{temporary}")
        if preserve_from is not None and preserve_from.exists():
            shutil.copystat(preserve_from, temporary)
        os.replace(temporary, path)
    except PatcherError:
        raise
    except OSError as exc:
        raise WriteError(f"无法原子写入 {path}：{exc}") from exc
    finally:
        with contextlib.suppress(FileNotFoundError, OSError):
            temporary.unlink()
    try:
        actual = path.read_bytes()
    except OSError as exc:
        raise WriteError(f"写入后无法重新读取 {path}：{exc}") from exc
    if actual != data:
        raise WriteError(f"写入后完整校验失败：{path}")


def _atomic_write_json(path: Path, payload: dict[str, object]) -> None:
    encoded = (
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    _atomic_replace_bytes(path, encoded)


def _read_state(path: Path) -> dict[str, object]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise StateError(f"找不到本补丁的局部恢复状态：{path}") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise StateError(f"无法读取局部恢复状态：{path}（{exc}）") from exc
    if not isinstance(raw, dict):
        raise StateError(f"局部恢复状态格式错误：{path}")
    return raw


def _validate_state(
    state: dict[str, object],
    patch_id: str,
    expected_ranges: Sequence[OwnedRange],
) -> list[dict[str, object]]:
    if state.get("schema") != STATE_SCHEMA or state.get("patch_id") != patch_id:
        raise StateError("局部恢复状态的版本或补丁 ID 不匹配。")
    raw_ranges = state.get("ranges")
    if not isinstance(raw_ranges, list) or len(raw_ranges) != len(expected_ranges):
        raise StateError("局部恢复状态的范围数量不匹配。")
    validated: list[dict[str, object]] = []
    for expected, raw in zip(expected_ranges, raw_ranges):
        if not isinstance(raw, dict):
            raise StateError("局部恢复状态包含无效范围。")
        if (
            raw.get("label") != expected.label
            or raw.get("offset") != expected.offset
            or raw.get("size") != expected.size
        ):
            raise StateError(f"局部恢复范围 {expected.label} 与当前脚本不匹配。")
        original_hex = raw.get("original_hex")
        patched_hex = raw.get("patched_hex")
        if not isinstance(original_hex, str) or not isinstance(patched_hex, str):
            raise StateError(f"局部恢复范围 {expected.label} 缺少字节数据。")
        try:
            original = bytes.fromhex(original_hex)
            patched = bytes.fromhex(patched_hex)
        except ValueError as exc:
            raise StateError(f"局部恢复范围 {expected.label} 的十六进制无效。") from exc
        if len(original) != expected.size or len(patched) != expected.size:
            raise StateError(f"局部恢复范围 {expected.label} 的长度不匹配。")
        validated.append(
            {
                "label": expected.label,
                "offset": expected.offset,
                "size": expected.size,
                "original": original,
                "patched": patched,
            }
        )
    return validated


def _validate_or_migrate_state(
    state: dict[str, object],
    patch_id: str,
    expected_ranges: Sequence[OwnedRange],
    image: PEImage,
    state_migrator: StateMigrator | None,
) -> tuple[dict[str, object], list[dict[str, object]]]:
    try:
        return state, _validate_state(state, patch_id, expected_ranges)
    except StateError as validation_error:
        if state_migrator is None:
            raise
        migrated = state_migrator(state, image, expected_ranges)
        if migrated is None:
            raise validation_error
        return migrated, _validate_state(migrated, patch_id, expected_ranges)


def _ensure_shared_backup(exe_path: Path, before: bytes) -> Path:
    backup = _backup_path(exe_path)
    if backup.exists():
        try:
            backup_data = backup.read_bytes()
        except OSError as exc:
            raise StateError(f"无法读取共享完整备份：{backup}（{exc}）") from exc
        PEImage(backup_data).verify_supported_build()
        return backup

    other_states = list(exe_path.parent.glob(f"{exe_path.name}.*.state.json"))
    if other_states:
        raise StateError(
            "检测到已有补丁状态，但共享完整备份缺失；"
            "拒绝把已修改 EXE 误当成初始备份。"
        )
    _atomic_replace_bytes(backup, before, preserve_from=exe_path)
    if sha256(backup.read_bytes()) != sha256(before):
        raise WriteError("共享完整备份校验失败。")
    return backup


def _prepare_apply_state(
    patch_id: str,
    state_path: Path,
    plan: PatchPlan,
    before: bytes,
    state_migrator: StateMigrator | None,
) -> dict[str, object]:
    ranges = tuple(sorted(plan.owned_ranges, key=lambda item: item.offset))
    existing: dict[str, object] | None = None
    validated_existing: list[dict[str, object]] | None = None
    if state_path.exists():
        existing = _read_state(state_path)
        existing, validated_existing = _validate_or_migrate_state(
            existing,
            patch_id,
            ranges,
            PEImage(before),
            state_migrator,
        )
        for item, stored in zip(ranges, validated_existing):
            current = before[item.offset : item.offset + item.size]
            if current != stored["patched"]:
                raise StateError(
                    f"{item.label} 与上次记录的补丁字节不一致；"
                    "可能被外部程序修改，拒绝覆盖。"
                )
        if plan.source_state != "patched":
            raise StateError(
                "存在局部恢复状态，但 EXE 未被当前脚本识别为已安装状态。"
            )
    elif plan.source_state != "original":
        raise StateError(
            "EXE 已包含本补丁或处于部分状态，但缺少局部恢复记录；拒绝写入。"
        )

    state_ranges: list[dict[str, object]] = []
    for index, item in enumerate(ranges):
        if validated_existing is None:
            original = before[item.offset : item.offset + item.size]
        else:
            original = cast(bytes, validated_existing[index]["original"])
        patched = plan.after[item.offset : item.offset + item.size]
        state_ranges.append(
            {
                "label": item.label,
                "offset": item.offset,
                "size": item.size,
                "original_hex": original.hex().upper(),
                "patched_hex": patched.hex().upper(),
            }
        )

    created = existing.get("created_utc") if existing else utc_now()
    return {
        "schema": STATE_SCHEMA,
        "patch_id": patch_id,
        "build_timestamp": f"0x{SUPPORTED_PE_TIMESTAMP:08X}",
        "exe_size": len(before),
        "created_utc": created,
        "updated_utc": utc_now(),
        "before_sha256": sha256(before),
        "after_sha256": sha256(plan.after),
        "ranges": state_ranges,
    }


def _commit_apply(
    exe_path: Path,
    patch_id: str,
    before: bytes,
    plan: PatchPlan,
    state_migrator: StateMigrator | None,
) -> tuple[Path, Path]:
    require_game_stopped()
    state_path = _state_path(exe_path, patch_id)
    with PatchLock(_lock_path(exe_path)):
        try:
            current = exe_path.read_bytes()
        except OSError as exc:
            raise WriteError(f"无法重新读取目标 EXE：{exc}") from exc
        if current != before:
            raise BusyError("目标 EXE 在演算后发生变化；请重新运行命令。")
        backup = _ensure_shared_backup(exe_path, before)
        state = _prepare_apply_state(
            patch_id,
            state_path,
            plan,
            before,
            state_migrator,
        )
        changed = before != plan.after
        if changed:
            _atomic_replace_bytes(exe_path, plan.after, preserve_from=exe_path)
        try:
            _atomic_write_json(state_path, state)
        except Exception:
            if changed:
                try:
                    _atomic_replace_bytes(exe_path, before, preserve_from=exe_path)
                except Exception as rollback_error:
                    raise WriteError(
                        "状态文件写入失败，且 EXE 自动回滚也失败；请使用共享完整备份。"
                    ) from rollback_error
            raise
        return backup, state_path


def _restore_from_state(
    exe_path: Path,
    patch_id: str,
    image: PEImage,
    expected_ranges: Sequence[OwnedRange],
    *,
    dry_run: bool,
    state_migrator: StateMigrator | None,
) -> tuple[bytes, int, Path]:
    before = image.data
    ranges = _validate_ranges(expected_ranges, len(before))
    state_path = _state_path(exe_path, patch_id)
    state = _read_state(state_path)
    _, stored_ranges = _validate_or_migrate_state(
        state,
        patch_id,
        ranges,
        image,
        state_migrator,
    )
    after = bytearray(before)
    for item, stored in zip(ranges, stored_ranges):
        current = before[item.offset : item.offset + item.size]
        if current != cast(bytes, stored["patched"]):
            raise StateError(
                f"{item.label} 与记录的补丁字节不一致；拒绝自动恢复。"
            )
        after[item.offset : item.offset + item.size] = cast(
            bytes, stored["original"]
        )
    after_bytes = bytes(after)
    PEImage(after_bytes).verify_supported_build()
    changed_count = audit_plan(before, after_bytes, ranges)
    if dry_run:
        return after_bytes, changed_count, state_path

    require_game_stopped()
    with PatchLock(_lock_path(exe_path)):
        if exe_path.read_bytes() != before:
            raise BusyError("目标 EXE 在恢复演算后发生变化；请重新运行命令。")
        changed = before != after_bytes
        if changed:
            _atomic_replace_bytes(exe_path, after_bytes, preserve_from=exe_path)
        try:
            state_path.unlink()
        except OSError as exc:
            if changed:
                try:
                    _atomic_replace_bytes(exe_path, before, preserve_from=exe_path)
                except Exception as rollback_error:
                    raise WriteError(
                        "无法移除已恢复的状态文件，且 EXE 自动回滚失败。"
                    ) from rollback_error
            raise WriteError(f"无法移除已恢复的状态文件：{state_path}") from exc
    return after_bytes, changed_count, state_path


def _read_target(path: Path) -> PEImage:
    try:
        data = path.read_bytes()
    except FileNotFoundError as exc:
        raise VerificationError(f"找不到目标 EXE：{path}") from exc
    except OSError as exc:
        raise VerificationError(f"无法读取目标 EXE：{path}（{exc}）") from exc
    image = PEImage(data)
    image.verify_supported_build()
    return image


def _print_header(
    patch_name: str,
    patch_id: str,
    options: CliOptions,
    image: PEImage,
) -> None:
    digest = sha256(image.data)
    print(f"补丁：{patch_name} ({patch_id})")
    print(f"目标：{options.exe_path}")
    print(f"构建：Steam build 23935965 / PE 0x{image.timestamp:08X}")
    print(f"EXE SHA256：{digest}")
    if digest == SUPPORTED_ORIGINAL_SHA256:
        print("完整文件哈希：匹配当前原版基线")
    else:
        print("完整文件哈希：不同（允许存在其他不重叠补丁）")


def _same_ranges(left: Sequence[OwnedRange], right: Sequence[OwnedRange]) -> bool:
    return tuple(sorted(left, key=lambda item: item.offset)) == tuple(
        sorted(right, key=lambda item: item.offset)
    )


def run_patcher(
    *,
    patch_id: str,
    patch_name: str,
    description: str,
    script_file: str,
    config_name: str,
    status_builder: StatusBuilder,
    plan_builder: PlanBuilder,
    range_builder: RangeBuilder,
    state_migrator: StateMigrator | None = None,
    argv: Sequence[str] | None = None,
) -> int:
    options = parse_cli(description, script_file, config_name, argv)
    try:
        image = _read_target(options.exe_path)
        _print_header(patch_name, patch_id, options, image)
        expected_ranges = _validate_ranges(
            range_builder(image), len(image.data)
        )

        if options.action == "status":
            status = status_builder(image, options.config_path)
            print(f"状态：{status.label}")
            for line in status.lines:
                print(line)
            state_path = _state_path(options.exe_path, patch_id)
            print(f"局部恢复状态：{'存在' if state_path.exists() else '不存在'}")
            print(f"配置：{options.config_path}")
            return 0 if status.state in ("original", "patched") else 3

        if options.action == "restore":
            after, changed_count, state_path = _restore_from_state(
                options.exe_path,
                patch_id,
                image,
                expected_ranges,
                dry_run=options.restore_dry_run,
                state_migrator=state_migrator,
            )
            print(f"恢复范围：{len(expected_ranges)} 段")
            print(f"实际变化字节：{changed_count}")
            print(f"恢复后 SHA256：{sha256(after)}")
            if options.restore_dry_run:
                print("DRY-RUN：恢复演算通过，未写入 EXE，也未移除状态文件。")
            else:
                print(f"已完成局部恢复并移除状态：{state_path}")
                print("其他补丁拥有的字节未被覆盖。")
            return 0

        plan = plan_builder(image, options.config_path)
        if plan.source_state not in ("original", "patched"):
            raise VerificationError(
                f"补丁源状态无效：{plan.source_state!r}。"
            )
        if not _same_ranges(plan.owned_ranges, expected_ranges):
            raise VerificationError("内部错误：补丁计划与声明的拥有范围不一致。")
        after_image = PEImage(plan.after)
        after_image.verify_supported_build()
        changed_count = audit_plan(image.data, plan.after, expected_ranges)
        print(f"配置：{options.config_path}")
        print(f"操作：{'更新' if plan.source_state == 'patched' else '安装'}")
        for line in plan.summary:
            print(line)
        print(f"拥有范围：{len(expected_ranges)} 段")
        print(f"实际变化字节：{changed_count}")
        print(f"修改后 SHA256：{sha256(plan.after)}")
        if options.action == "dry-run":
            print("DRY-RUN：签名、配置和修改范围审计通过；未写入任何文件。")
            return 0

        backup, state_path = _commit_apply(
            options.exe_path,
            patch_id,
            image.data,
            plan,
            state_migrator,
        )
        print(f"已应用补丁：{options.exe_path}")
        print(f"共享完整备份：{backup}")
        print(f"局部恢复状态：{state_path}")
        return 0
    except PatcherError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        if options.verbose:
            traceback.print_exc()
        return exc.exit_code
    except (OSError, struct.error, AssertionError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        if options.verbose:
            traceback.print_exc()
        return 10


def as_tuple(lines: Iterable[str]) -> tuple[str, ...]:
    return tuple(lines)
