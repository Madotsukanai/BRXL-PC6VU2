#!/usr/bin/env python3

import argparse
import ctypes
import glob
import hashlib
import json
import locale
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from datetime import datetime
from pathlib import Path

IS_WINDOWS = os.name == "nt"
if not IS_WINDOWS:
    import fcntl

SG_IO = 0x2285
SG_DXFER_NONE = -1
SG_DXFER_TO_DEV = -2
SG_DXFER_FROM_DEV = -3

IOCTL_SCSI_PASS_THROUGH_DIRECT = 0x4D014
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
DRIVE_CDROM = 5
ERROR_ACCESS_DENIED = 5

EXPECTED_VENDOR = "MATSHITA"
EXPECTED_PRODUCT = "BD-MLT UJ260AF"
EXPECTED_PRODUCT_MATCH = ("UJ260",)

EXE_MAGIC = b"MATSHITABD-MLT UJ260AF"
BLOCK_SIZE = 0x400
HDR1_LEN = 0x30
HDR2_LEN = 0x154
HDR_PREFIX_LEN = 0x30
HDR2_MAGIC = b"CommonFwHeader01"
FINALIZE_ARG = 0x00
VERIFY_ARG = 0x40


def detect_language() -> str:
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        value = os.environ.get(var)
        if value:
            return "ja" if value.lower().startswith("ja") else "en"
    try:
        value = locale.getlocale()[0] or ""
    except Exception:
        value = ""
    return "ja" if value.lower().startswith("ja") else "en"


LANG = detect_language()

_JA_MESSAGES = {
    "SCSI command failed: CDB={cdb} status={status}{sense_desc} sense={sense_hex}":
        "SCSIコマンドが失敗しました: CDB={cdb} status={status}{sense_desc} sense={sense_hex}",
    "Short E8 read at 0x{offset:06x}: got {got} bytes, expected {expected}":
        "E8 の読み出しが短すぎます (0x{offset:06x}): {got} バイト取得、期待値 {expected} バイト",
    "  Read {offset} bytes (0x{offset:x})": "  {offset} バイト読み出し済み (0x{offset:x})",
    "ED header response is too short": "0xED ヘッダの応答が短すぎます",
    "Unexpected header magic after decryption: {magic!r}": "復号後のヘッダのマジックが不正です: {magic!r}",
    "Unexpected header length: x=0x{x:x}, total=0x{total:x}": "ヘッダ長が不正です: x=0x{x:x}, total=0x{total:x}",
    "Buffer descriptor response is too short": "バッファ記述子の応答が短すぎます",
    "Active F/W  : {product} {version} (Build {build}, Loader {loader}, checksum {check})":
        "有効F/W     : {product} {version} (Build {build}, Loader {loader}, チェックサム {check})",
    "Buffer Desc : boundary=2^{boundary} ({boundary_bytes}B), capacity={capacity_hex} ({capacity} bytes)":
        "バッファ記述子: boundary=2^{boundary} ({boundary_bytes}B), 容量={capacity_hex} ({capacity} バイト)",
    "Drive mismatch! Expected {vendor} {product}, got {got_vendor} {got_product} (use --force to override)":
        "ドライブが一致しません。期待値: {vendor} {product}、実際: {got_vendor} {got_product} (--force で回避できます)",
    "Device      : {dev}": "デバイス    : {dev}",
    "Vendor      : {vendor}": "ベンダ      : {vendor}",
    "Product     : {product}": "製品        : {product}",
    "Revision    : {revision}": "リビジョン  : {revision}",
    "Revision    : {revision} (Build {build})": "リビジョン  : {revision} (Build {build})",
    "Build       : {build}": "ビルド      : {build}",
    "Active F/W  : (ED header read failed: {err})": "有効F/W     : (0xED ヘッダの読み出しに失敗: {err})",
    "USB Bridge  : [{id}] {text}": "USBブリッジ : [{id}] {text}",
    "USB Bridge  : (not available: {err})": "USBブリッジ : (利用できません: {err})",
    "Buffer Desc : (not available: {err})": "バッファ記述子: (利用できません: {err})",
    "Buffer      : READ BUFFER mode 0x02 (offset 0 .. max 0x{max_size:x})":
        "バッファ    : READ BUFFER mode 0x02 (offset 0 .. 最大 0x{max_size:x})",
    "Warning     : {reason}": "警告        : {reason}",
    "no read method returned data from the firmware buffer":
        "どの読み出し方法でもファームウェアバッファからデータを取得できませんでした",
    "{source} returned data without firmware markers (for example, disc cache data); not saved as firmware":
        "{source} がファームウェアの目印のないデータ（ディスクキャッシュなど）を返したため、ファームウェアとして保存しません",
    "No firmware data was read from the drive (remove any disc from the drive, then try again)":
        "ドライブからファームウェアのデータを読み出せませんでした (ディスクを取り出してから再実行してください)",
    "  {source} failed: {err}": "  {source} に失敗: {err}",
    "Buffer      : firmware read (offset 0 .. max 0x{max_size:x})":
        "バッファ    : ファームウェア読み出し (offset 0 .. 最大 0x{max_size:x})",
    "Firmware    : source={source}, {size} bytes":
        "ファームウェア: 取得元={source}、{size} バイト",
    "Saved hdr2  : {path} ({size} bytes, version {version}, sha256={sha})":
        "HDR2 保存   : {path} ({size} バイト, バージョン {version}, sha256={sha})",
    "Saved raw   : {path} ({size} bytes, sha256={sha})":
        "生データ保存: {path} ({size} バイト, sha256={sha})",
    "Extracted   : {path} ({size} bytes, crc32=0x{crc:08X}, sha256={sha})":
        "展開        : {path} ({size} バイト, crc32=0x{crc:08X}, sha256={sha})",
    "CommonFwHeader01: {count} found at {offsets}": "CommonFwHeader01: {offsets} に {count} 個あり",
    "  Version string: {ver}": "  バージョン文字列: {ver}",
    "Full buffer : not saved (mode 0x02 data is unavailable or not firmware)":
        "バッファ全体: 保存しませんでした (mode 0x02 のデータが利用不可、またはファームウェアではありません)",
    "  Reason    : {reason}": "  理由      : {reason}",
    "Metadata    : {path}": "メタデータ  : {path}",
    "Header backup saved. Full firmware buffer backup is incomplete.":
        "ヘッダのバックアップを保存しました。ファームウェアバッファ全体のバックアップは不完全です。",
    "Could not find USB-attached {vendor} {product} (searched {paths})":
        "USB 接続の {vendor} {product} を見つけられませんでした (検索先: {paths})",
    "Cannot open {dev}: {err}": "{dev} を開けません: {err}",
    "Administrator rights are required: open a command prompt as Administrator":
        "管理者権限が必要です。管理者としてコマンドプロンプトを開いてください",
    "SCSI pass-through failed for CDB={cdb}: {err}":
        "CDB={cdb} の SCSI パススルーに失敗しました: {err}",
    "CDB is longer than 16 bytes: {length}": "CDB が 16 バイトを超えています: {length}",
    "Windows SPTI error {code}: {text}": "Windows SPTI エラー {code}: {text}",
    "  ... ({count} more bytes)": "  ... (残り {count} バイト)",
    "Unexpected hdr1 length {length}, expected {expected}":
        "hdr1 の長さが不正です: {length} (期待値 {expected})",
    "Unexpected hdr2 length {length}, expected {expected}":
        "hdr2 の長さが不正です: {length} (期待値 {expected})",
    "Invalid firmware block payload length: {length}":
        "ファームウェアのブロックデータ長が不正です: {length}",
    "Unexpected hdr2 magic after decryption: {magic!r}":
        "復号後の hdr2 のマジックが不正です: {magic!r}",
    "Unexpected hdr2 encrypted-region length 0x{x:x}":
        "hdr2 の暗号化領域の長さが不正です: 0x{x:x}",
    "hdr2 checksum mismatch: stored 0x{stored:04x}, calc 0x{calc:04x}":
        "hdr2 のチェックサムが一致しません: 保存値 0x{stored:04x}, 計算値 0x{calc:04x}",
    "Unexpected hdr2 extra-data length {n}":
        "hdr2 の追加データ長が不正です: {n}",
    "Could not find {magic!r} in {path}": "{path} に {magic!r} が見つかりません",
    "Truncated firmware payload in EXE": "EXE 内のファームウェアデータが途中で切れています",
    "Invalid extracted .bin payload size: {length}":
        "展開済み .bin のペイロードサイズが不正です: {length}",
    "Unsupported firmware file format: {path}":
        "対応していないファームウェア形式です: {path}",
    "Input is only a firmware header; pass the full backup firmware .bin":
        "入力がファームウェアヘッダだけです。バックアップしたファームウェア本体の .bin を指定してください",
    "Backup firmware header has no model/version string":
        "バックアップのファームウェアヘッダに機種名／バージョン文字列がありません",
    "Backup firmware header segment is out of range":
        "バックアップのファームウェアヘッダのセグメントが範囲外です",
    "backup image (embedded header at 0x{offset:x})":
        "バックアップイメージ (埋め込みヘッダ位置 0x{offset:x})",
    "Sending 0xED 01 (update mode)...": "0xED 01 (更新モード) を送信中...",
    "Revision now: {revision} (Build {build})": "現在のリビジョン: {revision} (Build {build})",
    "INQUIRY after 0xED 01 failed: {err}": "0xED 01 後の INQUIRY に失敗: {err}",
    "--mode and --buffer-id are only valid with -m rb":
        "--mode と --buffer-id は -m rb のときだけ指定できます",
    "--offset and --chunk-size are not valid with -m ed":
        "--offset と --chunk-size は -m ed では指定できません",
    "Read {size} bytes via method={method}":
        "{size} バイトを読み出しました (method={method})",
    "Saved to {path}": "{path} に保存しました",
    "Extracted: {desc}": "展開しました: {desc}",
    "  hdr1   : {size} bytes": "  hdr1   : {size} バイト",
    "  hdr2   : {size} bytes": "  hdr2   : {size} バイト",
    "  blocks : {count} x {block} = {size} bytes": "  blocks : {count} x {block} = {size} バイト",
    "  total  : {size} bytes -> {path}": "  合計   : {size} バイト -> {path}",
    "  warning: 1B failed: {err}": "  警告: 1B に失敗: {err}",
    "  warning: 4A failed: {err}": "  警告: 4A に失敗: {err}",
    "  warning: ED prepare failed: {err}": "  警告: ED の準備に失敗: {err}",
    "hdr2 read-back mismatch": "hdr2 の読み戻し確認が一致しません",
    "block {index} read-back mismatch": "ブロック {index} の読み戻し確認が一致しません",
    "  Progress: {done}/{total} ({percent}%)": "  進捗: {done}/{total} ({percent}%)",
    "Target drive   : {dev} -> {vendor} {product} (rev {revision})":
        "対象ドライブ   : {dev} -> {vendor} {product} (rev {revision})",
    "Firmware image : {desc}": "ファームウェア : {desc}",
    "  hdr1={hdr1}B hdr2={hdr2}B blocks={blocks}x{block}B":
        "  hdr1={hdr1}バイト hdr2={hdr2}バイト blocks={blocks}x{block}バイト",
    "  hdr2 key=0x{key:04x} X=0x{x:x} N={n} cksum=0x{stored:04x}->0x{patched:04x}":
        "  hdr2 鍵=0x{key:04x} X=0x{x:x} N={n} チェックサム=0x{stored:04x}->0x{patched:04x}",
    "  hdr1 total=0x{static:04x}->0x{total:04x} sum8=0x{sum8:02x}":
        "  hdr1 合計=0x{static:04x}->0x{total:04x} sum8=0x{sum8:02x}",
    "\n[DRY-RUN] No write commands sent. Pass --confirm-flash to actually flash the drive.":
        "\n[ドライラン] 書き込みコマンドは送信しません。実際に書き込むには --confirm-flash を付けてください。",
    "Planned sequence:": "実行予定の手順:",
    "  3. EA write offset 0 len 0x{length:x} (hdr1+hdr2), then E8 read-back":
        "  3. EA 書き込み offset 0 長さ 0x{length:x} (hdr1+hdr2)、その後 E8 で読み戻し確認",
    "  4. {blocks} x EA write offset (0x{offset:x}+i*0x{block:x}) len 0x{length:x}, then E8 read-back":
        "  4. {blocks} 回 EA 書き込み offset (0x{offset:x}+i*0x{block:x}) 長さ 0x{length:x}、その後 E8 で読み戻し確認",
    "  5. F5 ... byte[11]=0x80 (finalize)": "  5. F5 ... byte[11]=0x80 (確定)",
    "Step 1/3: Preparing drive...": "手順 1/3: ドライブを準備中...",
    "Step 2/3: Uploading firmware...": "手順 2/3: ファームウェアを書き込み中...",
    "Skipping finalize (--skip-finalize). Firmware upload complete.":
        "確定を省略しました (--skip-finalize)。ファームウェアの書き込みが完了しました。",
    "Step 3/3: Finalizing firmware...": "手順 3/3: ファームウェアを確定中...",
    "Finalize sent. Drive may reset/re-enumerate.":
        "確定コマンドを送信しました。ドライブがリセット／再接続される場合があります。",
    "Finalize returned error (device may be resetting): {err}":
        "確定コマンドがエラーを返しました (デバイスがリセット中の可能性があります): {err}",
    "Done.": "完了しました。",
    "BRXL-PC6VU2 (MATSHITA UJ260AF) USB/SCSI Firmware Tool":
        "BRXL-PC6VU2 (MATSHITA UJ260AF) USB/SCSI ファームウェアツール",
    "SCSI generic device (default: auto-detect /dev/sg*)":
        "SCSI ジェネリックデバイス (既定: /dev/sg* を自動検出)",
    "Drive path (default: auto-detect /dev/sg* on Linux, optical drives on Windows)":
        "ドライブのパス (既定: Linux は /dev/sg*、Windows は光学ドライブを自動検出)",
    "Show drive, USB bridge, and buffer descriptor info":
        "ドライブ、USB ブリッジ、バッファ記述子の情報を表示",
    "Send 0xED 01 to enter update mode / activate firmware update":
        "0xED 01 を送って更新モードへ移行／ファームウェア更新を有効化",
    "Read buffer/info data from drive via USB/SCSI":
        "USB/SCSI 経由でドライブからバッファ／情報データを読み出し",
    "Read command: rb (0x3C), e8 (0xE8), ed (0xED)":
        "読み出しコマンド: rb (0x3C), e8 (0xE8), ed (0xED)",
    "READ BUFFER (0x3C) mode, rb only (default: 0x01)":
        "READ BUFFER (0x3C) のモード、-m rb 専用 (既定: 0x01)",
    "READ BUFFER (0x3C) buffer ID, rb only (default: 0x00)":
        "READ BUFFER (0x3C) のバッファ ID、-m rb 専用 (既定: 0x00)",
    "Start offset, rb/e8 only (default: 0x00)":
        "開始オフセット、-m rb/e8 専用 (既定: 0x00)",
    "Bytes to read": "読み出すバイト数",
    "Chunk size per CDB, rb/e8 only (default: 0x400)":
        "1 回の CDB あたりの転送量、-m rb/e8 専用 (既定: 0x400)",
    "Save read bytes to file": "読み出したデータをファイルに保存",
    "Backup drive firmware buffer via USB (read-only, READ BUFFER mode 0x02)":
        "USB 経由でドライブのファームウェアバッファをバックアップ (読み取り専用、READ BUFFER mode 0x02)",
    "Raw backup output .bin path": "生バックアップの出力 .bin パス",
    "Maximum bytes to read (default: buffer descriptor capacity)":
        "読み出す最大バイト数 (既定: バッファ記述子の容量)",
    "Transfer size per CDB (default: 0x10000)":
        "1 回の CDB あたりの転送量 (既定: 0x10000)",
    "Bypass drive model check": "ドライブの機種チェックを回避",
    "Extract firmware .bin from official UJ260AF_*.exe or backup image":
        "公式 UJ260AF_*.exe またはバックアップイメージからファームウェア .bin を抽出",
    "Path to UJ260AF_*.exe or backup firmware .bin":
        "UJ260AF_*.exe またはバックアップしたファームウェア .bin のパス",
    "Output .bin path": "出力 .bin パス",
    "Write firmware to drive (defaults to dry-run)":
        "ドライブへファームウェアを書き込み (既定はドライラン)",
    "Path to UJ260AF_*.exe, extracted .bin, or backup firmware .bin":
        "UJ260AF_*.exe、展開済み .bin、またはバックアップしたファームウェア .bin のパス",
    "Actually perform flash write (otherwise dry-run)":
        "実際に書き込みを実行 (指定しなければドライラン)",
    "Bypass drive model check (dangerous)": "ドライブの機種チェックを回避 (危険)",
    "Skip E8 read-back verification": "E8 による読み戻し確認を省略",
    "Transfer retry count (default: 3)": "転送のリトライ回数 (既定: 3)",
    "Do not send F5 finalize after upload": "書き込み後に F5 の確定コマンドを送らない",
    "Ejecting tray...": "トレイを開いています...",
    "Tray ejected.": "トレイを開けました。",
    "Rebooting drive (USB reset)...": "ドライブを再起動しています (USB リセット)...",
    "Rebooting drive (SCSI stop/start)...": "ドライブを再起動しています (SCSI 停止/開始)...",
    "USB reset done. Device may have re-enumerated; run 'info' to confirm.":
        "USB リセットが完了しました。デバイスが再接続された可能性があります。'info' で確認してください。",
    "SCSI reset done. Drive may need a power cycle to fully re-enumerate.":
        "SCSI リセットが完了しました。完全な再接続には電源の入れ直しが必要な場合があります。",
    "USB device path for {dev} not found; using SCSI reset.":
        "{dev} の USB デバイスパスが見つかりません。SCSI リセットを使います。",
    "Error: {err}": "エラー: {err}",
    "Eject the drive tray": "ドライブのトレイを開ける",
    "Reboot/re-enumerate the drive": "ドライブを再起動／再接続する",
    "Use SCSI stop/start instead of USB reset (Linux)":
        "USB リセットの代わりに SCSI の停止／開始を使う (Linux)",
    "Re-enumerate the USB device (Linux)": "USB デバイスを再列挙する (Linux)",
    "Bypass drive model check": "ドライブの機種チェックを回避",
}


def _t(msg: str, **kwargs) -> str:
    if LANG == "ja":
        msg = _JA_MESSAGES.get(msg, msg)
    return msg.format(**kwargs) if kwargs else msg


class LocalizedArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if LANG == "ja":
            self._positionals.title = "位置引数"
            self._optionals.title = "オプション"
            for action in self._actions:
                if "-h" in action.option_strings:
                    action.help = "このヘルプを表示して終了"

    def format_usage(self) -> str:
        text = super().format_usage()
        if LANG == "ja" and text.startswith("usage: "):
            return "使用方法: " + text[len("usage: "):]
        return text

    def format_help(self) -> str:
        text = super().format_help()
        if LANG == "ja":
            text = text.replace("usage: ", "使用方法: ", 1)
        return text

    def error(self, message: str) -> None:
        if LANG == "ja":
            message = re.sub(
                r"^the following arguments are required: ", "必要な引数がありません: ", message
            )
            message = re.sub(r"^unrecognized arguments: ", "不明な引数です: ", message)
            message = re.sub(
                r"^argument ([^:]+): expected one argument$", r"引数 \1 には値が必要です", message
            )
            message = re.sub(
                r"^argument ([^:]+): invalid choice: (.+) \(choose from (.+)\)$",
                r"引数 \1 の値 \2 は無効です (\3 から選択してください)",
                message,
            )
            message = re.sub(
                r"^argument ([^:]+): invalid int value: (.+)$",
                r"引数 \1 の整数値 \2 は無効です",
                message,
            )
            message = re.sub(
                r"^argument ([^:]+): invalid <lambda> value: (.+)$",
                r"引数 \1 の値 \2 は無効です",
                message,
            )
            self.print_usage(sys.stderr)
            self.exit(2, f"エラー: {message}\n")
        super().error(message)


class SgIoHdr(ctypes.Structure):
    _fields_ = [
        ("interface_id", ctypes.c_int),
        ("dxfer_direction", ctypes.c_int),
        ("cmd_len", ctypes.c_ubyte),
        ("mx_sb_len", ctypes.c_ubyte),
        ("iovec_count", ctypes.c_ushort),
        ("dxfer_len", ctypes.c_uint),
        ("dxferp", ctypes.c_void_p),
        ("cmdp", ctypes.c_void_p),
        ("sbp", ctypes.c_void_p),
        ("timeout", ctypes.c_uint),
        ("flags", ctypes.c_uint),
        ("pack_id", ctypes.c_int),
        ("usr_ptr", ctypes.c_void_p),
        ("status", ctypes.c_ubyte),
        ("masked_status", ctypes.c_ubyte),
        ("msg_status", ctypes.c_ubyte),
        ("sb_len_wr", ctypes.c_ubyte),
        ("host_status", ctypes.c_ushort),
        ("driver_status", ctypes.c_ushort),
        ("resid", ctypes.c_int),
        ("duration", ctypes.c_uint),
        ("info", ctypes.c_uint),
    ]


class ScsiError(RuntimeError):
    def __init__(self, cdb: bytes, status: int, sense: bytes):
        self.cdb = cdb
        self.status = status
        self.sense = sense
        sense_desc = ""
        if len(sense) >= 14:
            sk = sense[2] & 0x0F
            asc = sense[12]
            ascq = sense[13]
            sense_desc = f" SK=0x{sk:02X} ASC=0x{asc:02X} ASCQ=0x{ascq:02X}"
        super().__init__(
            _t(
                "SCSI command failed: CDB={cdb} status={status}{sense_desc} sense={sense_hex}",
                cdb=cdb.hex(" "),
                status=status,
                sense_desc=sense_desc,
                sense_hex=sense.hex(),
            )
        )


class ScsiPassThroughDirect(ctypes.Structure):

    _fields_ = [
        ("Length", ctypes.c_ushort),
        ("ScsiStatus", ctypes.c_ubyte),
        ("PathId", ctypes.c_ubyte),
        ("TargetId", ctypes.c_ubyte),
        ("Lun", ctypes.c_ubyte),
        ("CdbLength", ctypes.c_ubyte),
        ("SenseInfoLength", ctypes.c_ubyte),
        ("DataIn", ctypes.c_ubyte),
        ("DataTransferLength", ctypes.c_uint),
        ("TimeOutValue", ctypes.c_uint),
        ("DataBuffer", ctypes.c_void_p),
        ("SenseInfoOffset", ctypes.c_uint),
        ("Cdb", ctypes.c_ubyte * 16),
    ]


_WIN_KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True) if IS_WINDOWS else None

if IS_WINDOWS:
    _WIN_KERNEL32.CreateFileW.restype = ctypes.c_void_p
    _WIN_KERNEL32.CreateFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint,
        ctypes.c_uint,
        ctypes.c_void_p,
        ctypes.c_uint,
        ctypes.c_uint,
        ctypes.c_void_p,
    ]
    _WIN_KERNEL32.CloseHandle.argtypes = [ctypes.c_void_p]
    _WIN_KERNEL32.DeviceIoControl.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint,
        ctypes.c_void_p,
        ctypes.c_uint,
        ctypes.c_void_p,
        ctypes.c_uint,
        ctypes.POINTER(ctypes.c_ulong),
        ctypes.c_void_p,
    ]
    _WIN_KERNEL32.GetLogicalDrives.restype = ctypes.c_uint
    _WIN_KERNEL32.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
    _WIN_KERNEL32.GetDriveTypeW.restype = ctypes.c_uint

INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value if IS_WINDOWS else -1


def _win_error_text(code: int) -> str:
    try:
        return ctypes.FormatError(code).strip()
    except Exception:
        return str(code)


def _win_open(path: str) -> int:
    handle = _WIN_KERNEL32.CreateFileW(
        path,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        OPEN_EXISTING,
        0,
        None,
    )
    if handle in (None, INVALID_HANDLE_VALUE, ctypes.c_void_p(-1).value):
        code = ctypes.get_last_error()
        if code == ERROR_ACCESS_DENIED:
            raise PermissionError(_t("Administrator rights are required: open a command prompt as Administrator"))
        raise OSError(code, _t("Cannot open {dev}: {err}", dev=path, err=_win_error_text(code)))
    return handle


def _win_close(handle: int) -> None:
    if handle:
        _WIN_KERNEL32.CloseHandle(ctypes.c_void_p(handle))


def _aligned_buffer(size: int) -> tuple[ctypes.Array, int]:
    holder = ctypes.create_string_buffer(size + 0x1000)
    address = (ctypes.addressof(holder) + 0xFFF) & ~0xFFF
    return holder, address


def _win_sg_io(handle: int, cdb_bytes: bytes, direction: int, data: bytes, read_len: int, timeout_ms: int) -> bytes:
    if len(cdb_bytes) > 16:
        raise RuntimeError(_t("CDB is longer than 16 bytes: {length}", length=len(cdb_bytes)))

    if direction == SG_DXFER_TO_DEV:
        xfer_len = len(data)
    elif direction == SG_DXFER_FROM_DEV:
        xfer_len = read_len
    else:
        xfer_len = 0

    data_holder = None
    data_ptr = 0
    if xfer_len:
        data_holder, data_ptr = _aligned_buffer(xfer_len)
        if direction == SG_DXFER_TO_DEV:
            ctypes.memmove(data_ptr, bytes(data), xfer_len)

    sense_len = 32
    packet_len = ctypes.sizeof(ScsiPassThroughDirect)
    total = packet_len + sense_len
    packet_holder, packet_ptr = _aligned_buffer(total)
    packet = ScsiPassThroughDirect.from_address(packet_ptr)
    packet.Length = packet_len
    packet.CdbLength = len(cdb_bytes)
    packet.SenseInfoLength = sense_len
    packet.DataIn = 1 if direction == SG_DXFER_FROM_DEV else 0
    packet.DataTransferLength = xfer_len
    packet.TimeOutValue = max(1, timeout_ms // 1000)
    packet.DataBuffer = data_ptr or None
    packet.SenseInfoOffset = packet_len
    for i, byte in enumerate(cdb_bytes):
        packet.Cdb[i] = byte

    returned = ctypes.c_ulong(0)
    ok = _WIN_KERNEL32.DeviceIoControl(
        ctypes.c_void_p(handle),
        IOCTL_SCSI_PASS_THROUGH_DIRECT,
        ctypes.c_void_p(packet_ptr),
        total,
        ctypes.c_void_p(packet_ptr),
        total,
        ctypes.byref(returned),
        None,
    )
    _keep_alive = (data_holder, packet_holder)
    if not ok:
        code = ctypes.get_last_error()
        raise ScsiError(cdb_bytes, 0, b"") from OSError(
            code, _t("SCSI pass-through failed for CDB={cdb}: {err}", cdb=cdb_bytes.hex(" "), err=_win_error_text(code))
        )

    result = ScsiPassThroughDirect.from_address(packet_ptr)
    sense = ctypes.string_at(packet_ptr + result.SenseInfoOffset, sense_len)
    response_code = sense[0] & 0x7F if sense else 0
    if response_code in (0x70, 0x71):
        sense = sense[: min(8 + sense[7], len(sense))]
    elif response_code == 0x72:
        sense = sense[: min(8 + sense[7], len(sense))]

    if result.ScsiStatus != 0:
        raise ScsiError(cdb_bytes, result.ScsiStatus, sense)

    if direction == SG_DXFER_FROM_DEV and xfer_len:
        actual = min(int(result.DataTransferLength), xfer_len)
        return ctypes.string_at(data_ptr, actual)
    return b""


def _sg_io_linux(fd: int, cdb: list[int], direction: int, data: bytes = b"", read_len: int = 0, timeout_ms: int = 10000) -> bytes:
    cdb_bytes = bytes(cdb)
    cdb_buf = (ctypes.c_ubyte * len(cdb_bytes))(*cdb_bytes)
    sb_buf = (ctypes.c_ubyte * 64)()

    if direction == SG_DXFER_TO_DEV:
        xfer_len = len(data)
        data_buf = (ctypes.c_ubyte * xfer_len)(*data) if xfer_len else (ctypes.c_ubyte * 1)()
        dxferp = ctypes.addressof(data_buf)
    elif direction == SG_DXFER_FROM_DEV:
        xfer_len = read_len
        data_buf = (ctypes.c_ubyte * xfer_len)() if xfer_len else (ctypes.c_ubyte * 1)()
        dxferp = ctypes.addressof(data_buf)
    else:
        xfer_len = 0
        data_buf = None
        dxferp = 0

    hdr = SgIoHdr()
    hdr.interface_id = ord("S")
    hdr.dxfer_direction = direction
    hdr.cmd_len = len(cdb_bytes)
    hdr.mx_sb_len = 64
    hdr.dxfer_len = xfer_len
    hdr.dxferp = dxferp
    hdr.cmdp = ctypes.addressof(cdb_buf)
    hdr.sbp = ctypes.addressof(sb_buf)
    hdr.timeout = timeout_ms

    fcntl.ioctl(fd, SG_IO, hdr)

    sense = bytes(sb_buf[: hdr.sb_len_wr])
    if hdr.status != 0 or hdr.host_status != 0 or hdr.driver_status != 0:
        raise ScsiError(cdb_bytes, hdr.status, sense)

    if direction == SG_DXFER_FROM_DEV:
        actual = max(0, xfer_len - hdr.resid)
        return bytes(data_buf[:actual])
    return b""


def sg_io(fd, cdb: list[int], direction: int, data: bytes = b"", read_len: int = 0, timeout_ms: int = 10000) -> bytes:
    if IS_WINDOWS:
        return _win_sg_io(fd, bytes(cdb), direction, data, read_len, timeout_ms)
    return _sg_io_linux(fd, cdb, direction, data, read_len, timeout_ms)


def scsi_inquiry(fd: int, length: int = 96) -> dict:
    raw = sg_io(fd, [0x12, 0, 0, 0, length, 0], SG_DXFER_FROM_DEV, read_len=length)
    return {
        "raw": raw,
        "pdt": raw[0] & 0x1F,
        "vendor": raw[8:16].decode("ascii", errors="replace").strip("\x00 "),
        "product": raw[16:32].decode("ascii", errors="replace").strip("\x00 "),
        "revision": raw[32:36].decode("ascii", errors="replace").strip("\x00 "),
        "build": raw[36:56].rstrip(b"\x00 ").decode("ascii", errors="replace"),
    }


def scsi_test_unit_ready(fd: int) -> bool:
    try:
        sg_io(fd, [0x00, 0, 0, 0, 0, 0], SG_DXFER_NONE)
        return True
    except ScsiError:
        return False


def scsi_read_buffer(fd: int, mode: int, buffer_id: int, offset: int, length: int) -> bytes:
    cdb = [
        0x3C,
        mode & 0x1F,
        buffer_id & 0xFF,
        (offset >> 16) & 0xFF,
        (offset >> 8) & 0xFF,
        offset & 0xFF,
        (length >> 16) & 0xFF,
        (length >> 8) & 0xFF,
        length & 0xFF,
        0x00,
    ]
    return sg_io(fd, cdb, SG_DXFER_FROM_DEV, read_len=length)


def _vendor_cdb(opcode: int, offset: int, length: int) -> list[int]:
    return [
        opcode,
        0x00,
        0x00,
        (offset >> 16) & 0xFF,
        (offset >> 8) & 0xFF,
        offset & 0xFF,
        (length >> 16) & 0xFF,
        (length >> 8) & 0xFF,
        length & 0xFF,
        0x00,
        0x00,
        0x00,
    ]


def scsi_vendor_e8_read_raw(fd: int, offset: int, length: int) -> bytes:
    return sg_io(fd, _vendor_cdb(0xE8, offset, length), SG_DXFER_FROM_DEV, read_len=length, timeout_ms=60000)


def scsi_vendor_e8_read(fd: int, offset: int, length: int) -> bytes:
    raw = scsi_vendor_e8_read_raw(fd, offset, length + HDR_PREFIX_LEN)
    if len(raw) < length + HDR_PREFIX_LEN:
        raise RuntimeError(
            _t(
                "Short E8 read at 0x{offset:06x}: got {got} bytes, expected {expected}",
                offset=offset,
                got=len(raw),
                expected=length + HDR_PREFIX_LEN,
            )
        )
    return raw[HDR_PREFIX_LEN : HDR_PREFIX_LEN + length]


def scsi_vendor_ea_write(fd: int, offset: int, data: bytes) -> None:
    sg_io(fd, _vendor_cdb(0xEA, offset, len(data)), SG_DXFER_TO_DEV, data=data, timeout_ms=60000)


def scsi_vendor_ed_prepare(fd: int, arg: int = 1) -> None:
    cdb = [0xED, arg & 0xFF, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x3C]
    sg_io(fd, cdb, SG_DXFER_NONE, timeout_ms=60000)


def scsi_vendor_ed_read_info(fd: int, length: int = 0x1000) -> bytes:
    tm = time.localtime()
    ns = (~tm.tm_sec) & 0xFF
    nm = (~tm.tm_min) & 0xFF
    b4 = (ns + 0x5A) & 0xFF
    b5 = (nm + 0xA5) & 0xFF
    if b4 == 0xFF and b5 == 0xFF:
        b4 = 0
        b5 = 0
    b7 = (ns + 0x77) & 0xFF
    b8 = (nm + 0x66) & 0xFF
    cdb = [
        0xED,
        0x00,
        ns,
        nm,
        b4,
        b5,
        0x10,
        b7,
        b8,
        (length >> 8) & 0xFF,
        length & 0xFF,
        0x3C,
    ]
    return sg_io(fd, cdb, SG_DXFER_FROM_DEV, read_len=length, timeout_ms=60000)


def scsi_vendor_f5(fd: int, arg: int) -> None:
    cdb = [0xF5] + [0] * 10 + [arg & 0xFF]
    sg_io(fd, cdb, SG_DXFER_NONE, timeout_ms=120000)


def read_firmware_buffer(fd: int, max_size: int, chunk_size: int = 0x10000, buffer_id: int = 0) -> bytes:
    align = 4
    trials: list[int] = []
    size = max(align, chunk_size & ~(align - 1))
    while size >= align:
        trials.append(size)
        size //= 2
    if trials[-1] != align:
        trials.append(align)

    out = bytearray()
    offset = 0
    last_progress = 0
    while offset < max_size:
        limit = min(max_size - offset, chunk_size)
        got = None
        for trial in trials:
            if trial > limit or trial % align:
                continue
            try:
                data = scsi_read_buffer(fd, mode=0x02, buffer_id=buffer_id, offset=offset, length=trial)
            except ScsiError:
                continue
            if data:
                got = data[:limit]
                break
        if not got:
            break
        out.extend(got)
        offset += len(got)
        if offset - last_progress >= 0x40000 or offset == max_size:
            print(_t("  Read {offset} bytes (0x{offset:x})", offset=offset), flush=True)
            last_progress = offset
    return bytes(out)


FIRMWARE_MARKERS = (b"CommonFwHeader01", b"FIRMWARE.BIN", b"MATSHITABD-MLT")


def read_firmware_e8(fd: int, max_size: int, chunk_size: int = 0x10000) -> bytes:
    align = 4
    chunk_size = max(align, chunk_size & ~(align - 1))
    out = bytearray()
    offset = 0
    while offset < max_size:
        length = min(chunk_size, max_size - offset) & ~(align - 1)
        if length == 0:
            break
        try:
            data = scsi_vendor_e8_read(fd, offset, length)
        except (ScsiError, RuntimeError):
            if length > align:
                chunk_size = max(align, length // 2)
                continue
            try:
                raw = scsi_vendor_e8_read_raw(fd, offset, align)
            except ScsiError:
                break
            data = raw[HDR_PREFIX_LEN:] if len(raw) > HDR_PREFIX_LEN else b""
            if not data:
                break
        if not data:
            break
        out.extend(data)
        offset += len(data)
    return bytes(out)


def firmware_looks_valid(data: bytes) -> bool:
    if len(data) < 0x1000:
        return False
    if any(marker in data for marker in FIRMWARE_MARKERS):
        return True
    return any(
        entry["name"].upper().startswith("FIRMWARE") and entry["size"] >= 0x100000
        for entry in extract_embedded_zips(data)
    )


def read_firmware_any(fd: int, max_size: int, chunk_size: int = 0x10000, attempts: int = 3) -> tuple[bytes, str]:
    sources = (
        ("READ BUFFER mode 0x02 buffer 0", lambda: read_firmware_buffer(fd, max_size, chunk_size, 0)),
        ("READ BUFFER mode 0x02 buffer 1", lambda: read_firmware_buffer(fd, max_size, chunk_size, 1)),
        ("0xE8 vendor read", lambda: read_firmware_e8(fd, max_size, chunk_size)),
    )
    fallback = b""
    fallback_source = "none"
    for attempt in range(attempts):
        for name, reader in sources:
            try:
                data = reader()
            except (ScsiError, RuntimeError) as e:
                print(_t("  {source} failed: {err}", source=name, err=e))
                continue
            if not data:
                continue
            if firmware_looks_valid(data):
                return data, name
            if not fallback:
                fallback, fallback_source = data, name
        if attempt + 1 < attempts:
            time.sleep(1.0)
    return fallback, fallback_source


def extract_embedded_zips(data: bytes, max_uncompressed: int = 64 * 1024 * 1024) -> list[dict]:
    results = []
    seen = set()
    for m in re.finditer(b"PK\x03\x04", data):
        pos = m.start()
        if pos + 30 > len(data):
            continue
        (ver, flags, method, mtime, mdate, crc, csize, usize, fnl, exl) = struct.unpack_from(
            "<HHHHHIIIHH", data, pos + 4
        )
        if flags & 0x01:
            continue
        if method not in (0, 8):
            continue
        if fnl == 0 or fnl > 512 or usize == 0 or usize > max_uncompressed:
            continue
        name_raw = data[pos + 30 : pos + 30 + fnl]
        data_off = pos + 30 + fnl + exl
        if data_off + csize > len(data):
            continue
        try:
            name = name_raw.decode("utf-8")
        except UnicodeDecodeError:
            try:
                name = name_raw.decode("cp932")
            except UnicodeDecodeError:
                continue
        if any(ord(c) < 0x20 for c in name) or "/" in name or "\\" in name:
            continue
        comp = data[data_off : data_off + csize]
        try:
            payload = comp if method == 0 else zlib.decompress(comp, -15)
        except zlib.error:
            continue
        if len(payload) != usize:
            continue
        if (zlib.crc32(payload) & 0xFFFFFFFF) != crc:
            continue
        key = (name, crc, usize)
        if key in seen:
            continue
        seen.add(key)
        results.append(
            {
                "offset": pos,
                "name": Path(name).name,
                "method": method,
                "compressed_size": csize,
                "size": usize,
                "crc32": crc,
                "sha256": hashlib.sha256(payload).hexdigest(),
                "data": payload,
            }
        )
    return results


def summarize_firmware_headers(data: bytes) -> list[dict]:
    headers = [m.start() for m in re.finditer(b"CommonFwHeader01", data)]
    version_strings = []
    for m in re.finditer(rb"MATSHITABD-MLT [A-Za-z0-9_-]+ {1,12}\d+\.\d{2}", data):
        text = m.group().decode("ascii", errors="replace").strip()
        if text not in version_strings:
            version_strings.append(text)
    return [
        {
            "count": len(headers),
            "offsets": headers,
            "version_strings": version_strings,
        }
    ]


def decode_firmware_header(raw: bytes) -> tuple[bytes, dict]:
    if len(raw) < 0x18:
        raise ValueError(_t("ED header response is too short"))
    key = (raw[0x10] << 8) | raw[0x11]
    plain = bytearray(raw)
    _xor_stream(key, plain, 0, 0x10)
    if bytes(plain[:0x10]) != HDR2_MAGIC:
        raise ValueError(
            _t("Unexpected header magic after decryption: {magic!r}", magic=bytes(plain[:0x10]))
        )
    _xor_stream(key, plain, 0x12, len(plain) - 0x12)
    x = struct.unpack_from(">I", plain, 0x12)[0]
    if 0x12 + x + 4 != len(plain):
        raise ValueError(
            _t("Unexpected header length: x=0x{x:x}, total=0x{total:x}", x=x, total=len(plain))
        )
    stored_cksum = struct.unpack_from(">H", plain, 0x12 + x + 2)[0]
    calc_cksum = _sum16(bytes(plain[0x12 : 0x12 + x + 2]))
    text = bytes(plain)
    product = version = build = pcc = None
    m = re.search(rb"MATSHITABD-MLT ([A-Za-z0-9_-]+)\s+(\d+\.\d{2})(\d{8})PCC\s+([0-9A-Z]+)", text)
    if m:
        model = m.group(1).decode("ascii", errors="replace")
        product = f"MATSHITA BD-MLT {model}"
        version = m.group(2).decode("ascii", errors="replace")
        build = m.group(3).decode("ascii", errors="replace")
        pcc = m.group(4).decode("ascii", errors="replace")
    loader_id = loader_version = None
    m = re.search(rb"MATSHITAUJ260FPRG LDR\s+([0-9A-F]{16})(\d+\.\d{2})", text)
    if m:
        loader_id = m.group(1).decode("ascii", errors="replace")
        loader_version = m.group(2).decode("ascii", errors="replace")
    meta = {
        "product": product,
        "version": version,
        "build": build,
        "pcc": pcc,
        "loader_id": loader_id,
        "loader_version": loader_version,
        "key": f"0x{key:04x}",
        "x": x,
        "size": len(raw),
        "checksum_stored": f"0x{stored_cksum:04x}",
        "checksum_calc": f"0x{calc_cksum:04x}",
        "checksum_ok": stored_cksum == calc_cksum,
    }
    return bytes(plain), meta


def read_active_header(fd: int) -> tuple[bytes, bytes, dict]:
    raw = scsi_vendor_ed_read_info(fd, 0x1000)
    plain, meta = decode_firmware_header(raw)
    return raw, plain, meta


def read_bridge_info(fd: int) -> dict:
    bridge = scsi_read_buffer(fd, mode=0x01, buffer_id=0, offset=0, length=64)
    return {
        "id": bridge[:4].hex(),
        "text": bridge[4:56].split(b"\x00", 1)[0].decode("ascii", errors="replace"),
    }


def read_buffer_descriptor(fd: int) -> dict:
    desc = scsi_read_buffer(fd, mode=0x03, buffer_id=0, offset=0, length=4)
    if len(desc) < 4:
        raise RuntimeError(_t("Buffer descriptor response is too short"))
    cap = (desc[1] << 16) | (desc[2] << 8) | desc[3]
    return {
        "boundary": desc[0],
        "capacity": cap,
        "capacity_hex": f"0x{cap:06X}",
    }


def print_active_header(meta: dict) -> None:
    print(
        _t(
            "Active F/W  : {product} {version} (Build {build}, Loader {loader}, checksum {check})",
            product=meta["product"],
            version=meta["version"],
            build=meta["build"],
            loader=meta["loader_version"],
            check="OK" if meta["checksum_ok"] else "NG",
        )
    )


def print_buffer_descriptor(desc: dict) -> None:
    print(
        _t(
            "Buffer Desc : boundary=2^{boundary} ({boundary_bytes}B), capacity={capacity_hex} ({capacity} bytes)",
            boundary=desc["boundary"],
            boundary_bytes=1 << desc["boundary"],
            capacity_hex=desc["capacity_hex"],
            capacity=desc["capacity"],
        )
    )


def check_drive_model(inq: dict, force: bool) -> None:
    if force:
        return
    if not _is_expected_drive(inq):
        raise RuntimeError(
            _t(
                "Drive mismatch! Expected {vendor} {product}, got {got_vendor} {got_product} (use --force to override)",
                vendor=EXPECTED_VENDOR,
                product=EXPECTED_PRODUCT,
                got_vendor=inq["vendor"],
                got_product=inq["product"],
            )
        )


def open_device(dev: str) -> int:
    if IS_WINDOWS:
        return _win_open(dev)
    return os.open(dev, os.O_RDWR)


def close_device(fd: int) -> None:
    if IS_WINDOWS:
        _win_close(fd)
    else:
        os.close(fd)


def find_device(device: str | None) -> str:
    if device:
        return device
    if IS_WINDOWS:
        drives = _WIN_KERNEL32.GetLogicalDrives()
        for i in range(26):
            if drives & (1 << i):
                letter = chr(ord("A") + i)
                root = f"{letter}:\\"
                if _WIN_KERNEL32.GetDriveTypeW(root) == 5:
                    path = f"\\\\.\\{letter}:"
                    try:
                        fd = open_device(path)
                        inq = scsi_inquiry(fd)
                        close_device(fd)
                        if _is_expected_drive(inq):
                            return path
                    except Exception:
                        try:
                            close_device(fd)
                        except Exception:
                            pass
        raise RuntimeError(_t("No matching drive found"))
    for path in sorted(glob.glob("/dev/sg*")):
        try:
            fd = open_device(path)
            inq = scsi_inquiry(fd)
            close_device(fd)
            if _is_expected_drive(inq):
                return path
        except Exception:
            try:
                close_device(fd)
            except Exception:
                pass
    raise RuntimeError(_t("No matching drive found"))


def _xor_stream(key: int, buf: bytearray, offset: int, length: int) -> None:
    prev = key & 0xFFFF
    n = 0
    while length > 0:
        t = (-3 * prev) & 0xFFFFFFFF
        s = t & 0xFFFF
        if s == 0:
            t = 0xA986
            s = 0xA986
        d2 = t & 0xA996
        s14 = (s >> 14) & 1
        s0 = s & 1
        t0 = t & 1
        if (not s14) or (s14 and not s0 and t0):
            d2 |= 0x4000
        if (s >> 5) & 1:
            d2 |= 0x1000
        if (s >> 3) & 1:
            d2 |= 0x0400
        if not ((s >> 9) & 1):
            d2 |= 0x0200
        if (s >> 9) & 1:
            d2 |= 0x0040
        if not ((s >> 5) & 1):
            d2 |= 0x0020
        if not ((s >> 3) & 1):
            d2 |= 0x0008
        if s14:
            d2 |= 0x0001
        if length >= 2:
            buf[offset] ^= (d2 >> 8) & 0xFF
            buf[offset + 1] ^= d2 & 0xFF
            offset += 2
            length -= 2
        elif length >= 1:
            buf[offset] ^= (d2 >> 8) & 0xFF
            length -= 1
        prev = d2


def _is_expected_drive(inq: dict) -> bool:
    vendor = inq.get("vendor", "")
    product = inq.get("product", "")
    return "MATSHITA" in vendor.upper() and "UJ260" in product.upper()


def cmd_info(args: argparse.Namespace) -> int:
    dev = find_device(args.device)
    fd = open_device(dev)
    try:
        inq = scsi_inquiry(fd)
        print(_t("Device      : {dev}", dev=dev))
        print(_t("Vendor      : {vendor}", vendor=inq["vendor"]))
        print(_t("Product     : {product}", product=inq["product"]))
        print(_t("Revision    : {revision}", revision=inq["revision"]))
        print(_t("Build       : {build}", build=inq["build"]))

        try:
            _ed_raw, _plain, hdr_meta = read_active_header(fd)
            print_active_header(hdr_meta)
        except Exception as e:
            print(_t("Active F/W  : (ED header read failed: {err})", err=e))

        try:
            bridge_info = read_bridge_info(fd)
            print(_t("USB Bridge  : [{id}] {text}", id=bridge_info["id"], text=bridge_info["text"]))
        except ScsiError as e:
            print(_t("USB Bridge  : (not available: {err})", err=e))

        try:
            print_buffer_descriptor(read_buffer_descriptor(fd))
        except (ScsiError, RuntimeError) as e:
            print(_t("Buffer Desc : (not available: {err})", err=e))
    finally:
        close_device(fd)
    return 0


def cmd_update(args: argparse.Namespace) -> int:
    dev = find_device(args.device)
    fd = open_device(dev)
    try:
        inq = scsi_inquiry(fd)
        print(_t("Device      : {dev}", dev=dev))
        print(_t("Revision    : {revision} (Build {build})", revision=inq["revision"], build=inq["build"]))
        print(_t("Sending 0xED 01 (update mode)..."))
        scsi_vendor_ed_prepare(fd, 1)
        time.sleep(2.0)
        try:
            inq_after = scsi_inquiry(fd)
            print(
                _t(
                    "Revision now: {revision} (Build {build})",
                    revision=inq_after["revision"],
                    build=inq_after["build"],
                )
            )
        except Exception as e:
            print(_t("INQUIRY after 0xED 01 failed: {err}", err=e))
    finally:
        try:
            scsi_vendor_ed_prepare(fd, 0)
            time.sleep(0.5)
        except Exception:
            pass
        close_device(fd)
    return 0


def hexdump(data: bytes, max_bytes: int = 128) -> str:
    lines = []
    for off in range(0, min(len(data), max_bytes), 16):
        chunk = data[off : off + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        asciipart = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:08x}  {hexpart:<47}  {asciipart}")
    if len(data) > max_bytes:
        lines.append(_t("  ... ({count} more bytes)", count=len(data) - max_bytes))
    return "\n".join(lines)


def _find_usb_device_dir(dev: str) -> str | None:
    name = os.path.basename(dev)
    base = Path(f"/sys/class/scsi_generic/{name}/device")
    try:
        real = base.resolve()
    except OSError:
        return None
    for path in (real, *real.parents):
        if (path / "idVendor").exists():
            return str(path)
    return None


def _usb_reset_linux(usb_dir: str) -> None:
    auth = Path(usb_dir) / "authorized"
    auth.write_text("0")
    time.sleep(1.0)
    auth.write_text("1")
    time.sleep(2.0)


def _scsi_stop_start(fd: int) -> None:
    try:
        sg_io(fd, [0x1B, 0, 0, 0, 0x00, 0], SG_DXFER_NONE, timeout_ms=60000)
    except ScsiError:
        pass
    time.sleep(1.0)
    sg_io(fd, [0x1B, 0, 0, 0, 0x01, 0], SG_DXFER_NONE, timeout_ms=60000)
    time.sleep(1.0)


def cmd_read(args: argparse.Namespace) -> int:
    if args.method != "rb" and (args.mode is not None or args.buffer_id is not None):
        raise ValueError(_t("--mode and --buffer-id are only valid with -m rb"))
    if args.method == "ed" and any(
        v is not None for v in (args.offset, args.chunk_size)
    ):
        raise ValueError(_t("--offset and --chunk-size are not valid with -m ed"))

    dev = find_device(args.device)
    fd = open_device(dev)
    try:
        out = bytearray()
        if args.method == "rb":
            mode = 0x01 if args.mode is None else args.mode
            buffer_id = 0x00 if args.buffer_id is None else args.buffer_id
            offset = 0 if args.offset is None else args.offset
            chunk_size = 0x400 if args.chunk_size is None else args.chunk_size
            remaining = args.size
            while remaining > 0:
                chunk = min(remaining, chunk_size)
                data = scsi_read_buffer(fd, mode, buffer_id, offset, chunk)
                out.extend(data)
                if len(data) < chunk:
                    break
                offset += len(data)
                remaining -= len(data)
        elif args.method == "e8":
            offset = 0 if args.offset is None else args.offset
            chunk_size = 0x400 if args.chunk_size is None else args.chunk_size
            remaining = args.size
            while remaining > 0:
                chunk = min(remaining, chunk_size)
                data = scsi_vendor_e8_read(fd, offset, chunk)
                out.extend(data)
                if len(data) < chunk:
                    break
                offset += len(data)
                remaining -= len(data)
        elif args.method == "ed":
            data = scsi_vendor_ed_read_info(fd, args.size)
            out.extend(data)

        raw = bytes(out)
        print(_t("Read {size} bytes via method={method}", size=len(raw), method=args.method))
        print(hexdump(raw, max_bytes=128))
        if args.output:
            Path(args.output).write_bytes(raw)
            print(_t("Saved to {path}", path=args.output))
    finally:
        close_device(fd)
    return 0


DEFAULT_UPDATER_URL = "https://drv.oemdrivers.com/optical-matshita-bd-mlt-uj260af/EP0000600507.EXE"


def download_updater(url: str, dest: Path) -> None:
    subprocess.run(
        ["curl", "-L", "-o", str(dest), url],
        check=True,
    )


def fetch_firmware_from_updater(url: str, output: Path) -> Path:
    import zipfile

    with tempfile.TemporaryDirectory() as tmpdir:
        downloaded = Path(tmpdir) / "updater_download"
        download_updater(url, downloaded)
        candidates = [downloaded]
        if zipfile.is_zipfile(downloaded):
            with zipfile.ZipFile(downloaded) as zf:
                for member in zf.namelist():
                    if member.lower().endswith(".exe"):
                        target = Path(tmpdir) / Path(member).name
                        with zf.open(member) as src, target.open("wb") as dst:
                            dst.write(src.read())
                        candidates.append(target)
        last_error = None
        for candidate in candidates:
            try:
                hdr1, hdr2, blocks, desc = load_firmware_image(candidate)
                out_bytes = hdr1 + hdr2 + blocks
                output.write_bytes(out_bytes)
                print(_t("Extracted: {desc}", desc=desc))
                print(_t("  total  : {size} bytes -> {path}", size=len(out_bytes), path=output))
                return output
            except Exception as e:
                last_error = e
        raise RuntimeError(_t("Could not extract firmware from downloaded updater: {err}", err=last_error))


def prepare_drive(fd: int) -> None:
    try:
        sg_io(fd, [0x1B, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0], SG_DXFER_NONE, timeout_ms=60000)
    except ScsiError as e:
        print(_t("  warning: 1B failed: {err}", err=e))
    time.sleep(0.1)
    try:
        sg_io(fd, [0x4A, 0x01, 0, 0, 0x10, 0, 0, 0, 0x08, 0, 0, 0], SG_DXFER_FROM_DEV, read_len=8, timeout_ms=60000)
    except ScsiError as e:
        print(_t("  warning: 4A failed: {err}", err=e))
    time.sleep(0.1)
    try:
        scsi_vendor_ed_prepare(fd, 1)
    except ScsiError as e:
        print(_t("  warning: ED prepare failed: {err}", err=e))
    time.sleep(2.0)
    for _ in range(5):
        time.sleep(0.1)
        scsi_test_unit_ready(fd)


def upload_image(fd: int, hdr1: bytes, hdr2: bytes, blocks: bytes, verify: bool = True, retries: int = 3) -> None:
    header = hdr1 + hdr2
    for attempt in range(retries):
        try:
            scsi_vendor_ea_write(fd, 0, header)
            if verify and scsi_vendor_e8_read(fd, 0, HDR2_LEN) != hdr2:
                raise RuntimeError(_t("hdr2 read-back mismatch"))
            break
        except Exception as e:
            if attempt + 1 == retries:
                raise
            time.sleep(0.5)

    num_blocks = len(blocks) // BLOCK_SIZE
    for i in range(num_blocks):
        chunk = blocks[i * BLOCK_SIZE : (i + 1) * BLOCK_SIZE]
        off = HDR2_LEN + i * BLOCK_SIZE
        for attempt in range(retries):
            try:
                scsi_vendor_ea_write(fd, off, hdr1 + chunk)
                if verify and scsi_vendor_e8_read(fd, off, BLOCK_SIZE) != chunk:
                    raise RuntimeError(_t("block {index} read-back mismatch", index=i))
                break
            except Exception as e:
                if attempt + 1 == retries:
                    raise
                time.sleep(0.2)
        if (i + 1) % 64 == 0 or i + 1 == num_blocks:
            pct = (i + 1) * 100 // num_blocks
            print(
                _t("  Progress: {done}/{total} ({percent}%)", done=i + 1, total=num_blocks, percent=pct),
                flush=True,
            )


TRANSPORT_SIZE = 0x30 + 0x154 + 0x13A000


def _sum16(data: bytes) -> int:
    total = 0
    for i in range(0, len(data) - 1, 2):
        total = (total + (data[i] << 8) + data[i + 1]) & 0xFFFF
    if len(data) % 2:
        total = (total + (data[-1] << 8)) & 0xFFFF
    return total


def load_firmware_image(path: Path) -> tuple[bytes, bytes, bytes, str]:
    data = path.read_bytes()
    if path.suffix.lower() == ".exe":
        marker = data.find(b"MATSHITA BD-MLT")
        if marker < 0:
            raise ValueError(_t("Firmware marker not found in {path}", path=path))
        blob = data[marker : marker + TRANSPORT_SIZE]
    else:
        if len(data) < HDR1_LEN + HDR2_LEN + BLOCK_SIZE:
            raise ValueError(
                _t(
                    "Input too small: {size} bytes, expected at least {expected}",
                    size=len(data),
                    expected=HDR1_LEN + HDR2_LEN + BLOCK_SIZE,
                )
            )
        blob = data
    hdr1 = blob[:HDR1_LEN]
    hdr2 = blob[HDR1_LEN : HDR1_LEN + HDR2_LEN]
    blocks = blob[HDR1_LEN + HDR2_LEN :]
    if len(blocks) % BLOCK_SIZE:
        raise ValueError(
            _t("Invalid firmware block payload length: {length}", length=len(blocks))
        )
    desc = f"{path.name} ({len(blob)} bytes)"
    return hdr1, hdr2, blocks, desc


def prepare_firmware(hdr1: bytes, hdr2: bytes, blocks: bytes) -> tuple[bytes, bytes, bytes, dict]:
    meta = {
        "block_count": len(blocks) // BLOCK_SIZE,
        "key": 0,
        "x": 0,
        "n": 0,
        "hdr2_checksum_stored": 0,
        "hdr2_checksum_patched": 0,
        "hdr1_total_static": len(hdr1),
        "hdr1_total": len(hdr1),
        "hdr1_checksum": 0,
    }
    return hdr1, hdr2, blocks, meta


def cmd_write(args: argparse.Namespace) -> int:
    if getattr(args, "download", False):
        url = getattr(args, "url", None) or DEFAULT_UPDATER_URL
        with tempfile.TemporaryDirectory() as tmpdir:
            extracted = Path(tmpdir) / "firmware.bin"
            fetch_firmware_from_updater(url, extracted)
            hdr1, hdr2, blocks, desc = load_firmware_image(extracted)
            hdr1, hdr2, blocks, meta = prepare_firmware(hdr1, hdr2, blocks)
            args._prefetched = (hdr1, hdr2, blocks, desc, meta)
    if not getattr(args, "input", None) and not getattr(args, "_prefetched", None):
        raise ValueError(_t("Provide an input firmware/updater path, or use --download"))
    if getattr(args, "_prefetched", None):
        hdr1, hdr2, blocks, desc, meta = args._prefetched
        num_blocks = meta["block_count"]
    else:
        hdr1, hdr2, blocks, desc = load_firmware_image(Path(args.input))
        hdr1, hdr2, blocks, meta = prepare_firmware(hdr1, hdr2, blocks)
        num_blocks = meta["block_count"]
    dev = find_device(args.device)
    fd = open_device(dev)
    try:
        inq = scsi_inquiry(fd)
        print(
            _t(
                "Target drive   : {dev} -> {vendor} {product} (rev {revision})",
                dev=dev,
                vendor=inq["vendor"],
                product=inq["product"],
                revision=inq["revision"],
            )
        )
        print(_t("Firmware image : {desc}", desc=desc))
        print(
            _t(
                "  hdr1={hdr1}B hdr2={hdr2}B blocks={blocks}x{block}B",
                hdr1=len(hdr1),
                hdr2=len(hdr2),
                blocks=num_blocks,
                block=BLOCK_SIZE,
            )
        )
        print(
            _t(
                "  hdr2 key=0x{key:04x} X=0x{x:x} N={n} cksum=0x{stored:04x}->0x{patched:04x}",
                key=meta["key"],
                x=meta["x"],
                n=meta["n"],
                stored=meta["hdr2_checksum_stored"],
                patched=meta["hdr2_checksum_patched"],
            )
        )
        print(
            _t(
                "  hdr1 total=0x{static:04x}->0x{total:04x} sum8=0x{sum8:02x}",
                static=meta["hdr1_total_static"],
                total=meta["hdr1_total"],
                sum8=meta["hdr1_checksum"],
            )
        )

        check_drive_model(inq, args.force)

        if not args.confirm_flash:
            print(_t("\n[DRY-RUN] No write commands sent. Pass --confirm-flash to actually flash the drive."))
            print(_t("Planned sequence:"))
            print("  1. 1B 00 00 00 02 ... / 4A 01 00 00 10 ... / TUR")
            print("  2. ED 01 00 00 00 00 01 00 00 00 00 3C (prepare + 2s sleep)")
            print(
                _t(
                    "  3. EA write offset 0 len 0x{length:x} (hdr1+hdr2), then E8 read-back",
                    length=len(hdr1) + len(hdr2),
                )
            )
            print(
                _t(
                    "  4. {blocks} x EA write offset (0x{offset:x}+i*0x{block:x}) len 0x{length:x}, then E8 read-back",
                    blocks=num_blocks,
                    offset=HDR2_LEN,
                    block=BLOCK_SIZE,
                    length=len(hdr1) + BLOCK_SIZE,
                )
            )
            if not args.skip_finalize:
                print(_t("  5. F5 ... byte[11]=0x00 (finalize, same as the official updater)"))
            return 0

        print(_t("Step 1/3: Preparing drive..."))
        prepare_drive(fd)
        print(_t("Step 2/3: Uploading firmware..."))
        upload_image(fd, hdr1, hdr2, blocks, verify=not args.no_verify, retries=args.retries)
        if args.skip_finalize:
            print(_t("Skipping finalize (--skip-finalize). Firmware upload complete."))
        else:
            print(_t("Step 3/3: Finalizing firmware..."))
            try:
                scsi_vendor_f5(fd, FINALIZE_ARG)
                print(_t("Finalize sent. Drive may reset/re-enumerate."))
            except Exception as e:
                print(_t("Finalize returned error (device may be resetting): {err}", err=e))
        print(_t("Done."))
    finally:
        try:
            scsi_vendor_ed_prepare(fd, 0)
            time.sleep(0.5)
        except Exception:
            pass
        close_device(fd)
    return 0


def cmd_fetch(args: argparse.Namespace) -> int:
    url = args.url or DEFAULT_UPDATER_URL
    output = Path(args.output)
    fetch_firmware_from_updater(url, output)
    return 0


def cmd_eject(args: argparse.Namespace) -> int:
    dev = find_device(args.device)
    fd = open_device(dev)
    try:
        inq = scsi_inquiry(fd)
        print(_t("Device      : {dev}", dev=dev))
        print(_t("Vendor      : {vendor}", vendor=inq["vendor"]))
        print(_t("Product     : {product}", product=inq["product"]))
        check_drive_model(inq, args.force)
        print(_t("Ejecting tray..."))
        sg_io(fd, [0x1B, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0], SG_DXFER_NONE, timeout_ms=60000)
        print(_t("Tray ejected."))
    finally:
        close_device(fd)
    return 0


def cmd_reboot(args: argparse.Namespace) -> int:
    dev = find_device(args.device)
    usb_dir = _find_usb_device_dir(dev) if not IS_WINDOWS else None
    if getattr(args, "usb_reset", False) and usb_dir is not None:
        print(_t("Device      : {dev}", dev=dev))
        print(_t("Rebooting drive (USB reset)..."))
        _usb_reset_linux(usb_dir)
        print(_t("USB reset done. Device may have re-enumerated; run 'info' to confirm."))
        return 0
    if getattr(args, "usb_reset", False) and usb_dir is None:
        print(_t("USB device path for {dev} not found; using SCSI reset.", dev=dev))
    fd = open_device(dev)
    try:
        inq = scsi_inquiry(fd)
        print(_t("Device      : {dev}", dev=dev))
        print(_t("Vendor      : {vendor}", vendor=inq["vendor"]))
        print(_t("Product     : {product}", product=inq["product"]))
        check_drive_model(inq, args.force)
        print(_t("Rebooting drive (SCSI stop/start)..."))
        _scsi_stop_start(fd)
        print(_t("SCSI reset done. Drive may need a power cycle to fully re-enumerate."))
    finally:
        close_device(fd)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = LocalizedArgumentParser(description=_t("BRXL-PC6VU2 (MATSHITA UJ260AF) USB/SCSI Firmware Tool"))
    p.add_argument("-d", "--device", help=_t("Drive path (default: auto-detect /dev/sg* on Linux, optical drives on Windows)"))
    sub = p.add_subparsers(dest="cmd", required=True)

    sp_info = sub.add_parser("info", help=_t("Show drive, USB bridge, and buffer descriptor info"))
    sp_info.set_defaults(func=cmd_info)

    sp_upd = sub.add_parser(
        "update", help=_t("Send 0xED 01 to enter update mode / activate firmware update")
    )
    sp_upd.set_defaults(func=cmd_update)

    sp_read = sub.add_parser("read", help=_t("Read buffer/info data from drive via USB/SCSI"))
    sp_read.add_argument(
        "-m", "--method", choices=["rb", "e8", "ed"], default="rb",
        help=_t("Read command: rb (0x3C), e8 (0xE8), ed (0xED)"),
    )
    sp_read.add_argument(
        "--mode", type=lambda x: int(x, 0), default=None,
        help=_t("READ BUFFER (0x3C) mode, rb only (default: 0x01)"),
    )
    sp_read.add_argument(
        "--buffer-id", type=lambda x: int(x, 0), default=None,
        help=_t("READ BUFFER (0x3C) buffer ID, rb only (default: 0x00)"),
    )
    sp_read.add_argument(
        "--offset", type=lambda x: int(x, 0), default=None,
        help=_t("Start offset, rb/e8 only (default: 0x00)"),
    )
    sp_read.add_argument("--size", type=lambda x: int(x, 0), default=64, help=_t("Bytes to read"))
    sp_read.add_argument(
        "--chunk-size", type=lambda x: int(x, 0), default=None,
        help=_t("Chunk size per CDB, rb/e8 only (default: 0x400)"),
    )
    sp_read.add_argument("-o", "--output", help=_t("Save read bytes to file"))
    sp_read.set_defaults(func=cmd_read)

    sp_fetch = sub.add_parser(
        "fetch",
        help=_t("Download the official updater with curl and extract firmware .bin"),
    )
    sp_fetch.add_argument(
        "--url", default=None, help=_t("Updater URL (default: official UJ260AF 1.01)")
    )
    sp_fetch.add_argument("-o", "--output", required=True, help=_t("Output .bin path"))
    sp_fetch.set_defaults(func=cmd_fetch)


    sp_wr = sub.add_parser("write", help=_t("Write firmware to drive (defaults to dry-run)"))
    sp_wr.add_argument("input", nargs="?", help=_t("Path to UJ260AF_*.exe or firmware .bin (optional with --download)"))
    sp_wr.add_argument(
        "--confirm-flash", action="store_true",
        help=_t("Actually perform flash write (otherwise dry-run)"),
    )
    sp_wr.add_argument(
        "--force", action="store_true",
        help=_t("Bypass drive model check (dangerous)"),
    )
    sp_wr.add_argument("--no-verify", action="store_true", help=_t("Skip E8 read-back verification"))
    sp_wr.add_argument("--retries", type=int, default=3, help=_t("Transfer retry count (default: 3)"))
    sp_wr.add_argument(
        "--skip-finalize", action="store_true",
        help=_t("Do not send F5 finalize after upload"),
    )
    sp_wr.add_argument("--download", action="store_true", help=_t("Download updater with curl and extract firmware before writing"))
    sp_wr.add_argument("--url", default=None, help=_t("Updater URL used with --download"))
    sp_wr.set_defaults(func=cmd_write)

    sp_ej = sub.add_parser("eject", help=_t("Eject the drive tray"))
    sp_ej.add_argument("--force", action="store_true", help=_t("Bypass drive model check"))
    sp_ej.set_defaults(func=cmd_eject)

    sp_rb = sub.add_parser("reboot", help=_t("Reboot/re-enumerate the drive"))
    sp_rb.add_argument("--force", action="store_true", help=_t("Bypass drive model check"))
    sp_rb.add_argument(
        "--scsi-only", action="store_true",
        help=_t("Use SCSI stop/start instead of USB reset (Linux)"),
    )
    sp_rb.add_argument(
        "--usb-reset", action="store_true",
        help=_t("Re-enumerate the USB device (Linux)"),
    )
    sp_rb.set_defaults(func=cmd_reboot)

    sp_help = sub.add_parser("help", help=_t("Show this help"))
    sp_help.add_argument("topic", nargs="?", help=_t("Command name"))
    sp_help.set_defaults(func=cmd_help)

    return p


def cmd_help(args: argparse.Namespace) -> int:
    parser = build_parser()
    if getattr(args, "topic", None):
        for action in parser._subparsers._group_actions:
            for choice, subparser in action.choices.items():
                if choice == args.topic:
                    subparser.print_help()
                    return 0
        print(_t("Unknown command: {topic}", topic=args.topic), file=sys.stderr)
        return 1
    parser.print_help()
    return 0


def main() -> int:
    argv = sys.argv[1:]
    command_aliases = {"--info": "info", "--update": "update", "--read": "read", "--fetch": "fetch", "--write": "write", "--eject": "eject", "--reboot": "reboot"}
    argv = [command_aliases.get(token, token) for token in argv]
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as e:
        print(_t("Error: {err}", err=e), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
