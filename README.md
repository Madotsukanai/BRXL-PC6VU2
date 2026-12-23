# BRXL-PC6VU2 (MATSHITA BD-MLT UJ260AF) USB/SCSI Firmware Tool

USB接続された **BUFFALO BRXL-PC6VU2** に対してファームウェア関連の読み込みおよび書き込みを行うツールです。Linux と Windows で動きます。

## コマンド

- `info` (`--info`): ドライブ・USBブリッジ・バッファ記述子を表示します。
- `update` (`--update`): `0xED 01` を送り、更新モードへ移行します。
- `read` (`--read`): `rb` / `e8` / `ed` で読み出しします。
- `fetch` (`--fetch`): 公式アップデータをダウンロードし、ファームウェア `.bin` を抽出します。
- `write` (`--write`): ファームウェアを書き込みます（既定はドライラン）。
- `eject` (`--eject`): トレイを開きます（`0x1B ... 0x02`）。
- `reboot` (`--reboot`): ドライブを再起動します（SCSI 停止→開始。`--usb-reset` で USB 再列挙）。
- `help` (`--help`): ヘルプを表示します。

コマンド名は `info` と `--info` の両方で指定できます。

## 使い方

`LC_ALL` / `LC_MESSAGES` / `LANG` が `ja` で始まる環境では、ヘルプと表示メッセージを日本語にします。それ以外の環境では英語で表示します。

### Windows での実行
1. 管理者としてコマンドプロンプト（または PowerShell）を開きます。
2. Python 3 を用意します。追加のパッケージは不要です。
3. ドライブのパスは自動検出します。

```bat
python brxl_fw_tool.py info
python brxl_fw_tool.py write firmware.bin
python brxl_fw_tool.py write firmware.bin --confirm-flash
```

Windows では `-d` に `/dev/sg*` を渡さないでください。

### ファームウェアの取得

```bash
# 公式アップデータから .bin を抽出
python3 brxl_fw_tool.py fetch -o firmware.bin

# URL を指定
python3 brxl_fw_tool.py fetch --url https://example.com/updater.exe -o firmware.bin
```

### 書き込み（ドライラン / 実書き込み）

安全のため、既定ではドライラン（送信予定のSCSIコマンド表示のみ）になります。

```bash
# ドライラン
python3 brxl_fw_tool.py write firmware.bin

# 実書き込み
python3 brxl_fw_tool.py write firmware.bin --confirm-flash

# ダウンロードしてそのまま書き込み
python3 brxl_fw_tool.py write --download --confirm-flash
```

### その他のコマンド

```bash
python3 brxl_fw_tool.py info
python3 brxl_fw_tool.py update
python3 brxl_fw_tool.py read -m e8 --size 1024 -o ram_dump.bin
python3 brxl_fw_tool.py eject
python3 brxl_fw_tool.py reboot
python3 brxl_fw_tool.py reboot --usb-reset
```

## 注意

- 書き込みは自己責任です。電源断は厳禁です。
- 更新モードからの復帰には `0xED 00` を使います。
- F5 確定コマンドは公式と同じく `byte[11]=0x00` です。
- `.bin` はファイル全体を読み込みます（公式サイズより大きいカスタムイメージに対応）。
