# vfs491-rs

User-space Linux driver for the Validity Sensors VFS491 (`138a:003d`) and
VFS495 (`138a:003f`) fingerprint readers, written in pure Rust and bridged to
`fprintd` through libfprint 2's built-in `virtual_image` driver.

[English](#english) | [Русский](#русский)

## English

### Overview

`vfs491-rs` is an independent, reverse-engineered userspace implementation of
the Validity VFS491/VFS495 fingerprint sensor protocol. It replaces the proprietary Validity
userspace stack (which links the obsolete OpenSSL 0.9.8) with a small Rust
daemon and connects the sensor to the standard Linux fingerprint stack
(`fprintd` + `libfprint`).

### Supported hardware

- **Sensors:** Validity Sensors VFS491 (`USB 138a:003d`) and VFS495
  (`USB 138a:003f`, experimental)
- **Tested on:** HP EliteBook 2570p (Arch Linux)
- **Expected compatible laptops:** HP EliteBook 8470p / 8570p (same VFS491
  sensor family and USB protocol); VFS495 uses the shared Falcon protocol,
  patch blobs, TLS suites/keys and frame layout verified in the vendor binary
- **Auto-detection:** with no `--device` flag the driver scans the USB bus for
  vendor `138a`; PID `003d` selects VFS491 and PID `003f` selects VFS495. If no
  supported sensor is present it exits with a clear error. `--device
  vfs491|vfs495` remains available as a manual override (debugging or multiple
  attached sensors).

### Architecture

- **Device profiles and auto-detection:** `src/device.rs` holds `DeviceProfile`
  for VFS491 (default) and VFS495 (PID, EFI resource mapping, frame geometry,
  layout/permutation tables and quirks). Commands auto-detect the profile from
  the USB bus unless `--device` is supplied.
- **Pure Rust USB/protocol stack:** USB bulk endpoints, firmware patch
  download, the Validity custom SSLv3/TLS 1.0-like handshake (RSA, AES-CBC,
  vendor MAC, MD5/SHA-1 PRF), SPI EAT parsing/decryption, finger-state polling
  and swipe capture are implemented in `src/` without OpenSSL, libssl or any
  vendor binary at runtime.
- **libfprint 2 `virtual_image` bridge:** `vfs491-rs daemon` connects to the
  Unix socket created by libfprint's `virtual_image` driver. For each image
  request it performs one sensor capture, reconstructs a normalized 200-pixel
  wide grayscale PGM raster in memory, and streams the `[width][height][pixels]`
  frame to libfprint. `fprintd` then performs enrollment and verification
  through its normal D-Bus API. The daemon reconnects when a client closes the
  socket and sends a retry status to libfprint when a capture attempt fails.
- **Raw swipe capture pipeline:** the raw path runs the vendor prelude assets
  (`E13` warmup, calibration/run patches and config commands), then plaintext
  capture is tried first and retried with a runtime AES-CBC security blob if
  the sensor rejects it. While waiting it polls `GetFingerState` and drains
  EP `0x82`, then splits 208/272/288-byte frames, filters
  inactive/background and stationary rows, and resamples the active raster to
  at most 300 rows.
- **No proprietary blobs in the repository:** firmware patch images and print
  configuration blobs are extracted by the user from the official HP package
  with `scripts/extract_assets.py` and installed separately with restrictive
  permissions.
- **Systemd sandboxing:** `contrib/vfs491-rs.service` runs the daemon with
  `ProtectSystem=strict`, `ProtectHome=yes`,
  `ReadOnlyPaths=/var/lib/vfs491-rs`,
  `StateDirectoryMode=0700`, `PrivateTmp=true`, `NoNewPrivileges=true` and a
  system-call filter. `contrib/fprintd.service.d/vfs491-rs.conf` enables the
  `virtual_image` driver allowlist, creates `/run/vfs491-rs` with mode `0700`
  and sets `UMask=0177` so the bridge socket is accessible only to root (both
  `fprintd` and `vfs491-rs` run as root).

### Requirements

- Arch Linux (or a similar systemd distribution) with `fprintd` and
  `libfprint` 2 (tested with `fprintd 1.94.5` / `libfprint 1.94.100`)
- Stable Rust toolchain and Cargo
- Python 3 (standard library only) for `scripts/extract_assets.py`
- `rpm2cpio` and `cpio` only when extracting from an RPM package
- An official HP SoftPaq / Validity Sensor package for VFS491 or VFS495 (for
  example `sp84530.tar`, `Validity-Sensor-Setup*.rpm`, an extracted directory,
  or the `validity-sensor` binary)

### Build

```bash
RUSTFLAGS="-D warnings" cargo build --release
sudo install -Dm755 target/release/vfs491-rs /usr/local/bin/vfs491-rs
```

Run the checks before installing:

```bash
cargo fmt -- --check
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
cargo audit
```

GitHub Actions CI (`.github/workflows/ci.yml`) runs `cargo test --locked`,
`cargo clippy --all-targets --locked -- -D warnings` and `cargo audit` on every
push and pull request; `libusb-1.0-0-dev` and `pkg-config` are installed for the
build.

#### Arch Linux package

The repository ships `contrib/arch/PKGBUILD` and `.SRCINFO` (ready for AUR).
Build and install locally with:

```bash
git clone https://github.com/NablaShell/vfs491-rs.git
cd vfs491-rs/contrib/arch
makepkg -si
```

The package installs the binary, systemd unit and drop-in, udev rule and the
asset extractor at `/usr/share/vfs491-rs/extract_assets.py`. `python` is a hard
dependency; `rpm-tools` and `cpio` are optional dependencies used only when
extracting assets from an RPM package.

A prebuilt `vfs491-rs-x86_64-unknown-linux-gnu.tar.gz` binary, the systemd
unit and the udev rule are also attached to the GitHub Releases page. External
HP assets still have to be extracted as described below.

The release profile in `Cargo.toml` is tuned for a compact stripped binary:
`opt-level = "z"`, LTO, `codegen-units = 1`, `strip = true` and
`panic = "abort"`. Because release panics abort, the runtime and parsers use
`Result`-based error propagation, checked/saturating arithmetic and fallible
numeric conversions instead of `unwrap()`/`expect()` or unchecked indexing.

### CLI commands

By default every command scans the USB bus for a supported Validity sensor
(vendor `138a`): PID `003d` automatically selects VFS491, PID `003f` selects
VFS495, and neither present produces a clear "no supported Validity
fingerprint sensor found" error. `--device vfs491|vfs495` is an optional
manual override for debugging or when multiple supported sensors are attached;
`--vid` / `--pid` remain available (defaults `138a` / auto-detected; an explicit
`--pid` must match the selected/detected profile) along with optional `--bus` /
`--address` selectors. `init`, `capture-pgm` and `daemon` also accept
`--verbose`. The VFS495 profile (`138a:003f`) is experimental; both sensors
share the same patch blobs, TLS suites/keys and frame layout in the vendor
4.5-118 binary, with EFI resource `0x6e` (vs `0x68`) for firmware `04.60`.

- `vfs491-rs probe` — print USB descriptors, interfaces/endpoints, the raw
  `GET_DESCRIPTOR(Device)` fields and plaintext `GetVersion`/`VersionInfo`
  diagnostics.
- `vfs491-rs init [--assets-dir DIR] [--patch1 FILE] [--patch2 FILE] [--patch LEGACY_FILE] [--verbose]`
  — validate `patch1.bin` / `patch2.bin`, run cold init, parse the SPI EAT and
  decrypt partition `0xd`, then perform the RSA TLS handshake. `--patch1` and
  `--patch2` override files from `--assets-dir`; `--patch` is a legacy alias
  for `--patch1`.
- `vfs491-rs capture-pgm --assets-dir DIR [-o FILE] [--print-config FILE] [--timeout SEC] [--param8 HEX] [--mode HEX] [--encrypt-fp] [--verbose]`
  — capture one swipe and write a grayscale PGM (default `fingerprint.pgm`,
  timeout 15 s). Without `--print-config` it runs the raw vendor swipe prelude
  from `capture/`; `--param8` / `--mode` override the last capture stage header,
  and `--encrypt-fp` forces the runtime security blob.
- `vfs491-rs daemon --assets-dir DIR [--socket PATH] [--print-config FILE] [--timeout SEC] [--encrypt-fp] [--verbose]`
  — serve libfprint's `virtual_image` Unix socket (default
  `/run/vfs491-rs/virtual-image.sock`, 60 s per swipe), reconnecting after
  client disconnects and reporting retry status on capture failures.

### Installation

#### 1. Extract and install the external assets

The repository does not contain proprietary Validity/HP files. Extract them
from the official package supplied by HP:

```bash
python3 scripts/extract_assets.py \
  /path/to/sp84530.tar \
  --capture-configs \
  --out-dir /tmp/vfs491-assets
```

The input may be an HP SoftPaq tar archive, an RPM
(`Validity-Sensor-Setup*.rpm`), an extracted directory, or a raw
`validity-sensor` ELF. `--capture-configs` is required for swipe capture; the
extracted layout contains `patch1.bin`, `patch2.bin` and `capture/`. On Arch
Linux the script is also installed as
`/usr/share/vfs491-rs/extract_assets.py`; RPM extraction additionally requires
`rpm2cpio` (`rpm-tools`) and `cpio`.

Install the assets under `/var/lib/vfs491-rs/assets` with root-only
permissions (`0700` directories, `0600` files, `root:root`):

```bash
sudo install -d -m 0700 -o root -g root /var/lib/vfs491-rs /var/lib/vfs491-rs/assets
sudo cp -a /tmp/vfs491-assets/. /var/lib/vfs491-rs/assets/
sudo chown -R root:root /var/lib/vfs491-rs/assets
sudo find /var/lib/vfs491-rs/assets -type d -exec chmod 0700 {} +
sudo find /var/lib/vfs491-rs/assets -type f -exec chmod 0600 {} +
```

Remove the temporary extraction directory when done:

```bash
rm -rf /tmp/vfs491-assets
```

#### 2. Install the systemd service and fprintd drop-in

```bash
sudo install -Dm644 contrib/vfs491-rs.service /etc/systemd/system/vfs491-rs.service
sudo install -Dm644 contrib/fprintd.service.d/vfs491-rs.conf \
  /etc/systemd/system/fprintd.service.d/vfs491-rs.conf
sudo install -Dm644 contrib/99-vfs491-rs.rules \
  /usr/lib/udev/rules.d/99-vfs491-rs.rules
sudo udevadm control --reload
sudo udevadm trigger --subsystem-match=usb --attr-match=idVendor=138a
sudo systemctl daemon-reload
sudo systemctl enable --now vfs491-rs.service
sudo systemctl restart fprintd.service
```

The udev rule contains entries for both supported PIDs (`138a:003d` VFS491
and `138a:003f` VFS495) and grants local session access (`uaccess`, mode
`0660`) to either sensor for direct `probe` / `capture-pgm` use without root;
the daemon itself still runs as root.

`fprintd.service` is static / D-Bus activated, so do not enable it directly.
Verify the services and the restrictive permissions:

```bash
systemctl status vfs491-rs.service fprintd.service
stat -c '%a %U:%G %n' /var/lib/vfs491-rs /var/lib/vfs491-rs/assets \
  /run/vfs491-rs /run/vfs491-rs/virtual-image.sock
```

Expected result: `/var/lib/vfs491-rs/assets` is `700 root:root` with `600`
files, and `/run/vfs491-rs` / the socket are accessible only to root.

#### 3. Enroll and verify a fingerprint

Enroll a finger (default: right index finger):

```bash
fprintd-enroll
```

Before each swipe, wait for the prompt. Swipe the finger **top-to-bottom** at
a steady, medium speed, and lift the finger completely between passes. Repeat
until `fprintd-enroll` reports completion. Verify the enrolled template:

```bash
fprintd-verify
```

Useful management commands:

```bash
fprintd-list "$USER"
fprintd-delete "$USER"
```

If libfprint reports `Device disabled to prevent overheating.`, stop swiping
and wait for the sensor's thermal budget to recover (or restart
`fprintd.service` with `sudo systemctl restart fprintd.service` to reset the
software thermal state).

#### 4. Enable fingerprint authentication for `sudo` (optional)

`fprintd` provides `/usr/lib/security/pam_fprintd.so`. Edit
`/etc/pam.d/sudo` with `sudoedit /etc/pam.d/sudo` and add the fingerprint line
before the normal password stack:

```pam
#%PAM-1.0
auth       sufficient   pam_fprintd.so
auth       include      system-auth
account    include      system-auth
session    include      system-auth
```

`sufficient` means that a successful fingerprint authentication grants access,
while a failure or unavailable sensor falls back to the normal password
prompt. Keep an existing root shell open while testing, and verify the
configuration with `sudo -k` followed by `sudo -v` so you do not lock yourself
out.

### Security and permissions

- `/var/lib/vfs491-rs/assets` must be owned by `root:root` with mode `0700`
  on directories and `0600` on files.
- The libfprint `virtual_image` socket is created inside `/run/vfs491-rs`
  with directory mode `0700` and `UMask=0177`; only root (`fprintd` and the
  `vfs491-rs` daemon) can connect.
- All parsers for USB replies, TLS records, SPI EAT data, EP `0x82` scanline
  frames and the virtual-image stream validate lengths and return errors for
  malformed or truncated input; runtime code uses `Result` error propagation,
  checked/saturating arithmetic and fallible conversions instead of
  `unwrap()`/`expect()`, unchecked indexing or panic macros.
- Proprietary binaries, certificates, extracted keys, dumps and `.pgm` files
  are excluded from version control via `.gitignore` and are not shipped in
  this repository.

### Troubleshooting

- Probe the sensor directly (auto-detects VFS491/VFS495):
  `sudo /usr/local/bin/vfs491-rs probe`
  To force a profile explicitly: `sudo /usr/local/bin/vfs491-rs probe --device vfs495`
- Test cold initialization:
  `sudo /usr/local/bin/vfs491-rs init --assets-dir /var/lib/vfs491-rs/assets --verbose`
- Capture a test image to a PGM file (it will prompt you before waiting for a
  swipe):
  `sudo /usr/local/bin/vfs491-rs capture-pgm --assets-dir /var/lib/vfs491-rs/assets -o /tmp/fingerprint.pgm`
- Inspect logs:
  `journalctl -u vfs491-rs.service -u fprintd.service -b`
- Make sure no `fprintd-enroll`/`fprintd-verify` process is left waiting
  between attempts; restart `fprintd.service` if the sensor state is stale.

### Security & Code Review

This driver implements a reverse-engineered TLS-wrapped USB protocol from
scratch in Rust (~6,500 lines in `src/`, including unit tests). The crate is
mostly safe Rust with a single `unsafe` call to `libc::poll` in `src/daemon.rs`.
CI runs unit tests, `cargo clippy --all-targets -- -D warnings` and
`cargo audit`, and the daemon runs inside a hardened `systemd` sandbox.
**Independent security audits and code reviews are very welcome**—especially
around the custom TLS handshake, USB packet/record parsing, and frame-stitching
math.

See [SECURITY.md](SECURITY.md) for the threat model, audit scope and private
vulnerability reporting instructions.

### License

Dual-licensed under either of:

- MIT License (`LICENSE-MIT`)
- Apache License, Version 2.0 (`LICENSE-APACHE`)

at your option. See `Cargo.toml` (`license = "MIT OR Apache-2.0"`).

### Disclaimer

This is an independent open-source hardware interoperability project and is not affiliated with, endorsed by, or supported by HP Inc., Validity Sensors, or Synaptics. This driver implements a reverse-engineered protocol solely to enable compatibility with hardware you own. Proprietary firmware patches and vendor assets are not distributed in this repository and must be legally obtained by the user directly from the hardware vendor's official packages. This software is provided "as is", without warranty of any kind.


---

## Русский

### Обзор

`vfs491-rs` — независимый пользовательский драйвер для сканеров отпечатков
пальцев Validity Sensors VFS491 (`138a:003d`) и VFS495 (`138a:003f`),
написанный на чистом Rust и подключаемый к `fprintd` через встроенный драйвер
`virtual_image` из libfprint 2.

### Поддерживаемое оборудование

- **Сенсоры:** Validity Sensors VFS491 (`USB 138a:003d`) и VFS495
  (`USB 138a:003f`, экспериментально)
- **Проверено на:** HP EliteBook 2570p (Arch Linux)
- **Ожидаемо совместимые ноутбуки:** HP EliteBook 8470p / 8570p (то же
  семейство сенсоров VFS491 и USB-протокол); VFS495 использует общий
  Falcon-протокол, патчи, TLS-наборы/ключи и геометрию кадров из бинарника
  производителя
- **Автоопределение:** без флага `--device` драйвер сканирует USB-шину на
  наличие вендора `138a`: PID `003d` выбирает VFS491, PID `003f` — VFS495.
  Если поддерживаемый сенсор не найден, команда завершается с понятной
  ошибкой. `--device vfs491|vfs495` остаётся ручным переопределением
  (отладка или несколько подключённых сенсоров).

### Архитектура

- **Профили устройств и автоопределение:** `src/device.rs` содержит
  `DeviceProfile` для VFS491 (по умолчанию) и VFS495 (PID, EFI-ресурс,
  геометрия кадров, таблицы раскладки/перестановок и особенности). Команды
  автоматически определяют профиль по USB-шине, если не задан `--device`.
- **Чистый Rust для USB и протокола:** работа с bulk-эндпойнтами USB,
  загрузка патчей прошивки, собственный handshake в стиле SSLv3/TLS 1.0
  (RSA, AES-CBC, MAC производителя, MD5/SHA-1 PRF), разбор и расшифровка SPI
  EAT, опрос состояния пальца и захват свайпа реализованы в `src/` без
  OpenSSL, libssl и проприетарных бинарников в рантайме.
- **Мост `virtual_image` из libfprint 2:** демон `vfs491-rs daemon`
  подключается к UNIX-сокету, который создаёт встроенный драйвер
  `virtual_image` библиотеки libfprint. На каждый запрос изображения он
  выполняет один захват с сенсора, восстанавливает в памяти нормированный
  200-пиксельный по ширине grayscale-растр и передаёт libfprint кадр
  `[width][height][pixels]`. После этого `fprintd` выполняет регистрацию и
  проверку через свой обычный D-Bus API. При закрытии клиентом сокета демон
  переподключается, а при неудачном захвате отправляет libfprint статус
  повтора.
- **Конвейер захвата сырого свайпа:** сырой путь отрабатывает prelude-ассеты
  производителя (прогрев `E13`, калибровочные/рабочие патчи и config-команды),
  затем выполняется попытка plaintext-захвата, которая при отказе сенсора
  повторяется с генерируемым в рантайме AES-CBC security blob. В ожидании
  данные опрашивают `GetFingerState`, параллельно вычитывая EP `0x82`, после
  чего разбирают кадры 208/272/288 байт, отбрасывают неактивные/фоновые и
  неподвижные строки и пересэмплируют активный растр максимум до 300 строк.
- **В репозитории нет проприетарных бинарных данных:** образы патчей
  прошивки и конфигурационные blob-ы извлекаются пользователем из
  официального пакета HP с помощью `scripts/extract_assets.py` и
  устанавливаются отдельно с ограничительными правами.
- **Песочница systemd:** `contrib/vfs491-rs.service` запускает демон с
  `ProtectSystem=strict`, `ProtectHome=yes`,
  `ReadOnlyPaths=/var/lib/vfs491-rs`,
  `StateDirectoryMode=0700`, `PrivateTmp=true`, `NoNewPrivileges=true` и
  фильтром системных вызовов. Drop-in
  `contrib/fprintd.service.d/vfs491-rs.conf` включает allowlist драйвера
  `virtual_image`, создаёт `/run/vfs491-rs` с режимом `0700` и задаёт
  `UMask=0177`, чтобы сокет был доступен только root (и `fprintd`, и
  `vfs491-rs` работают от root).

### Требования

- Arch Linux (или похожий дистрибутив с systemd), `fprintd` и `libfprint` 2
  (проверено на `fprintd 1.94.5` / `libfprint 1.94.100`)
- Стабильный тулчейн Rust и Cargo
- Python 3 (только стандартная библиотека) для `scripts/extract_assets.py`
- `rpm2cpio` и `cpio` — только при извлечении из RPM-пакета
- Официальный пакет HP SoftPaq / Validity Sensor для VFS491 или VFS495
  (например, `sp84530.tar`, `Validity-Sensor-Setup*.rpm`, распакованный
  каталог или бинарник `validity-sensor`)

### Сборка

```bash
RUSTFLAGS="-D warnings" cargo build --release
sudo install -Dm755 target/release/vfs491-rs /usr/local/bin/vfs491-rs
```

Перед установкой выполните проверки:

```bash
cargo fmt -- --check
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
cargo audit
```

GitHub Actions CI (`.github/workflows/ci.yml`) при каждом push и pull request
запускает `cargo test --locked`,
`cargo clippy --all-targets --locked -- -D warnings` и `cargo audit`; для
сборки устанавливаются `libusb-1.0-0-dev` и `pkg-config`.

#### Пакет для Arch Linux

В репозитории лежат `contrib/arch/PKGBUILD` и `.SRCINFO` (готовы для AUR).
Локальная сборка и установка:

```bash
git clone https://github.com/NablaShell/vfs491-rs.git
cd vfs491-rs/contrib/arch
makepkg -si
```

Пакет устанавливает бинарник, systemd-юнит и drop-in, правило udev, а также
скрипт извлечения ассетов в `/usr/share/vfs491-rs/extract_assets.py`. `python`
является обязательной зависимостью; `rpm-tools` и `cpio` — необязательные
зависимости, нужные только для извлечения ассетов из RPM-пакета.

Готовый бинарник `vfs491-rs-x86_64-unknown-linux-gnu.tar.gz`, systemd-юнит и
правило udev также прикреплены к GitHub Releases. Внешние ассеты HP по-прежнему
нужно извлечь вручную, как описано ниже.

Release-профиль в `Cargo.toml` настроен на компактный stripped-бинарник:
`opt-level = "z"`, LTO, `codegen-units = 1`, `strip = true` и
`panic = "abort"`. Поскольку паника в release-сборке аварийно завершает
процесс, рантайм и парсеры используют возврат ошибок через `Result`,
проверяемую/насыщающую арифметику и безопасные числовые преобразования
вместо `unwrap()`/`expect()` или неконтролируемой индексации.

### Команды CLI

По умолчанию каждая команда сканирует USB-шину на поддерживаемый сенсор
Validity (вендор `138a`): PID `003d` автоматически выбирает VFS491, PID
`003f` — VFS495; при отсутствии обоих выдаётся понятная ошибка «no supported
Validity fingerprint sensor found». `--device vfs491|vfs495` — необязательное
ручное переопределение (отладка или несколько поддерживаемых датчиков);
`--vid` / `--pid` также доступны (по умолчанию `138a` / автоопределение;
явный `--pid` должен соответствовать выбранному/определённому профилю), как и
селекторы `--bus` / `--address`. Команды `init`, `capture-pgm` и `daemon`
также принимают `--verbose`. Профиль VFS495 (`138a:003f`) экспериментальный:
в бинарнике 4.5-118 оба датчика используют одинаковые patch-блобы,
TLS-наборы/ключи и геометрию кадров, а EFI-ресурс для прошивки `04.60`
отличается (`0x6e` вместо `0x68`).

- `vfs491-rs probe` — выводит USB-дескрипторы, интерфейсы/эндпойнты, поля
  сырого `GET_DESCRIPTOR(Device)` и диагностику plaintext
  `GetVersion`/`VersionInfo`.
- `vfs491-rs init [--assets-dir DIR] [--patch1 FILE] [--patch2 FILE] [--patch LEGACY_FILE] [--verbose]`
  — проверяет `patch1.bin` / `patch2.bin`, выполняет холодную инициализацию,
  разбор SPI EAT и расшифровку раздела `0xd`, затем RSA TLS handshake.
  `--patch1` и `--patch2` переопределяют файлы из `--assets-dir`; `--patch` —
  устаревший псевдоним для `--patch1`.
- `vfs491-rs capture-pgm --assets-dir DIR [-o FILE] [--print-config FILE] [--timeout SEC] [--param8 HEX] [--mode HEX] [--encrypt-fp] [--verbose]`
  — выполняет захват одного свайпа и записывает grayscale PGM (по умолчанию
  `fingerprint.pgm`, таймаут 15 с). Без `--print-config` используется сырой
  prelude производителя из `capture/`; `--param8` / `--mode` переопределяют
  заголовок последней стадии захвата, а `--encrypt-fp` принудительно включает
  runtime security blob.
- `vfs491-rs daemon --assets-dir DIR [--socket PATH] [--print-config FILE] [--timeout SEC] [--encrypt-fp] [--verbose]`
  — обслуживает UNIX-сокет `virtual_image` библиотеки libfprint (по умолчанию
  `/run/vfs491-rs/virtual-image.sock`, 60 с на свайп), переподключается после
  отключения клиента и сообщает статус повтора при ошибках захвата.

### Установка

#### 1. Извлечение и установка внешних ассетов

В репозитории нет проприетарных файлов Validity/HP. Извлеките их из
официального пакета, полученного от HP:

```bash
python3 scripts/extract_assets.py \
  /path/to/sp84530.tar \
  --capture-configs \
  --out-dir /tmp/vfs491-assets
```

Входным файлом может быть архив HP SoftPaq tar, RPM-пакет
(`Validity-Sensor-Setup*.rpm`), распакованный каталог или исходный ELF
`validity-sensor`. Для захвата свайпов обязателен флаг `--capture-configs`;
в результате получаются `patch1.bin`, `patch2.bin` и каталог `capture/`.
В Arch Linux скрипт также устанавливается как
`/usr/share/vfs491-rs/extract_assets.py`; для извлечения из RPM дополнительно
нужны `rpm2cpio` (`rpm-tools`) и `cpio`.

Установите ассеты в `/var/lib/vfs491-rs/assets` с правами только для root
(каталоги `0700`, файлы `0600`, владелец `root:root`):

```bash
sudo install -d -m 0700 -o root -g root /var/lib/vfs491-rs /var/lib/vfs491-rs/assets
sudo cp -a /tmp/vfs491-assets/. /var/lib/vfs491-rs/assets/
sudo chown -R root:root /var/lib/vfs491-rs/assets
sudo find /var/lib/vfs491-rs/assets -type d -exec chmod 0700 {} +
sudo find /var/lib/vfs491-rs/assets -type f -exec chmod 0600 {} +
```

После установки удалите временный каталог:

```bash
rm -rf /tmp/vfs491-assets
```

#### 2. Установка systemd-сервиса и drop-in для fprintd

```bash
sudo install -Dm644 contrib/vfs491-rs.service /etc/systemd/system/vfs491-rs.service
sudo install -Dm644 contrib/fprintd.service.d/vfs491-rs.conf \
  /etc/systemd/system/fprintd.service.d/vfs491-rs.conf
sudo install -Dm644 contrib/99-vfs491-rs.rules \
  /usr/lib/udev/rules.d/99-vfs491-rs.rules
sudo udevadm control --reload
sudo udevadm trigger --subsystem-match=usb --attr-match=idVendor=138a
sudo systemctl daemon-reload
sudo systemctl enable --now vfs491-rs.service
sudo systemctl restart fprintd.service
```

Правило udev содержит записи для обоих поддерживаемых PID (`138a:003d`
VFS491 и `138a:003f` VFS495) и предоставляет локальной сессии доступ
(`uaccess`, режим `0660`) к любому из них для прямого запуска `probe` /
`capture-pgm` без root; сам демон по-прежнему работает от root.

`fprintd.service` статический и активируется через D-Bus, поэтому напрямую
включать его не нужно. Проверьте состояние служб и права:

```bash
systemctl status vfs491-rs.service fprintd.service
stat -c '%a %U:%G %n' /var/lib/vfs491-rs /var/lib/vfs491-rs/assets \
  /run/vfs491-rs /run/vfs491-rs/virtual-image.sock
```

Ожидаемый результат: `/var/lib/vfs491-rs/assets` имеет права `700 root:root`
и файлы `600`, а `/run/vfs491-rs` и сокет доступны только root.

#### 3. Регистрация и проверка отпечатка

Зарегистрируйте палец (по умолчанию — указательный правый):

```bash
fprintd-enroll
```

Перед каждым свайпом дожидайтесь приглашения. Проводите пальцем **сверху
вниз** с равномерной средней скоростью и полностью отрывайте палец между
проходами. Повторяйте, пока `fprintd-enroll` не сообщит об успешном
завершении. Проверьте сохранённый шаблон:

```bash
fprintd-verify
```

Полезные команды управления:

```bash
fprintd-list "$USER"
fprintd-delete "$USER"
```

Если libfprint сообщает `Device disabled to prevent overheating.`,
прекратите свайпы и дождитесь восстановления теплового бюджета сенсора (или
перезапустите службу `sudo systemctl restart fprintd.service`, чтобы сбросить
программное тепловое состояние).

#### 4. Включение входа по отпечатку для `sudo` (необязательно)

`fprintd` предоставляет модуль `/usr/lib/security/pam_fprintd.so`. Откройте
`/etc/pam.d/sudo` командой `sudoedit /etc/pam.d/sudo` и добавьте строку
отпечатка перед обычным стеком пароля:

```pam
#%PAM-1.0
auth       sufficient   pam_fprintd.so
auth       include      system-auth
account    include      system-auth
session    include      system-auth
```

`sufficient` означает, что успешная аутентификация по отпечатку
предоставляет доступ, а при ошибке или недоступном сенсоре происходит
обычный запрос пароля. На время тестирования держите открытой существующую
root-сессию и проверяйте настройку командами `sudo -k`, затем `sudo -v`,
чтобы не заблокировать себе доступ.

### Безопасность и права доступа

- Каталог `/var/lib/vfs491-rs/assets` должен принадлежать `root:root` с
  правами `0700` на каталоги и `0600` на файлы.
- UNIX-сокет libfprint `virtual_image` создаётся в `/run/vfs491-rs` с
  режимом каталога `0700` и `UMask=0177`; подключаться к нему может только
  root (`fprintd` и демон `vfs491-rs`).
- Все парсеры USB-ответов, TLS-записей, данных SPI EAT, кадров EP `0x82` и
  потока `virtual_image` проверяют длины и возвращают ошибки при битых или
  обрезанных данных; в рантайм-коде используются возврат ошибок через
  `Result`, проверяемая/насыщающая арифметика и безопасные преобразования
  вместо `unwrap()`/`expect()`, неконтролируемой индексации и паник.
- Проприетарные бинарники, сертификаты, извлечённые ключи, дампы и файлы
  `.pgm` исключены из контроля версий через `.gitignore` и не поставляются в
  этом репозитории.

### Диагностика

- Проверка сенсора напрямую (автоопределение VFS491/VFS495):
  `sudo /usr/local/bin/vfs491-rs probe`
  Явно выбрать профиль: `sudo /usr/local/bin/vfs491-rs probe --device vfs495`
- Проверка холодной инициализации:
  `sudo /usr/local/bin/vfs491-rs init --assets-dir /var/lib/vfs491-rs/assets --verbose`
- Захват тестового изображения в PGM (перед ожиданием свайпа команда
  предупредит вас):
  `sudo /usr/local/bin/vfs491-rs capture-pgm --assets-dir /var/lib/vfs491-rs/assets -o /tmp/fingerprint.pgm`
- Просмотр логов:
  `journalctl -u vfs491-rs.service -u fprintd.service -b`
- Убедитесь, что между попытками не осталось зависшего процесса
  `fprintd-enroll`/`fprintd-verify`; при устаревшем состоянии сенсора
  перезапустите `fprintd.service`.

### Безопасность и код-ревью

Драйвер реализует восстановленный методом обратной разработки USB-протокол
поверх TLS с нуля на Rust (~6 500 строк в `src/` вместе с юнит-тестами).
Крейт почти полностью написан на безопасном Rust; единственный вызов
`unsafe` — `libc::poll` в `src/daemon.rs`. CI запускает юнит-тесты,
`cargo clippy --all-targets -- -D warnings` и `cargo audit`, а демон работает
в усиленной песочнице `systemd`. **Независимые аудиты безопасности и код-ревью
очень приветствуются** — особенно рукописного TLS handshake, парсинга
USB-пакетов/записей и математики склейки кадров.

Модель угроз, область аудита и порядок приватного сообщения об уязвимостях
описаны в [SECURITY.md](SECURITY.md).

### Лицензия

Двойное лицензирование на выбор:

- MIT License (`LICENSE-MIT`)
- Apache License, Version 2.0 (`LICENSE-APACHE`)

См. также `Cargo.toml` (`license = "MIT OR Apache-2.0"`).

### Отказ от ответственности

Это независимый проект с открытым исходным кодом, созданный для обеспечения совместимости оборудования. Он не связан с компаниями HP Inc., Validity Sensors или Synaptics и не одобрен ими. Драйвер реализует протокол обмена, восстановленный методом обратной разработки (реверс-инжиниринга) для работы с вашим собственным устройством; необходимые проприетарные патчи и прошивки не включены в репозиторий и должны быть самостоятельно получены пользователем из официальных пакетов производителя. Программное обеспечение предоставляется «как есть» (AS IS), без каких-либо гарантий.
