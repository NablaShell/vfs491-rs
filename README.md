# vfs491-rs

User-space Linux driver for the Validity Sensors VFS491 fingerprint reader
(`138a:003d`), written in pure Rust and bridged to `fprintd` through
libfprint 2's built-in `virtual_image` driver.

[English](#english) | [Русский](#русский)

## English

### Overview

`vfs491-rs` is an independent, reverse-engineered userspace implementation of
the VFS491 fingerprint sensor protocol. It replaces the proprietary Validity
userspace stack (which links the obsolete OpenSSL 0.9.8) with a small Rust
daemon and connects the sensor to the standard Linux fingerprint stack
(`fprintd` + `libfprint`).

### Supported hardware

- **Sensor:** Validity Sensors VFS491 (`USB 138a:003d`)
- **Tested on:** HP EliteBook 2570p (Arch Linux)
- **Expected compatible laptops:** HP EliteBook 8470p / 8570p (same VFS491
  sensor family and USB protocol)
- The VFS495 (`138a:003f`) is recognized by the protocol/CLI in places, but
  this release targets the VFS491.

### Architecture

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
  through its normal D-Bus API.
- **No proprietary blobs in the repository:** firmware patch images and print
  configuration blobs are extracted by the user from the official HP package
  with `scripts/extract_assets.py` and installed separately with restrictive
  permissions.
- **Systemd sandboxing:** `contrib/vfs491-rs.service` runs the daemon with
  `ProtectSystem=strict`, `ReadOnlyPaths=/var/lib/vfs491-rs`,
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
- An official HP SoftPaq / Validity Sensor package for VFS491 (for example
  `sp84530.tar`, `Validity-Sensor-Setup*.rpm`, an extracted directory, or the
  `validity-sensor` binary)

### Build

```bash
RUSTFLAGS="-D warnings" cargo build --release
sudo install -Dm755 target/release/vfs491-rs /usr/local/bin/vfs491-rs
```

Run the checks before installing:

```bash
cargo fmt -- --check
cargo test
cargo clippy --all-targets -- -D warnings
```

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
extracted layout contains `patch1.bin`, `patch2.bin` and `capture/`.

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
sudo systemctl daemon-reload
sudo systemctl enable --now vfs491-rs.service
sudo systemctl restart fprintd.service
```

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
  malformed or truncated input; runtime code does not use `unwrap()`/`expect()`
  or panic macros.
- Proprietary binaries, certificates, extracted keys, dumps and `.pgm` files
  are excluded from version control via `.gitignore` and are not shipped in
  this repository.

### Troubleshooting

- Probe the sensor directly:
  `sudo /usr/local/bin/vfs491-rs probe --vid 138a --pid 003d`
- Test cold initialization:
  `sudo /usr/local/bin/vfs491-rs init --assets-dir /var/lib/vfs491-rs/assets --verbose`
- Capture a test image to a PGM file (it will prompt you before waiting for a
  swipe):
  `sudo /usr/local/bin/vfs491-rs capture-pgm --assets-dir /var/lib/vfs491-rs/assets -o /tmp/fingerprint.pgm`
- Inspect logs:
  `journalctl -u vfs491-rs.service -u fprintd.service -b`
- Make sure no `fprintd-enroll`/`fprintd-verify` process is left waiting
  between attempts; restart `fprintd.service` if the sensor state is stale.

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

`vfs491-rs` — независимый пользовательский драйвер для сканера отпечатков
пальцев Validity Sensors VFS491 (`138a:003d`), написанный на чистом Rust и
подключаемый к `fprintd` через встроенный драйвер `virtual_image` из
libfprint 2.

### Поддерживаемое оборудование

- **Сенсор:** Validity Sensors VFS491 (`USB 138a:003d`)
- **Проверено на:** HP EliteBook 2570p (Arch Linux)
- **Ожидаемо совместимые ноутбуки:** HP EliteBook 8470p / 8570p (то же
  семейство сенсоров VFS491 и USB-протокол)
- VFS495 (`138a:003f`) местами распознаётся протокольным кодом и CLI, но
  данный выпуск ориентирован на VFS491.

### Архитектура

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
  проверку через свой обычный D-Bus API.
- **В репозитории нет проприетарных бинарных данных:** образы патчей
  прошивки и конфигурационные blob-ы извлекаются пользователем из
  официального пакета HP с помощью `scripts/extract_assets.py` и
  устанавливаются отдельно с ограничительными правами.
- **Песочница systemd:** `contrib/vfs491-rs.service` запускает демон с
  `ProtectSystem=strict`, `ReadOnlyPaths=/var/lib/vfs491-rs`,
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
- Официальный пакет HP SoftPaq / Validity Sensor для VFS491 (например,
  `sp84530.tar`, `Validity-Sensor-Setup*.rpm`, распакованный каталог или
  бинарник `validity-sensor`)

### Сборка

```bash
RUSTFLAGS="-D warnings" cargo build --release
sudo install -Dm755 target/release/vfs491-rs /usr/local/bin/vfs491-rs
```

Перед установкой выполните проверки:

```bash
cargo fmt -- --check
cargo test
cargo clippy --all-targets -- -D warnings
```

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
sudo systemctl daemon-reload
sudo systemctl enable --now vfs491-rs.service
sudo systemctl restart fprintd.service
```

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
  обрезанных данных; в рантайм-коде нет `unwrap()`/`expect()` и паник.
- Проприетарные бинарники, сертификаты, извлечённые ключи, дампы и файлы
  `.pgm` исключены из контроля версий через `.gitignore` и не поставляются в
  этом репозитории.

### Диагностика

- Проверка сенсора напрямую:
  `sudo /usr/local/bin/vfs491-rs probe --vid 138a --pid 003d`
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

### Лицензия

Двойное лицензирование на выбор:

- MIT License (`LICENSE-MIT`)
- Apache License, Version 2.0 (`LICENSE-APACHE`)

См. также `Cargo.toml` (`license = "MIT OR Apache-2.0"`).

### Отказ от ответственности

Это независимый проект с открытым исходным кодом, созданный для обеспечения совместимости оборудования. Он не связан с компаниями HP Inc., Validity Sensors или Synaptics и не одобрен ими. Драйвер реализует протокол обмена, восстановленный методом обратной разработки (реверс-инжиниринга) для работы с вашим собственным устройством; необходимые проприетарные патчи и прошивки не включены в репозиторий и должны быть самостоятельно получены пользователем из официальных пакетов производителя. Программное обеспечение предоставляется «как есть» (AS IS), без каких-либо гарантий.
