# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.1` | Yes |

## Security Architecture & Threat Model

`vfs491-rs` is a privileged system daemon bridging Validity Sensors VFS491 (`138a:003d`) and VFS495 (`138a:003f`, experimental) USB fingerprint readers to `fprintd` via `libfprint`'s `virtual_image` Unix socket. The sensor profile is auto-detected from the USB bus unless `--device vfs491|vfs495` is supplied.

* **Privilege Separation:** The daemon does not handle fingerprint template storage or D-Bus authentication directly. Raw grayscale frames are passed over `/run/vfs491-rs/virtual-image.sock` (`0700`, `root:root`) to `fprintd`, which manages template matching and `/var/lib/fprint/` storage.
* **Systemd Sandboxing:** The unit runs with `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=true`, `NoNewPrivileges=yes`, `RestrictAddressFamilies=AF_UNIX AF_LOCAL AF_NETLINK`, and `SystemCallFilter=@system-service`.
* **Asset Isolation:** Proprietary calibration/firmware blobs (`patch1.bin`, `patch2.bin`) are shared by both profiles and stored in `/var/lib/vfs491-rs/assets/` (`0700` directory, `0600` files, `root:root`) and mounted read-only into the daemon namespace.
* **Device Access & Auto-Detection:** The udev rule in `contrib/99-vfs491-rs.rules` grants `uaccess`/`0660` for both supported PIDs (`138a:003d` and `138a:003f`). Without `--device`, startup scans the USB bus for vendor `138a`, selects the profile from PID `003d`/`003f`, and refuses to guess if no supported sensor or multiple different supported sensors are found.
* **Memory Safety:** Written in safe Rust with a single `unsafe` `libc::poll` call in `src/daemon.rs`; `clippy::pedantic`, `unwrap_used`, `expect_used`, `indexing_slicing`, and `arithmetic_side_effects` are enforced in CI.

## Call for Security Audits

Independent code reviews and security audits are highly welcome; both VFS491 and the experimental VFS495 profile share the same USB/TLS/frame parsers, and VFS495 profile/EFI-resource differences are covered by unit tests. High-priority areas for review include:

1. **Custom TLS & USB Framing:** Handshake state machine, record parsing, MAC/integrity verification, and handling of malformed or truncated USB bulk transfers.
2. **Swipe Image Reconstruction:** Buffer bounds and integer arithmetic during `240x16` strip stitching and scaling.
3. **IPC & Socket Handling:** Framing protocol over `/run/vfs491-rs/virtual-image.sock` and timeout/error recovery paths.

## Reporting a Vulnerability

If you discover a security vulnerability (e.g., cryptographic bypass, panic/DoS via malformed USB packets, or privilege escalation):

* **Preferred:** Open a [Private Vulnerability Report](https://github.com/NablaShell/vfs491-rs/security) via GitHub Security Advisories.
* **Alternative:** Open an issue without exploit details and request a private contact channel.

Please allow reasonable time for a patch before public disclosure.
