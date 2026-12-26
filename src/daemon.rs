//! libfprint 2 `virtual_image` bridge daemon.
//!
//! libfprint's `virtual_image` driver (built into `libfprint-2.so.2`) listens
//! on the Unix socket path supplied through `FP_VIRTUAL_IMAGE`. When fprintd
//! opens/activates the virtual image device, a client can connect and stream
//! framed images:
//!
//! ```text
//! [width: i32 native LE][height: i32 native LE][width*height grayscale bytes]
//! ```
//!
//! Negative first words request device control actions (`-1` retry, `-2`
//! session error, `-3` automatic finger toggle, `-4` finger status, `-5`
//! remove device). This daemon waits for that socket, performs one VFS491
//! swipe capture per frame expected by fprintd, and writes each reconstructed
//! 8-bit image to the connection.

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::capture::{self, PrintConfig, RawPrelude};
use crate::device::DeviceProfile;
use crate::image::Image;
use crate::init::{self, InitOptions};

pub const DEFAULT_VIRTUAL_IMAGE_SOCKET: &str = "/run/vfs491-rs/virtual-image.sock";

pub struct DaemonOptions {
    pub assets_dir: Option<PathBuf>,
    pub print_config: Option<PathBuf>,
    pub socket: PathBuf,
    pub timeout: Duration,
    pub verbose: bool,
    pub encrypt_fp: bool,
    pub vendor_id: u16,
    pub profile: DeviceProfile,
    pub bus: Option<u8>,
    pub address: Option<u8>,
}

struct Assets {
    patch1: Vec<u8>,
    patch2: Vec<u8>,
    capture_stages: Vec<PrintConfig>,
    run_patch: Option<Vec<u8>>,
    raw_prelude: RawPrelude,
}

fn resolve_patch(args: &DaemonOptions, name: &str) -> Result<PathBuf> {
    let path = args
        .assets_dir
        .as_ref()
        .map(|dir| dir.join(name))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "provide --assets-dir <dir> containing patch1.bin, patch2.bin and capture/"
            )
        })?;
    if !path.is_file() {
        bail!("missing asset {}", path.display());
    }
    Ok(path)
}

fn load_assets(options: &DaemonOptions) -> Result<Assets> {
    let patch1_path = resolve_patch(options, options.profile.patch1_asset)?;
    let patch2_path = resolve_patch(options, options.profile.patch2_asset)?;
    let patch1 = std::fs::read(&patch1_path)
        .with_context(|| format!("failed to read patch1 image {}", patch1_path.display()))?;
    let patch2 = std::fs::read(&patch2_path)
        .with_context(|| format!("failed to read patch2 image {}", patch2_path.display()))?;
    let capture_stages = capture::load_capture_sequence(
        options.assets_dir.as_deref(),
        options.print_config.as_deref(),
        options.verbose,
    )?;
    let run_patch = match options.assets_dir.as_ref() {
        Some(dir) => {
            let path = dir
                .join(options.profile.capture_dir)
                .join(options.profile.run_patch_asset);
            if path.is_file() {
                Some(
                    std::fs::read(&path)
                        .with_context(|| format!("failed to read {}", path.display()))?,
                )
            } else {
                None
            }
        }
        None => None,
    };
    if options.verbose {
        println!(
            "daemon assets: patch1={} B, patch2={} B, capture_stages={}, run_patch={}",
            patch1.len(),
            patch2.len(),
            capture_stages
                .iter()
                .map(|stage| format!("{} ({} B)", stage.name, stage.data.len()))
                .collect::<Vec<_>>()
                .join(", "),
            run_patch.as_ref().map_or(0, Vec::len)
        );
    }
    let raw_prelude = match options.assets_dir.as_ref() {
        Some(dir) => capture::load_raw_prelude(&dir.join(options.profile.capture_dir))
            .context("failed to load raw capture prelude assets")?,
        None => RawPrelude::default(),
    };
    Ok(Assets {
        patch1,
        patch2,
        capture_stages,
        run_patch,
        raw_prelude,
    })
}

fn connect_wait(path: &Path) -> Result<UnixStream> {
    let mut announced = false;
    loop {
        match UnixStream::connect(path) {
            Ok(stream) => {
                println!(
                    "connected to libfprint virtual_image socket {}",
                    path.display()
                );
                return Ok(stream);
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                if !announced {
                    println!(
                        "waiting for libfprint virtual_image socket {} (start/enroll via fprintd)",
                        path.display()
                    );
                    announced = true;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed to connect to virtual_image socket {}",
                        path.display()
                    )
                });
            }
        }
    }
}

fn peer_closed(stream: &UnixStream) -> bool {
    use std::os::fd::AsRawFd;

    let mut pfd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: 0,
        revents: 0,
    };
    // SAFETY: `pfd` is a valid pollfd for the lifetime of this call.
    let rc = unsafe { libc::poll(std::ptr::addr_of_mut!(pfd), 1, 0) };
    if rc < 0 {
        return true;
    }
    pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
}

fn write_u32_pair(stream: &mut UnixStream, first: i32, second: i32) -> Result<()> {
    let mut header = [0u8; 8];
    header[..4].copy_from_slice(&first.to_ne_bytes());
    header[4..].copy_from_slice(&second.to_ne_bytes());
    stream
        .write_all(&header)
        .context("failed to write virtual_image header")?;
    Ok(())
}

fn send_retry(stream: &mut UnixStream, retry: i32) -> Result<()> {
    write_u32_pair(stream, -1, retry)?;
    stream.flush().context("failed to flush retry header")
}

fn send_image(stream: &mut UnixStream, image: &Image) -> Result<()> {
    let width = i32::try_from(image.width).context("image width does not fit in i32")?;
    let height = i32::try_from(image.height).context("image height does not fit in i32")?;
    let expected_len = image
        .width
        .checked_mul(image.height)
        .context("image dimensions overflow pixel count")?;
    if image.pixels.len() != expected_len {
        bail!(
            "image pixel buffer length {} does not match {}x{}",
            image.pixels.len(),
            image.width,
            image.height
        );
    }
    write_u32_pair(stream, width, height)?;
    stream
        .write_all(&image.pixels)
        .context("failed to write virtual_image pixel data")?;
    stream
        .flush()
        .context("failed to flush virtual_image pixel data")?;
    Ok(())
}

fn capture_once(options: &DaemonOptions, assets: &Assets) -> Result<Image> {
    let mut session = init::initialize(&InitOptions {
        vendor_id: options.vendor_id,
        profile: options.profile,
        bus: options.bus,
        address: options.address,
        patch1: assets.patch1.clone(),
        patch2: assets.patch2.clone(),
        verbose: options.verbose,
    })
    .context("device initialization failed")?;
    capture::capture_image(
        &mut session,
        &assets.capture_stages,
        assets.run_patch.as_deref(),
        Some(&assets.raw_prelude),
        options.timeout,
        options.verbose,
        options.encrypt_fp,
    )
    .context("VFS491 capture failed")
}

/// Run forever as a `virtual_image` client for fprintd/libfprint 2.
pub fn run(options: &DaemonOptions) -> Result<()> {
    let assets = load_assets(options)?;
    println!(
        "vfs491-rs daemon: device={} socket={} timeout={}s",
        options.profile.describe(),
        options.socket.display(),
        options.timeout.as_secs()
    );

    loop {
        let mut stream = connect_wait(&options.socket)?;
        while !peer_closed(&stream) {
            match capture_once(options, &assets) {
                Ok(image) => {
                    if peer_closed(&stream) {
                        println!("virtual_image client closed during capture; discarding frame");
                        break;
                    }
                    if let Err(err) = send_image(&mut stream, &image) {
                        println!("failed to send image to virtual_image client: {err:#}");
                        break;
                    }
                    println!(
                        "sent {}x{} grayscale frame to fprintd virtual_image ({})",
                        image.width,
                        image.height,
                        if options.encrypt_fp {
                            "encrypted capture"
                        } else {
                            "plaintext capture"
                        }
                    );
                }
                Err(err) => {
                    println!("capture attempt failed: {err:#}");
                    if peer_closed(&stream) {
                        println!("virtual_image client closed after capture failure; reconnecting");
                        break;
                    }
                    // Ask fprintd to retry the swipe (FP_DEVICE_RETRY_GENERAL = 0).
                    if let Err(send_err) = send_retry(&mut stream, 0) {
                        println!("failed to send retry status: {send_err:#}");
                        break;
                    }
                    // Avoid a tight retry storm if libusb/sensor setup fails.
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
        }
        println!("virtual_image client connection closed by fprintd; waiting for next open");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn sends_virtual_image_header_and_pixels() -> Result<()> {
        let (mut client, mut server) = UnixStream::pair()?;
        let image = Image {
            width: 2,
            height: 2,
            pixels: vec![10, 20, 30, 40],
        };
        send_image(&mut client, &image)?;
        drop(client);
        let mut buf = Vec::new();
        server.read_to_end(&mut buf)?;
        assert_eq!(buf.len(), 8 + 4);
        let width_bytes: [u8; 4] = buf
            .get(0..4)
            .context("missing width bytes")?
            .try_into()?;
        let height_bytes: [u8; 4] = buf
            .get(4..8)
            .context("missing height bytes")?
            .try_into()?;
        assert_eq!(i32::from_ne_bytes(width_bytes), 2);
        assert_eq!(i32::from_ne_bytes(height_bytes), 2);
        assert_eq!(buf.get(8..).context("missing pixels")?, [10, 20, 30, 40]);
        Ok(())
    }
}
