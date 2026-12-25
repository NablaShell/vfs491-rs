mod capture;
mod crypto;
mod daemon;
mod image;
mod init;
mod protocol;
mod usb;

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};

use crate::protocol::{VersionInfo, GET_VERSION_REPLY_LEN, GET_VERSION_REQUEST};
use crate::usb::UsbDevice;

#[derive(Debug, Parser)]
#[command(
    name = "vfs491-rs",
    version,
    about = "User-space driver for Validity Sensors VFS491 (138a:003d)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Probe USB descriptors and plaintext `GetVersion` (Milestone 1)
    Probe(ProbeArgs),
    /// Cold init and custom `SSLv3` handshake (Milestone 2)
    Init(InitArgs),
    /// Capture a swipe and write a 200x300 grayscale PGM (Milestone 3)
    CapturePgm(CapturePgmArgs),
    /// Run the libfprint 2 `virtual_image` daemon (Milestone 4)
    Daemon(DaemonArgs),
}

#[derive(Debug, Args)]
struct ProbeArgs {
    /// USB vendor ID in hex
    #[arg(long, default_value = "138a", value_parser = parse_hex_u16)]
    vid: u16,
    /// USB product ID in hex (0x003d = VFS491, 0x003f = VFS495)
    #[arg(long, default_value = "003d", value_parser = parse_hex_u16)]
    pid: u16,
    /// Select device by USB bus number (hex)
    #[arg(long, value_parser = parse_hex_u8)]
    bus: Option<u8>,
    /// Select device by USB address (hex)
    #[arg(long, value_parser = parse_hex_u8)]
    address: Option<u8>,
}

#[derive(Debug, Args)]
struct InitArgs {
    /// Directory containing externally extracted patch1.bin and patch2.bin
    #[arg(long, value_name = "DIR")]
    assets_dir: Option<PathBuf>,
    /// Override patch1 image (wire file, 693 bytes)
    #[arg(long, value_name = "FILE")]
    patch1: Option<PathBuf>,
    /// Override patch2 image (wire file, 1525 bytes)
    #[arg(long, value_name = "FILE")]
    patch2: Option<PathBuf>,
    /// Legacy alias for --patch1
    #[arg(long, value_name = "FILE")]
    patch: Option<PathBuf>,
    /// USB vendor ID in hex
    #[arg(long, default_value = "138a", value_parser = parse_hex_u16)]
    vid: u16,
    /// USB product ID in hex (0x003d = VFS491, 0x003f = VFS495)
    #[arg(long, default_value = "003d", value_parser = parse_hex_u16)]
    pid: u16,
    /// Select device by USB bus number (hex)
    #[arg(long, value_parser = parse_hex_u8)]
    bus: Option<u8>,
    /// Select device by USB address (hex)
    #[arg(long, value_parser = parse_hex_u8)]
    address: Option<u8>,
    /// Print detailed per-step payloads and handshake bytes
    #[arg(long)]
    verbose: bool,
}

#[derive(Debug, Args)]
struct CapturePgmArgs {
    /// Directory containing externally extracted `patch1.bin`, `patch2.bin` and `capture/flcn_print*.bin`
    #[arg(long, value_name = "DIR")]
    assets_dir: Option<PathBuf>,
    /// Output PGM path
    #[arg(
        short = 'o',
        long = "output",
        value_name = "FILE",
        default_value = "fingerprint.pgm"
    )]
    output: PathBuf,
    /// Override print-config blob (`flcn_print*.bin`); defaults to the VFS491 asset in `--assets-dir`
    #[arg(long, value_name = "FILE")]
    print_config: Option<PathBuf>,
    /// Total timeout in seconds while waiting for touch and EP 0x82 data
    #[arg(long, default_value_t = 15, value_name = "SEC")]
    timeout: u64,
    /// Override `GetFingerprint` param8 (frame stride in bytes, hex)
    #[arg(long, value_name = "HEX", value_parser = parse_hex_u16)]
    param8: Option<u16>,
    /// Override `GetFingerprint` mode (scanline/frame count, hex)
    #[arg(long, value_name = "HEX", value_parser = parse_hex_u16)]
    mode: Option<u16>,
    /// Force runtime fingerprint encryption (capture flag 0x4 + security blob)
    #[arg(long)]
    encrypt_fp: bool,
    /// USB vendor ID in hex
    #[arg(long, default_value = "138a", value_parser = parse_hex_u16)]
    vid: u16,
    /// USB product ID in hex (0x003d = VFS491, 0x003f = VFS495)
    #[arg(long, default_value = "003d", value_parser = parse_hex_u16)]
    pid: u16,
    /// Select device by USB bus number (hex)
    #[arg(long, value_parser = parse_hex_u8)]
    bus: Option<u8>,
    /// Select device by USB address (hex)
    #[arg(long, value_parser = parse_hex_u8)]
    address: Option<u8>,
    /// Print detailed per-step payloads, handshake bytes and frame headers
    #[arg(long)]
    verbose: bool,
}

#[derive(Debug, Args)]
struct DaemonArgs {
    /// Directory containing patch1.bin, patch2.bin and capture/ assets
    #[arg(long, value_name = "DIR")]
    assets_dir: Option<PathBuf>,
    /// Override print-config blob (`flcn_print*.bin`)
    #[arg(long, value_name = "FILE")]
    print_config: Option<PathBuf>,
    /// libfprint `virtual_image` Unix socket (must match `FP_VIRTUAL_IMAGE` in fprintd)
    #[arg(
        long,
        value_name = "PATH",
        default_value = daemon::DEFAULT_VIRTUAL_IMAGE_SOCKET
    )]
    socket: PathBuf,
    /// Per-swipe capture timeout in seconds
    #[arg(long, default_value_t = 60, value_name = "SEC")]
    timeout: u64,
    /// Force runtime fingerprint encryption (capture flag 0x4 + security blob)
    #[arg(long)]
    encrypt_fp: bool,
    /// USB vendor ID in hex
    #[arg(long, default_value = "138a", value_parser = parse_hex_u16)]
    vid: u16,
    /// USB product ID in hex (0x003d = VFS491, 0x003f = VFS495)
    #[arg(long, default_value = "003d", value_parser = parse_hex_u16)]
    pid: u16,
    /// Select device by USB bus number (hex)
    #[arg(long, value_parser = parse_hex_u8)]
    bus: Option<u8>,
    /// Select device by USB address (hex)
    #[arg(long, value_parser = parse_hex_u8)]
    address: Option<u8>,
    /// Print detailed per-step payloads and handshake bytes
    #[arg(long)]
    verbose: bool,
}

fn parse_hex_u16(value: &str) -> std::result::Result<u16, String> {
    parse_hex::<u16>(value)
}

fn parse_hex_u8(value: &str) -> std::result::Result<u8, String> {
    parse_hex::<u8>(value)
}

fn parse_hex<T>(value: &str) -> std::result::Result<T, String>
where
    T: TryFrom<u32>,
{
    let trimmed = value.trim();
    let digits = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let parsed = u32::from_str_radix(digits, 16)
        .map_err(|_| format!("invalid hexadecimal value: {value}"))?;
    T::try_from(parsed).map_err(|_| format!("hexadecimal value out of range: {value}"))
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Probe(args) => run_probe(&args),
        Command::Init(args) => run_init(&args),
        Command::CapturePgm(args) => run_capture_pgm(&args),
        Command::Daemon(args) => run_daemon(args),
    }
}

fn run_daemon(args: DaemonArgs) -> Result<()> {
    daemon::run(&daemon::DaemonOptions {
        assets_dir: args.assets_dir,
        print_config: args.print_config,
        socket: args.socket,
        timeout: std::time::Duration::from_secs(args.timeout),
        verbose: args.verbose,
        encrypt_fp: args.encrypt_fp,
        vendor_id: args.vid,
        product_id: args.pid,
        bus: args.bus,
        address: args.address,
    })
}

fn resolve_init_assets(args: &InitArgs) -> Result<(PathBuf, PathBuf)> {
    let from_dir = |name: &str| args.assets_dir.as_ref().map(|dir| dir.join(name));
    let patch1 = args
        .patch1
        .clone()
        .or_else(|| args.patch.clone())
        .or_else(|| from_dir("patch1.bin"));
    let patch2 = args.patch2.clone().or_else(|| from_dir("patch2.bin"));
    match (patch1, patch2) {
        (Some(patch1), Some(patch2)) => Ok((patch1, patch2)),
        _ => bail!(
            "provide --assets-dir <dir> containing patch1.bin and patch2.bin, \
             or explicit --patch1 <file> and --patch2 <file>"
        ),
    }
}

fn run_init(args: &InitArgs) -> Result<()> {
    let (patch1_path, patch2_path) = resolve_init_assets(args)?;
    let patch1 = std::fs::read(&patch1_path)
        .with_context(|| format!("failed to read patch1 image {}", patch1_path.display()))?;
    let patch2 = std::fs::read(&patch2_path)
        .with_context(|| format!("failed to read patch2 image {}", patch2_path.display()))?;
    if args.verbose {
        println!(
            "assets: patch1={} ({} B), patch2={} ({} B)",
            patch1_path.display(),
            patch1.len(),
            patch2_path.display(),
            patch2.len()
        );
    }
    init::initialize(&init::InitOptions {
        vendor_id: args.vid,
        product_id: args.pid,
        bus: args.bus,
        address: args.address,
        patch1,
        patch2,
        verbose: args.verbose,
    })?;
    Ok(())
}

fn run_capture_pgm(args: &CapturePgmArgs) -> Result<()> {
    let assets_dir = args.assets_dir.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "provide --assets-dir <dir> containing patch1.bin, patch2.bin and capture/flcn_print*.bin"
        )
    })?;
    let patch1_path = assets_dir.join("patch1.bin");
    let patch2_path = assets_dir.join("patch2.bin");
    let patch1 = std::fs::read(&patch1_path)
        .with_context(|| format!("failed to read patch1 image {}", patch1_path.display()))?;
    let patch2 = std::fs::read(&patch2_path)
        .with_context(|| format!("failed to read patch2 image {}", patch2_path.display()))?;
    let mut capture_stages = capture::load_capture_sequence(
        Some(assets_dir),
        args.print_config.as_deref(),
        args.verbose,
    )?;
    if let Some(param8) = args.param8 {
        if let Some(stage) = capture_stages.last_mut() {
            stage.param8 = param8;
        }
    }
    if let Some(mode) = args.mode {
        if let Some(stage) = capture_stages.last_mut() {
            stage.mode = mode;
        }
    }
    if args.verbose && (args.param8.is_some() || args.mode.is_some()) {
        if let Some(stage) = capture_stages.last() {
            println!(
                "  header overrides (last stage): param8=0x{:04x}, mode=0x{:04x}",
                stage.param8, stage.mode
            );
        }
    }
    if args.verbose {
        println!(
            "assets: patch1={} ({} B), patch2={} ({} B)",
            patch1_path.display(),
            patch1.len(),
            patch2_path.display(),
            patch2.len()
        );
        for (index, stage) in capture_stages.iter().enumerate() {
            println!(
                "  capture stage {}: {} ({} B, param8=0x{:04x}, mode=0x{:04x})",
                index.saturating_add(1),
                stage.name,
                stage.data.len(),
                stage.param8,
                stage.mode
            );
        }
    }
    let run_patch_path = assets_dir.join("capture").join("runpatch_e12.bin");
    let run_patch = if run_patch_path.is_file() {
        let data = std::fs::read(&run_patch_path)
            .with_context(|| format!("failed to read {}", run_patch_path.display()))?;
        if args.verbose {
            println!(
                "capture prelude run-patch: {} ({} B)",
                run_patch_path.display(),
                data.len()
            );
        }
        Some(data)
    } else {
        None
    };
    let raw_prelude = capture::load_raw_prelude(&assets_dir.join("capture"))
        .context("failed to load raw capture prelude assets")?;
    if args.verbose {
        println!(
            "raw capture prelude: {} steps, warmup={} B",
            raw_prelude.steps.len(),
            raw_prelude.warmup_command.as_ref().map_or(0, Vec::len)
        );
    }
    let mut session = init::initialize(&init::InitOptions {
        vendor_id: args.vid,
        product_id: args.pid,
        bus: args.bus,
        address: args.address,
        patch1,
        patch2,
        verbose: args.verbose,
    })
    .context("device initialization failed; cannot start capture")?;
    capture::capture_pgm(
        &mut session,
        &capture_stages,
        run_patch.as_deref(),
        Some(&raw_prelude),
        &args.output,
        std::time::Duration::from_secs(args.timeout),
        args.verbose,
        args.encrypt_fp,
    )
}

fn print_device_summary(summary: &usb::DeviceSummary, raw_descriptor: &usb::RawDeviceDescriptor) {
    println!("Device");
    println!(
        "  bus / address : {:03} / {:03} (port path {})",
        summary.bus,
        summary.address,
        summary.port_path()
    );
    println!("  speed         : {:?}", summary.speed);
    println!(
        "  VID:PID       : {:04x}:{:04x} ({})",
        summary.vendor_id,
        summary.product_id,
        summary.product_name()
    );
    println!(
        "  bcdDevice     : 0x{:04x} ({}.{:02})",
        summary.bcd_device,
        summary.bcd_device >> 8,
        summary.bcd_device & 0xff
    );
    println!(
        "  class         : 0x{:02x} / subclass 0x{:02x} / protocol 0x{:02x}",
        summary.class_code, summary.sub_class_code, summary.protocol_code
    );
    println!("  interfaces");
    for interface in &summary.interfaces {
        println!(
            "    interface {} alt {}: class 0x{:02x} subclass 0x{:02x} protocol 0x{:02x}",
            interface.number,
            interface.alt_setting,
            interface.class_code,
            interface.sub_class_code,
            interface.protocol_code
        );
        for endpoint in &interface.endpoints {
            println!(
                "      EP 0x{:02x} {} {:<11} maxpkt {} interval {}",
                endpoint.address,
                endpoint.direction,
                endpoint.transfer_type,
                endpoint.max_packet_size,
                endpoint.interval
            );
        }
    }
    println!("  raw descriptor: {}", hex::encode(raw_descriptor.0));
    println!(
        "  raw fields    : bcdUSB 0x{:04x}, class 0x{:02x}, subclass 0x{:02x}, protocol 0x{:02x}, maxpkt0 {}, VID:PID {:04x}:{:04x}, bcdDevice 0x{:04x}",
        raw_descriptor.bcd_usb(),
        raw_descriptor.class_code(),
        raw_descriptor.sub_class_code(),
        raw_descriptor.protocol_code(),
        raw_descriptor.max_packet_size_0(),
        raw_descriptor.vendor_id(),
        raw_descriptor.product_id(),
        raw_descriptor.bcd_device()
    );
    for (label, address) in [
        ("EP 0x01 OUT bulk", usb::EP_CMD_OUT),
        ("EP 0x81 IN bulk", usb::EP_CMD_IN),
        ("EP 0x82 IN bulk", usb::EP_FP_IN),
        ("EP 0x83 IN interrupt", usb::EP_INT_IN),
    ] {
        match summary.endpoint(address) {
            Some(endpoint) => println!(
                "  expected {:<21}: present ({} {}, maxpkt {})",
                label, endpoint.direction, endpoint.transfer_type, endpoint.max_packet_size
            ),
            None => println!("  expected {label:<21}: MISSING"),
        }
    }
    println!(
        "  subclass nibbles (scsGetDeviceInfo output+0x14/+0x15): high={} low={} (high==1 required: {})",
        raw_descriptor.subclass_high_nibble(),
        raw_descriptor.subclass_low_nibble(),
        if raw_descriptor.subclass_high_nibble() == 1 {
            "OK"
        } else {
            "FAIL"
        }
    );
    println!(
        "  first-time security flags (+0x498/+0x49c/+0x4a4/+0x4a8): 0/0/0/0 \
         (family 1, bDeviceSubClass 0x{:02x})",
        raw_descriptor.sub_class_code()
    );
}

fn print_version_report(version: &VersionInfo) {
    let firmware_word = version.firmware_word();
    let security_mode = version.security_mode();
    println!();
    println!("VersionInfo (TODO: verify all fields on hardware)");
    println!(
        "  build time           : 0x{:08x} ({})",
        version.build_time, version.build_time
    );
    println!(
        "  build number         : {} (0x{:08x})",
        version.build_number, version.build_number
    );
    println!(
        "  firmware version     : {}",
        version.firmware_version_string()
    );
    println!(
        "  firmware word        : 0x{firmware_word:04x} (major {}, minor 0x{:02x} = {})",
        version.fw_major, version.fw_minor, version.fw_minor
    );
    println!(
        "  target               : 0x{:02x} ({}) [expected 1 = ROM]",
        version.target,
        if version.target == 1 {
            "ROM"
        } else {
            "unexpected"
        }
    );
    println!(
        "  product              : 0x{:02x} ({}) [expected 3 = Falcon USB]",
        version.product,
        if version.product == 3 {
            "Falcon USB"
        } else {
            "unexpected"
        }
    );
    println!(
        "  silicon revision     : 0x{:02x}",
        version.silicon_revision
    );
    println!("  formal release       : 0x{:02x}", version.formal_release);
    println!("  platform             : 0x{:02x}", version.platform);
    println!("  patch                : 0x{:02x}", version.patch);
    println!("  serial               : {}", version.serial_hex());
    println!(
        "  security bytes       : {} (ver[0x16..0x17])",
        version.security_bytes_hex()
    );
    println!(
        "  ver[0x18]            : 0x{:02x} (low nibble 0x{:x})",
        version.feature_byte,
        version.feature_byte & 0x0f
    );
    println!("  security mode        : {security_mode}");
    println!(
        "  ver[0x1a] (patch sig): 0x{:04x} (payload[0x20..0x21])",
        version.patch_signature
    );
}

fn print_probe_summary(summary: &usb::DeviceSummary, version: &VersionInfo) {
    let firmware_word = version.firmware_word();
    let security_mode = version.security_mode();
    let efi_resource = protocol::efi_resource_for(firmware_word, summary.product_id);
    println!();
    println!("Probe summary (TODO: verify on hardware)");
    println!(
        "  first-time fw check  : {} (target==1, major==4, minor in {{0x28,0x3c}})",
        if version.passes_first_time_fw_check() {
            "PASS"
        } else {
            "FAIL"
        }
    );
    println!(
        "  ver[0x18] != 0       : {} (vendor init returns error 0x212 when 0)",
        if version.feature_byte != 0 {
            "PASS"
        } else {
            "FAIL"
        }
    );
    match efi_resource {
        Some(resource) => println!(
            "  firmware image 0x{:02x}  : EFI resource 0x{:02x}, size 0x{:x} bytes (fw word 0x{firmware_word:04x}, PID 0x{:04x})",
            resource.id, resource.id, resource.size, summary.product_id
        ),
        None => println!(
            "  firmware image       : no EFI resource mapping for fw word 0x{firmware_word:04x}, PID 0x{:04x}",
            summary.product_id
        ),
    }
    println!(
        "  TLS (init step 16)   : TODO verify on hardware; ver[0x18] selects {security_mode}; \
         vendor step 16 tests +0x498/+0x4a0 (0 for subclass 0x11)"
    );
    println!(
        "  EP 0x82 encryption   : TODO verify on hardware; plaintext capture requires TLS off \
         or capture flag 0x4 clear"
    );
}

fn run_probe(args: &ProbeArgs) -> Result<()> {
    let device = UsbDevice::open(args.vid, args.pid, args.bus, args.address)
        .context("failed to open sensor")?;
    let summary = device.summary();

    let raw_descriptor = device
        .read_raw_device_descriptor()
        .context("failed to read raw USB device descriptor")?;
    print_device_summary(summary, &raw_descriptor);

    println!();
    println!("GetVersion");
    println!(
        "  request (EP 0x{:02x} OUT): {}",
        usb::EP_CMD_OUT,
        hex::encode(GET_VERSION_REQUEST)
    );
    device
        .write_command(&GET_VERSION_REQUEST)
        .context("GetVersion request failed")?;

    let mut reply_buf = [0u8; GET_VERSION_REPLY_LEN];
    let reply_len = device
        .read_reply(&mut reply_buf)
        .context("GetVersion reply failed")?;
    let raw_reply = reply_buf
        .get(..reply_len)
        .context("GetVersion reply length exceeds buffer")?;

    println!(
        "  reply (EP 0x{:02x} IN)   : {} bytes (expected {})",
        usb::EP_CMD_IN,
        raw_reply.len(),
        GET_VERSION_REPLY_LEN
    );
    println!("  raw reply            : {}", hex::encode(raw_reply));

    let reply = protocol::parse_reply(raw_reply).context("failed to parse GetVersion reply")?;
    match reply.status {
        Some(status) => println!(
            "  status               : 0x{status:04x} (internal error 0x{:x})",
            protocol::sensor_status_internal_error(status)
        ),
        None => println!(
            "  status               : <none; payload-only reply, first byte 0x{:02x}>",
            raw_reply.first().copied().unwrap_or_default()
        ),
    }
    println!(
        "  payload ({} bytes)   : {}",
        reply.payload.len(),
        hex::encode(reply.payload)
    );

    if let Some(status) = reply.status {
        if status != 0 {
            return Err(protocol::ProtocolError::SensorStatus(status).into());
        }
    }

    let version =
        VersionInfo::from_payload(reply.payload).context("failed to decode GetVersion payload")?;
    print_version_report(&version);
    print_probe_summary(summary, &version);

    Ok(())
}
