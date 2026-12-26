//! USB transport layer for the Validity VFS491.
//!
//! Milestone 1: device discovery, descriptor inspection, kernel-driver
//! detach, interface claim and synchronous bulk command/reply transfers on
//! EP `0x01` / `0x81`. Fingerprint streaming on EP `0x82` is added in
//! Milestone 3.

use std::time::Duration;

use anyhow::{bail, Context, Result};
use rusb::{Device, DeviceHandle, Direction, TransferType, UsbContext};

pub const VENDOR_ID: u16 = 0x138a;
pub const PRODUCT_ID_VFS491: u16 = 0x003d;
pub const PRODUCT_ID_VFS495: u16 = 0x003f;

pub const CONFIGURATION: u8 = 1;
pub const INTERFACE: u8 = 0;
pub const ALT_SETTING: u8 = 0;

/// Bulk OUT — command/request channel.
pub const EP_CMD_OUT: u8 = 0x01;
/// Bulk IN — command/reply channel.
pub const EP_CMD_IN: u8 = 0x81;
/// Bulk IN — fingerprint/scanline stream (Milestone 3).
pub const EP_FP_IN: u8 = 0x82;
/// Interrupt IN — present in the descriptor, unused by capture.
pub const EP_INT_IN: u8 = 0x83;

/// `dev+0x128` in the vendor driver.
pub const TIMEOUT_CMD_OUT: Duration = Duration::from_millis(500);
/// `dev+0x12c` in the vendor driver.
pub const TIMEOUT_CMD_IN: Duration = Duration::from_millis(1500);
/// `dev+0x130` in the vendor driver (bulk IN fingerprint/scanline timeout).
pub const TIMEOUT_FP_IN: Duration = Duration::from_millis(100);
/// Maximum chunk size used by `usbSensorFpDataDpc` for EP `0x82` reads.
pub const FP_READ_CHUNK: usize = 0x4000;

/// A supported Validity sensor found during bus enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupportedDevice {
    pub vendor_id: u16,
    pub product_id: u16,
    pub bus: u8,
    pub address: u8,
}

/// Scan the USB bus for supported Validity sensors (`138a:003d` / `138a:003f`).
///
/// Optional `bus` / `address` selectors narrow the scan to the requested
/// device location. The caller decides how to handle zero, one or multiple
/// distinct product IDs.
pub fn detect_supported_devices(
    vendor_id: u16,
    bus: Option<u8>,
    address: Option<u8>,
) -> Result<Vec<SupportedDevice>> {
    let context = rusb::Context::new().context("failed to initialize libusb")?;
    let devices = context
        .devices()
        .context("failed to enumerate USB devices")?;
    let mut found = Vec::new();
    for device in devices.iter() {
        let Ok(descriptor) = device.device_descriptor() else {
            continue;
        };
        if descriptor.vendor_id() != vendor_id {
            continue;
        }
        let product_id = descriptor.product_id();
        if product_id != PRODUCT_ID_VFS491 && product_id != PRODUCT_ID_VFS495 {
            continue;
        }
        if bus.is_some_and(|wanted| device.bus_number() != wanted) {
            continue;
        }
        if address.is_some_and(|wanted| device.address() != wanted) {
            continue;
        }
        found.push(SupportedDevice {
            vendor_id,
            product_id,
            bus: device.bus_number(),
            address: device.address(),
        });
    }
    Ok(found)
}

/// Raw 18-byte USB device descriptor returned by `GET_DESCRIPTOR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawDeviceDescriptor(pub [u8; 18]);

impl RawDeviceDescriptor {
    pub fn bcd_usb(&self) -> u16 {
        u16::from_le_bytes([self.0[2], self.0[3]])
    }

    pub fn class_code(&self) -> u8 {
        self.0[4]
    }

    pub fn sub_class_code(&self) -> u8 {
        self.0[5]
    }

    pub fn protocol_code(&self) -> u8 {
        self.0[6]
    }

    pub fn max_packet_size_0(&self) -> u8 {
        self.0[7]
    }

    pub fn vendor_id(&self) -> u16 {
        u16::from_le_bytes([self.0[8], self.0[9]])
    }

    pub fn product_id(&self) -> u16 {
        u16::from_le_bytes([self.0[10], self.0[11]])
    }

    pub fn bcd_device(&self) -> u16 {
        u16::from_le_bytes([self.0[12], self.0[13]])
    }

    /// High nibble of `bDeviceSubClass` (`output[0x14]` in device-info ioctl).
    pub fn subclass_high_nibble(&self) -> u8 {
        self.sub_class_code() >> 4
    }

    /// Low nibble of `bDeviceSubClass` (`output[0x15]` in device-info ioctl).
    pub fn subclass_low_nibble(&self) -> u8 {
        self.sub_class_code() & 0x0f
    }
}

#[derive(Debug, Clone)]
pub struct EndpointSummary {
    pub address: u8,
    pub direction: &'static str,
    pub transfer_type: &'static str,
    pub max_packet_size: u16,
    pub interval: u8,
}

#[derive(Debug, Clone)]
pub struct InterfaceSummary {
    pub number: u8,
    pub alt_setting: u8,
    pub class_code: u8,
    pub sub_class_code: u8,
    pub protocol_code: u8,
    pub endpoints: Vec<EndpointSummary>,
}

#[derive(Debug, Clone)]
pub struct DeviceSummary {
    pub bus: u8,
    pub address: u8,
    pub port_numbers: Vec<u8>,
    pub speed: rusb::Speed,
    pub vendor_id: u16,
    pub product_id: u16,
    pub bcd_device: u16,
    pub class_code: u8,
    pub sub_class_code: u8,
    pub protocol_code: u8,
    pub interfaces: Vec<InterfaceSummary>,
}

impl DeviceSummary {
    pub fn product_name(&self) -> &'static str {
        match (self.vendor_id, self.product_id) {
            (VENDOR_ID, PRODUCT_ID_VFS491) => "Validity VFS491",
            (VENDOR_ID, PRODUCT_ID_VFS495) => "Validity VFS495",
            (VENDOR_ID, _) => "Validity (unknown PID)",
            _ => "unknown device",
        }
    }

    pub fn port_path(&self) -> String {
        if self.port_numbers.is_empty() {
            "-".to_string()
        } else {
            self.port_numbers
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(".")
        }
    }

    pub fn endpoint(&self, address: u8) -> Option<&EndpointSummary> {
        self.interfaces
            .iter()
            .flat_map(|interface| interface.endpoints.iter())
            .find(|endpoint| endpoint.address == address)
    }
}

fn transfer_type_name(transfer_type: TransferType) -> &'static str {
    match transfer_type {
        TransferType::Control => "control",
        TransferType::Isochronous => "isochronous",
        TransferType::Bulk => "bulk",
        TransferType::Interrupt => "interrupt",
    }
}

fn direction_name(direction: Direction) -> &'static str {
    match direction {
        Direction::In => "IN",
        Direction::Out => "OUT",
    }
}

fn collect_summary(device: &Device<rusb::Context>) -> Result<DeviceSummary> {
    let descriptor = device
        .device_descriptor()
        .context("failed to read USB device descriptor")?;
    let config = device
        .config_descriptor(0)
        .context("failed to read USB configuration descriptor 0")?;

    let mut interfaces = Vec::new();
    for interface in config.interfaces() {
        for setting in interface.descriptors() {
            let mut endpoints = Vec::new();
            for endpoint in setting.endpoint_descriptors() {
                endpoints.push(EndpointSummary {
                    address: endpoint.address(),
                    direction: direction_name(endpoint.direction()),
                    transfer_type: transfer_type_name(endpoint.transfer_type()),
                    max_packet_size: endpoint.max_packet_size(),
                    interval: endpoint.interval(),
                });
            }
            interfaces.push(InterfaceSummary {
                number: setting.interface_number(),
                alt_setting: setting.setting_number(),
                class_code: setting.class_code(),
                sub_class_code: setting.sub_class_code(),
                protocol_code: setting.protocol_code(),
                endpoints,
            });
        }
    }

    let device_version = descriptor.device_version();
    Ok(DeviceSummary {
        bus: device.bus_number(),
        address: device.address(),
        port_numbers: device.port_numbers().unwrap_or_default(),
        speed: device.speed(),
        vendor_id: descriptor.vendor_id(),
        product_id: descriptor.product_id(),
        bcd_device: (u16::from(device_version.major()) << 8)
            | (u16::from(device_version.minor()) << 4)
            | u16::from(device_version.sub_minor()),
        class_code: descriptor.class_code(),
        sub_class_code: descriptor.sub_class_code(),
        protocol_code: descriptor.protocol_code(),
        interfaces,
    })
}

fn configure_interface(handle: &DeviceHandle<rusb::Context>) -> Result<()> {
    // libusb backend support for auto-detach varies; explicit detach below
    // covers Linux usbfs when a kernel driver (e.g. usbhid) is bound.
    let _ = handle.set_auto_detach_kernel_driver(true);
    if handle.kernel_driver_active(INTERFACE).unwrap_or(false) {
        handle
            .detach_kernel_driver(INTERFACE)
            .with_context(|| format!("failed to detach kernel driver from interface {INTERFACE}"))?;
    }

    let active_configuration = handle.active_configuration().unwrap_or(0);
    if active_configuration != CONFIGURATION {
        handle
            .set_active_configuration(CONFIGURATION)
            .with_context(|| format!("failed to set configuration {CONFIGURATION}"))?;
    }

    handle
        .claim_interface(INTERFACE)
        .with_context(|| format!("failed to claim interface {INTERFACE}"))?;
    handle
        .set_alternate_setting(INTERFACE, ALT_SETTING)
        .with_context(|| {
            format!("failed to set alternate setting {ALT_SETTING} on interface {INTERFACE}")
        })?;
    Ok(())
}

/// Opened VFS491 command channel (interface 0, alternate setting 0).
pub struct UsbDevice {
    handle: DeviceHandle<rusb::Context>,
    summary: DeviceSummary,
}

impl UsbDevice {
    /// Find and open a matching device.
    ///
    /// If `bus` / `address` are `None`, the device must be unique on the bus;
    /// otherwise the caller has to disambiguate (important with `usbip`).
    pub fn open(
        vendor_id: u16,
        product_id: u16,
        bus: Option<u8>,
        address: Option<u8>,
    ) -> Result<Self> {
        let context = rusb::Context::new().context("failed to initialize libusb")?;
        let devices = context
            .devices()
            .context("failed to enumerate USB devices")?;

        let mut candidates = Vec::new();
        for device in devices.iter() {
            let Ok(descriptor) = device.device_descriptor() else {
                continue;
            };
            if descriptor.vendor_id() != vendor_id || descriptor.product_id() != product_id {
                continue;
            }
            if bus.is_some_and(|wanted| device.bus_number() != wanted) {
                continue;
            }
            if address.is_some_and(|wanted| device.address() != wanted) {
                continue;
            }
            candidates.push(device);
        }

        if candidates.is_empty() {
            let mut other_validity = Vec::new();
            for device in devices.iter() {
                if let Ok(descriptor) = device.device_descriptor() {
                    if descriptor.vendor_id() == VENDOR_ID {
                        other_validity.push(format!(
                            "{:04x}:{:04x} at bus {:03} address {:03}",
                            descriptor.vendor_id(),
                            descriptor.product_id(),
                            device.bus_number(),
                            device.address()
                        ));
                    }
                }
            }
            if other_validity.is_empty() {
                bail!(
                    "no USB device {vendor_id:04x}:{product_id:04x} found; \
                     check `lsusb` / `usbip port` and udev permissions"
                );
            }
            bail!(
                "no USB device {vendor_id:04x}:{product_id:04x} found; \
                 other Validity devices present: {}",
                other_validity.join("; ")
            );
        }

        if candidates.len() > 1 && (bus.is_none() || address.is_none()) {
            let list = candidates
                .iter()
                .map(|device| {
                    format!(
                        "bus {:03} address {:03}",
                        device.bus_number(),
                        device.address()
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            bail!(
                "multiple devices {vendor_id:04x}:{product_id:04x} found ({list}); \
                 select one with --bus and --address"
            );
        }

        let Some(device) = candidates.into_iter().next() else {
            bail!("no USB device {vendor_id:04x}:{product_id:04x} selected");
        };

        let handle = device.open().map_err(|err| match err {
            rusb::Error::Access => anyhow::anyhow!(
                "insufficient permissions to open {vendor_id:04x}:{product_id:04x}; \
                 install a udev rule or run with elevated privileges"
            ),
            other => anyhow::anyhow!("failed to open USB device: {other}"),
        })?;

        // Clear any stale endpoint halt / firmware state left by a previous
        // failed init or capture run before configuring the interface.
        handle
            .reset()
            .context("failed to reset USB device before initialization")?;

        let summary = collect_summary(&device)?;

        configure_interface(&handle)?;

        Ok(Self { handle, summary })
    }

    pub fn summary(&self) -> &DeviceSummary {
        &self.summary
    }

    /// Issue `GET_DESCRIPTOR(Device)` exactly as the vendor device-info ioctl
    /// `0x938ae080` does (`bmRequestType=0x80`, `bRequest=6`, `wValue=0x0100`).
    pub fn read_raw_device_descriptor(&self) -> Result<RawDeviceDescriptor> {
        let mut buf = [0u8; 18];
        let read = self
            .handle
            .read_control(0x80, 0x06, 0x0100, 0, &mut buf, TIMEOUT_CMD_IN)
            .context("GET_DESCRIPTOR(Device) control transfer failed")?;
        if read != buf.len() {
            bail!(
                "GET_DESCRIPTOR(Device) returned {read} bytes, expected {}",
                buf.len()
            );
        }
        Ok(RawDeviceDescriptor(buf))
    }

    /// Clear a halted endpoint after a `rusb::Error::Pipe` (USB STALL).
    fn clear_halt(&self, endpoint: u8) -> Result<()> {
        self.handle
            .clear_halt(endpoint)
            .with_context(|| format!("failed to clear halt on EP 0x{endpoint:02x} after USB STALL"))
    }

    /// Write one command buffer verbatim to bulk OUT EP `0x01`.
    pub fn write_command(&self, data: &[u8]) -> Result<usize> {
        let written = match self.handle.write_bulk(EP_CMD_OUT, data, TIMEOUT_CMD_OUT) {
            Ok(n) => n,
            Err(rusb::Error::Pipe) => {
                self.clear_halt(EP_CMD_OUT)?;
                self.handle
                    .write_bulk(EP_CMD_OUT, data, TIMEOUT_CMD_OUT)
                    .with_context(|| {
                        format!(
                            "bulk OUT failed on EP 0x{EP_CMD_OUT:02x} ({} ms timeout) after clear_halt",
                            TIMEOUT_CMD_OUT.as_millis()
                        )
                    })?
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "bulk OUT failed on EP 0x{EP_CMD_OUT:02x} ({} ms timeout)",
                        TIMEOUT_CMD_OUT.as_millis()
                    )
                });
            }
        };
        if written != data.len() {
            bail!(
                "short bulk OUT write on EP 0x{EP_CMD_OUT:02x}: wrote {written} of {} bytes",
                data.len()
            );
        }
        Ok(written)
    }

    /// Read one reply buffer from bulk IN EP `0x81`.
    pub fn read_reply(&self, buf: &mut [u8]) -> Result<usize> {
        match self.handle.read_bulk(EP_CMD_IN, buf, TIMEOUT_CMD_IN) {
            Ok(n) => Ok(n),
            Err(rusb::Error::Pipe) => {
                self.clear_halt(EP_CMD_IN)?;
                self.handle
                    .read_bulk(EP_CMD_IN, buf, TIMEOUT_CMD_IN)
                    .with_context(|| {
                        format!(
                            "bulk IN failed on EP 0x{EP_CMD_IN:02x} ({} ms timeout) after clear_halt",
                            TIMEOUT_CMD_IN.as_millis()
                        )
                    })
            }
            Err(err) => Err(err).with_context(|| {
                format!(
                    "bulk IN failed on EP 0x{EP_CMD_IN:02x} ({} ms timeout)",
                    TIMEOUT_CMD_IN.as_millis()
                )
            }),
        }
    }

    /// Read one chunk from bulk IN EP `0x82`, returning `None` on timeout.
    /// Used by the swipe capture loop where the total stream length is not
    /// known in advance.
    pub fn read_fp_timeout(&self, buf: &mut [u8], timeout: Duration) -> Result<Option<usize>> {
        if buf.is_empty() {
            return Ok(Some(0));
        }
        match self.handle.read_bulk(EP_FP_IN, buf, timeout) {
            Ok(n) => Ok(Some(n)),
            Err(rusb::Error::Timeout) => Ok(None),
            Err(rusb::Error::Pipe) => {
                self.clear_halt(EP_FP_IN)?;
                match self.handle.read_bulk(EP_FP_IN, buf, timeout) {
                    Ok(n) => Ok(Some(n)),
                    Err(rusb::Error::Timeout) => Ok(None),
                    Err(err) => Err(anyhow::anyhow!(
                        "bulk IN failed on EP 0x{EP_FP_IN:02x} ({} ms timeout) after clear_halt: {err}",
                        timeout.as_millis()
                    )),
                }
            }
            Err(err) => Err(anyhow::anyhow!(
                "bulk IN failed on EP 0x{EP_FP_IN:02x} ({} ms timeout): {err}",
                timeout.as_millis()
            )),
        }
    }

    /// Read exactly `len` bytes from bulk IN EP `0x82` (`usbSensorFpDataDpc`
    /// semantics: chunks of at most `0x4000` bytes, 100 ms timeout per chunk,
    /// looping until the requested length is filled).
    pub fn read_fp_exact(&self, len: usize) -> Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut out = vec![0u8; len];
        let mut offset = 0usize;
        while offset < len {
            let remaining = len.checked_sub(offset).context("fingerprint offset overflow")?;
            let chunk_len = remaining.min(FP_READ_CHUNK);
            let end = offset
                .checked_add(chunk_len)
                .context("fingerprint chunk end overflow")?;
            let buf = out
                .get_mut(offset..end)
                .context("fingerprint chunk range out of bounds")?;
            let read = match self.handle.read_bulk(EP_FP_IN, buf, TIMEOUT_FP_IN) {
                Ok(n) => n,
                Err(rusb::Error::Pipe) => {
                    self.clear_halt(EP_FP_IN)?;
                    self.handle
                        .read_bulk(EP_FP_IN, buf, TIMEOUT_FP_IN)
                        .with_context(|| {
                            format!(
                                "bulk IN failed on EP 0x{EP_FP_IN:02x} at offset {offset}/{len} \
                                 ({} ms timeout) after clear_halt",
                                TIMEOUT_FP_IN.as_millis()
                            )
                        })?
                }
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "bulk IN failed on EP 0x{EP_FP_IN:02x} at offset {offset}/{len} \
                             ({} ms timeout)",
                            TIMEOUT_FP_IN.as_millis()
                        )
                    });
                }
            };
            if read == 0 {
                bail!("no data on EP 0x{EP_FP_IN:02x} at offset {offset}/{len} (vendor status 2)");
            }
            offset = offset
                .checked_add(read)
                .context("fingerprint byte count overflow")?;
        }
        Ok(out)
    }
}

impl Drop for UsbDevice {
    fn drop(&mut self) {
        let _ = self.handle.release_interface(INTERFACE);
    }
}
