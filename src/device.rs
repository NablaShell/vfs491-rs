//! Device profiles for the Validity Falcon USB sensors supported by this driver.
//!
//! The 4.5-118 vendor binary shares almost all protocol code between the
//! VFS491 (`138a:003d`) and VFS495 (`138a:003f`). The verified differences are
//! the PID itself, the EFI firmware resource ID for firmware word `0x3c04`
//! (`scsGetEFIResourceIdAndSize`, ID `0x68` vs `0x6e`) and a first-time
//! `GetVersion` internal status `0x212` quirk in `scsFalconDeviceInit` that only
//! advances init state for PID `0x3f`.
//!
//! TLS cipher suites, server public keys, firmware patch blobs, print configs,
//! frame header geometry and `VFS4xx_12A` pixel/permutation tables are identical
//! between both PIDs in that binary.

use clap::ValueEnum;

use crate::image::{
    FRAME_HEADER_LEN, FULL_STRIP_LEN, IMAGE_MAX_HEIGHT, IMAGE_WIDTH, PRIMARY_STRIP_LEN,
    VFS4XX_12A_LAYOUT_COLUMNS, VFS4XX_RUNTIME_PERM,
};
use crate::protocol::{self, EfiResource};
use crate::usb::{PRODUCT_ID_VFS491, PRODUCT_ID_VFS495};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DeviceModel {
    Vfs491,
    Vfs495,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceQuirks {
    /// `scsFalconDeviceInit` advances the init step on internal status `0x212`
    /// (first-time `GetVersion` with `ver[0x18] == 0`) only for PID `0x3f`.
    pub first_time_get_version_0x212_advances_init: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceProfile {
    pub model: DeviceModel,
    pub product_id: u16,
    pub display_name: &'static str,
    pub patch1_asset: &'static str,
    pub patch2_asset: &'static str,
    pub capture_dir: &'static str,
    pub run_patch_asset: &'static str,
    pub image_width: usize,
    pub image_max_height: usize,
    pub frame_header_len: usize,
    pub primary_strip_len: usize,
    pub full_strip_len: usize,
    /// Static layout IDs (`PriPixelLayout || SecPixelLayout`), not a permutation.
    pub layout_columns: &'static [u16; FULL_STRIP_LEN],
    /// Runtime input-index -> output-index permutation used by `UnpackLineRT`.
    pub runtime_perm: &'static [u16; FULL_STRIP_LEN],
    pub efi_resource_id_3c04: u8,
    pub quirks: DeviceQuirks,
}

impl DeviceProfile {
    pub const VFS491: Self = Self {
        model: DeviceModel::Vfs491,
        product_id: PRODUCT_ID_VFS491,
        display_name: "VFS491",
        patch1_asset: "patch1.bin",
        patch2_asset: "patch2.bin",
        capture_dir: "capture",
        run_patch_asset: "runpatch_e12.bin",
        image_width: IMAGE_WIDTH,
        image_max_height: IMAGE_MAX_HEIGHT,
        frame_header_len: FRAME_HEADER_LEN,
        primary_strip_len: PRIMARY_STRIP_LEN,
        full_strip_len: FULL_STRIP_LEN,
        layout_columns: &VFS4XX_12A_LAYOUT_COLUMNS,
        runtime_perm: &VFS4XX_RUNTIME_PERM,
        efi_resource_id_3c04: 0x68,
        quirks: DeviceQuirks {
            first_time_get_version_0x212_advances_init: false,
        },
    };

    pub const VFS495: Self = Self {
        model: DeviceModel::Vfs495,
        product_id: PRODUCT_ID_VFS495,
        display_name: "VFS495",
        patch1_asset: "patch1.bin",
        patch2_asset: "patch2.bin",
        capture_dir: "capture",
        run_patch_asset: "runpatch_e12.bin",
        image_width: IMAGE_WIDTH,
        image_max_height: IMAGE_MAX_HEIGHT,
        frame_header_len: FRAME_HEADER_LEN,
        primary_strip_len: PRIMARY_STRIP_LEN,
        full_strip_len: FULL_STRIP_LEN,
        layout_columns: &VFS4XX_12A_LAYOUT_COLUMNS,
        runtime_perm: &VFS4XX_RUNTIME_PERM,
        efi_resource_id_3c04: 0x6e,
        quirks: DeviceQuirks {
            first_time_get_version_0x212_advances_init: true,
        },
    };

    pub const fn for_model(model: DeviceModel) -> Self {
        match model {
            DeviceModel::Vfs491 => Self::VFS491,
            DeviceModel::Vfs495 => Self::VFS495,
        }
    }

    pub const fn for_pid(product_id: u16) -> Option<Self> {
        match product_id {
            PRODUCT_ID_VFS491 => Some(Self::VFS491),
            PRODUCT_ID_VFS495 => Some(Self::VFS495),
            _ => None,
        }
    }

    pub fn efi_resource_for(&self, firmware_word: u16) -> Option<EfiResource> {
        protocol::efi_resource_for(firmware_word, self.product_id)
    }

    pub fn describe(&self) -> String {
        format!(
            "{} (PID 0x{:04x}, image {}x{}, header {} B, strip {}/{} B, EFI 0x3c04 resource 0x{:02x}, \
             first-time 0x212 init quirk {})",
            self.display_name,
            self.product_id,
            self.image_width,
            self.image_max_height,
            self.frame_header_len,
            self.primary_strip_len,
            self.full_strip_len,
            self.efi_resource_id_3c04,
            self.quirks.first_time_get_version_0x212_advances_init,
        )
    }
}

impl Default for DeviceProfile {
    fn default() -> Self {
        Self::VFS491
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;

    fn quirk_flag(profile: DeviceProfile) -> bool {
        profile.quirks.first_time_get_version_0x212_advances_init
    }

    #[test]
    fn default_profile_is_vfs491() {
        let profile = DeviceProfile::default();
        assert_eq!(profile.model, DeviceModel::Vfs491);
        assert_eq!(profile.product_id, 0x003d);
        assert_eq!(DeviceProfile::for_pid(0x003d), Some(profile));
    }

    #[test]
    fn vfs495_profile_uses_pid_and_efi_resource_0x6e() -> anyhow::Result<()> {
        let profile = DeviceProfile::for_pid(0x003f).context("VFS495 profile")?;
        assert_eq!(profile.model, DeviceModel::Vfs495);
        assert_eq!(profile.product_id, 0x003f);
        assert_eq!(
            profile.efi_resource_for(0x3c04),
            Some(EfiResource {
                id: 0x6e,
                size: 0x4e000
            })
        );
        assert_eq!(
            DeviceProfile::VFS491.efi_resource_for(0x3c04),
            Some(EfiResource {
                id: 0x68,
                size: 0x4e000
            })
        );
        assert!(quirk_flag(profile));
        assert!(!quirk_flag(DeviceProfile::VFS491));
        Ok(())
    }

    #[test]
    fn profiles_share_frame_geometry_and_patch_assets() {
        let vfs491 = DeviceProfile::VFS491;
        let vfs495 = DeviceProfile::VFS495;
        assert_eq!(vfs491.image_width, 200);
        assert_eq!(vfs491.image_max_height, 300);
        assert_eq!(vfs491.layout_columns.len(), 264);
        assert_eq!(vfs491.runtime_perm.first(), Some(&199));
        assert_eq!(vfs495.image_width, vfs491.image_width);
        assert_eq!(vfs495.runtime_perm, vfs491.runtime_perm);
        assert_eq!(vfs495.layout_columns, vfs491.layout_columns);
        assert_eq!(vfs495.patch1_asset, vfs491.patch1_asset);
        assert_eq!(vfs495.patch2_asset, vfs491.patch2_asset);
        assert_eq!(DeviceProfile::for_pid(0x1234), None);
    }
}
