use abootimg_oxide::{binrw::io::Cursor, Header, HeaderV0Versioned, HeaderV3, OsVersionPatch};
use anyhow::{anyhow, bail, Context, Result};
use std::fs;
use std::path::Path;

/// The page size of a version 3 or 4 header, which keeps none of its own.
const V3_PAGE: usize = 4096;

/// The most that may follow a boot image's sections and still be kept: the
/// signature patch OPPO's bootloader wants after the image on these phones
/// is 1280 bytes, and a whole partition's padding is megabytes.
const TRAILER_MAX: usize = 8 << 10;

/// The parts of a version 0 image that a version 3 header cannot carry. Kept
/// verbatim so an image read from an OPPO phone is written back the same way.
pub struct Legacy {
    pub header: abootimg_oxide::HeaderV0,
    pub second: Vec<u8>,
    pub dtbo: Vec<u8>,
    pub dtb: Vec<u8>,
    pub trailer: Vec<u8>,
}

/// A boot image: a version 3/4 header, or the version 0 header of an older
/// OPPO phone kept beside an equivalent version 3 header for the callers that
/// only read kernel, ramdisk and the common header fields.
pub struct BootImage {
    pub header: HeaderV3,
    pub kernel: Vec<u8>,
    pub ramdisk: Vec<u8>,
    /// The original version 0 image, when that is what was read.
    pub legacy: Option<Legacy>,
}

fn section(bytes: &[u8], at: usize, len: u32, what: &str) -> Result<Vec<u8>> {
    let end = at + len as usize;
    bytes.get(at..end).map(<[u8]>::to_vec).ok_or_else(|| anyhow!("{what} runs past the end of the image"))
}

/// What may follow a boot image's sections: a signature patch with the
/// partition's padding after it taken off.
fn trailer(rest: &[u8]) -> Vec<u8> {
    let kept = match rest.iter().rposition(|b| *b != 0) {
        Some(last) => &rest[..=last],
        None => &[],
    };
    if kept.len() > TRAILER_MAX { Vec::new() } else { kept.to_vec() }
}

impl BootImage {
    pub fn read(path: &Path) -> Result<Self> {
        let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        BootImage::parse(&bytes).with_context(|| format!("read {}", path.display()))
    }

    /// Parse a version 3/4 image, or a version 0 image as older OPPO phones
    /// carry it.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        match Header::parse(&mut Cursor::new(bytes)).context("header")? {
            Header::V3(h) => {
                let kernel = section(bytes, HeaderV3::kernel_position(), h.kernel_size, "kernel")?;
                let ramdisk = section(bytes, h.ramdisk_position(), h.ramdisk_size, "ramdisk")?;
                Ok(BootImage { header: h, kernel, ramdisk, legacy: None })
            }
            Header::V0(v0) => {
                anyhow::ensure!(v0.page_size != 0, "the header names no page size");
                let (dtbo, dtb) = match &v0.versioned {
                    HeaderV0Versioned::V0 => (Vec::new(), Vec::new()),
                    HeaderV0Versioned::V1 { recovery_dtbo_size, .. } => (section(bytes, v0.recovery_dtbo_position(), *recovery_dtbo_size, "recovery DTBO")?, Vec::new()),
                    HeaderV0Versioned::V2 { recovery_dtbo_size, dtb_size, .. } => (
                        section(bytes, v0.recovery_dtbo_position(), *recovery_dtbo_size, "recovery DTBO")?,
                        section(bytes, v0.dtb_position().expect("a version 2 header names the device tree's position"), *dtb_size, "device tree")?,
                    ),
                };
                let kernel = section(bytes, v0.kernel_position(), v0.kernel_size, "kernel")?;
                let ramdisk = section(bytes, v0.ramdisk_position(), v0.ramdisk_size, "ramdisk")?;
                let second = section(bytes, v0.second_bootloader_position(), v0.second_bootloader_size, "second stage bootloader")?;
                let rest = trailer(bytes.get(v0.boot_image_size()..).unwrap_or_default());
                // A version 3 header standing in for callers that only look at
                // the common fields. It is never written for a legacy image.
                let header = HeaderV3 {
                    kernel_size: 0,
                    ramdisk_size: 0,
                    osversionpatch: OsVersionPatch(0),
                    cmdline: Box::new([0; 1536]),
                    v4_signature_size: None,
                };
                Ok(BootImage {
                    header,
                    kernel,
                    ramdisk,
                    legacy: Some(Legacy { header: v0, second, dtbo, dtb, trailer: rest }),
                })
            }
        }
    }

    /// Whether this image came from a phone whose boot header is version 0,
    /// and so must be written back without an AVB footer.
    pub fn is_legacy(&self) -> bool {
        self.legacy.is_some()
    }

    /// The page the image's sections are laid out on, as its header says.
    pub fn page_size(&self) -> usize {
        match &self.legacy {
            Some(l) => l.header.page_size as usize,
            None => V3_PAGE,
        }
    }

    /// The image with sizes taken from its parts. A legacy image keeps its
    /// version 0 header and whatever followed its sections; a modern image
    /// keeps its version but carries no boot signature.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let size = |part: &[u8], what: &str| u32::try_from(part.len()).with_context(|| format!("{what} size"));
        if let Some(l) = &self.legacy {
            let mut header = l.header.clone();
            header.kernel_size = size(&self.kernel, "kernel")?;
            header.ramdisk_size = size(&self.ramdisk, "ramdisk")?;
            header.second_bootloader_size = size(&l.second, "second stage bootloader")?;
            match &mut header.versioned {
                HeaderV0Versioned::V0 => anyhow::ensure!(
                    l.dtbo.is_empty() && l.dtb.is_empty(),
                    "a version 0 image holds no recovery DTBO and no device tree"
                ),
                HeaderV0Versioned::V1 { recovery_dtbo_size, .. } => {
                    *recovery_dtbo_size = size(&l.dtbo, "recovery DTBO")?;
                    anyhow::ensure!(l.dtb.is_empty(), "a version 1 image holds no device tree");
                }
                HeaderV0Versioned::V2 { recovery_dtbo_size, dtb_size, .. } => {
                    *recovery_dtbo_size = size(&l.dtbo, "recovery DTBO")?;
                    *dtb_size = size(&l.dtb, "device tree")?;
                }
            }
            let page = header.page_size as usize;
            let mut out = Vec::new();
            Header::V0(header).write(&mut out).context("write header")?;
            pad(&mut out, page);
            out.extend_from_slice(&self.kernel);
            pad(&mut out, page);
            out.extend_from_slice(&self.ramdisk);
            pad(&mut out, page);
            out.extend_from_slice(&l.second);
            pad(&mut out, page);
            out.extend_from_slice(&l.dtbo);
            pad(&mut out, page);
            out.extend_from_slice(&l.dtb);
            pad(&mut out, page);
            out.extend_from_slice(&l.trailer);
            return Ok(out);
        }
        let mut header = self.header.clone();
        header.kernel_size = size(&self.kernel, "kernel")?;
        header.ramdisk_size = size(&self.ramdisk, "ramdisk")?;
        header.v4_signature_size = header.v4_signature_size.map(|_| 0);
        let mut out = Vec::new();
        Header::V3(header).write(&mut out).context("write header")?;
        pad(&mut out, V3_PAGE);
        out.extend_from_slice(&self.kernel);
        pad(&mut out, V3_PAGE);
        out.extend_from_slice(&self.ramdisk);
        pad(&mut out, V3_PAGE);
        Ok(out)
    }
}

fn pad(out: &mut Vec<u8>, page: usize) {
    out.resize(out.len().div_ceil(page) * page, 0);
}
