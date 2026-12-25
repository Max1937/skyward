use crate::{Canvas, Rgba, Theme, geom::Rect, widgets};
use anyhow::{Context, Result, ensure};
use image::{DynamicImage, ImageDecoder, ImageFormat, ImageReader, Limits, imageops::FilterType};
use std::{io::Cursor, path::Path, sync::Arc};

pub const MAX_IMAGE_BYTES: usize = 32 * 1024 * 1024;
const MAX_PIXELS: u64 = 24_000_000;
const MAX_EDGE: u32 = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind { Image, Audio, Video }

impl Kind {
    pub fn from_name(name: &str) -> Option<Self> {
        match Path::new(name).extension()?.to_str()?.to_ascii_lowercase().as_str() {
            "jpg" | "jpeg" | "png" | "webp" | "gif" | "bmp" | "ico" | "tif" | "tiff" => Some(Self::Image),
            "mp3" | "flac" | "wav" | "m4a" | "aac" | "ogg" | "oga" | "opus" => Some(Self::Audio),
            "mp4" | "m4v" | "mkv" | "webm" | "mov" | "avi" | "3gp" | "mpeg" | "mpg" => Some(Self::Video),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Frame {
    size: (u32, u32),
    pixels: Arc<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct BrowserFrame {
    size: (u32, u32),
    pixels: Arc<Vec<u8>>,
}

impl BrowserFrame {
    pub fn size(&self) -> (u32, u32) { self.size }

    pub fn bgrx(size: (u32, u32), pixels: Vec<u8>) -> Result<Self> {
        Self::shared_bgrx(size, Arc::new(pixels))
    }

    pub fn shared_bgrx(size: (u32, u32), pixels: Arc<Vec<u8>>) -> Result<Self> {
        let count = u64::from(size.0) * u64::from(size.1);
        ensure!(count > 0 && count <= MAX_PIXELS, "invalid browser frame dimensions");
        ensure!(pixels.len() == count as usize * 4, "invalid browser pixel count");
        Ok(Self { size, pixels })
    }

    /// A conservative source rectangle, with horizontal edges at block boundaries.
    pub(crate) fn changed_area(&self, previous: &Self) -> Option<Rect> {
        debug_assert_eq!(self.size, previous.size);
        if Arc::ptr_eq(&self.pixels, &previous.pixels) { return None; }
        const BLOCK: usize = 64 * 4;
        let (width, height) = self.size;
        let stride = width as usize * 4;
        let blocks = stride.div_ceil(BLOCK);
        let mut left = blocks;
        let mut right = 0;
        let mut top = height as usize;
        let mut bottom = 0;
        for (y, (a, b)) in self.pixels.chunks_exact(stride)
            .zip(previous.pixels.chunks_exact(stride)).enumerate()
        {
            if a == b { continue; }
            top = top.min(y);
            bottom = y + 1;
            let pairs = || a.chunks(BLOCK).zip(b.chunks(BLOCK));
            if let Some(first) = pairs().take(left).position(|(a, b)| a != b) { left = first; }
            if let Some(last) = pairs().rev().take(blocks - right).position(|(a, b)| a != b) {
                right = blocks - last;
            }
        }
        (top < bottom).then(|| {
            let x = (left * BLOCK / 4) as u32;
            let end = width.min((right * BLOCK / 4) as u32);
            Rect::new(x as f32, top as f32, (end - x) as f32, (bottom - top) as f32)
        })
    }

    pub fn draw(&self, canvas: &mut Canvas, bounds: Rect, clip: Rect) {
        let (width, height) = self.size;
        if bounds.w <= 0.0 || bounds.h <= 0.0 { return; }
        let cols = canvas.cols();
        let rows = canvas.held();
        let left = (bounds.x.max(clip.x).round() as u32).max(cols.start);
        let right = ((bounds.x + bounds.w).min(clip.x + clip.w).round() as u32).min(cols.end);
        let top = (bounds.y.max(clip.y).round() as u32).max(rows.start);
        let bottom = ((bounds.y + bounds.h).min(clip.y + clip.h).round() as u32).min(rows.end);
        if left >= right || top >= bottom { return; }
        let (scale_x, scale_y) = (width as f32 / bounds.w, height as f32 / bounds.h);
        let columns = (left..right)
            .map(|x| (((x as f32 + 0.5 - bounds.x) * scale_x) as u32).min(width - 1) as usize)
            .collect::<Vec<_>>();
        let pitch = (cols.end - cols.start) as usize * 4;
        let row_offset = (left - cols.start) as usize * 4;
        let bytes = columns.len() * 4;
        for y in top..bottom {
            let source_y = (((y as f32 + 0.5 - bounds.y) * scale_y) as u32).min(height - 1);
            let source_start = (source_y * width * 4) as usize;
            let source = self.pixels[source_start..][..width as usize * 4].as_chunks::<4>().0;
            let dest_start = (y - rows.start) as usize * pitch + row_offset;
            let dest = canvas.data[dest_start..][..bytes].as_chunks_mut::<4>().0;
            for (pixel, &column) in dest.iter_mut().zip(&columns) {
                let [blue, green, red, _] = source[column];
                *pixel = [red, green, blue, 255];
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct View {
    pub name: String,
    pub kind: Kind,
    pub frame: Option<Frame>,
    pub status: Option<String>,
    pub photo: Photo,
    pub(crate) movie: Movie,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Movie {
    pub duration: Option<u32>,
    pub position: u32,
    pub generation: u32,
    pub paused: bool,
    pub ended: bool,
    pub pending: bool,
    pub visible: bool,
    pub hide_at: Option<u64>,
    pub scrub: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Zoom { Out, Fit, In }

const ZOOM: [f32; 5] = [1.0, 1.5, 2.0, 3.0, 4.0];

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Photo {
    step: usize,
    pan: (f32, f32),
}

impl Photo {
    pub fn percent(&self) -> u32 { (ZOOM[self.step] * 100.0) as u32 }

    pub fn can_zoom(&self, action: Zoom) -> bool {
        match action {
            Zoom::Out | Zoom::Fit => self.step != 0,
            Zoom::In => self.step + 1 < ZOOM.len(),
        }
    }

    pub fn viewport(theme: &Theme) -> Rect {
        let top = widgets::bar_bottom(theme) + theme.m.dp(44.0);
        let bottom = theme.m.h as f32 - theme.m.dp(82.0);
        Rect::new(0.0, top, theme.m.w as f32, (bottom - top).max(1.0))
    }

    fn extent(&self, size: (u32, u32), viewport: Rect) -> (f32, f32) {
        let (width, height) = (size.0 as f32, size.1 as f32);
        let scale = (viewport.w / width).min(viewport.h / height).min(1.0) * ZOOM[self.step];
        (width * scale, height * scale)
    }

    pub fn zoom(&mut self, action: Zoom, size: (u32, u32), viewport: Rect) {
        if !self.can_zoom(action) { return }
        let previous = self.step;
        self.step = match action { Zoom::Out => previous - 1, Zoom::Fit => 0, Zoom::In => previous + 1 };
        let ratio = ZOOM[self.step] / ZOOM[previous];
        self.pan = (self.pan.0 * ratio, self.pan.1 * ratio);
        self.translate(0.0, 0.0, size, viewport);
    }

    pub fn translate(&mut self, dx: f32, dy: f32, size: (u32, u32), viewport: Rect) {
        let (width, height) = self.extent(size, viewport);
        let max_x = ((width - viewport.w) * 0.5).max(0.0);
        let max_y = ((height - viewport.h) * 0.5).max(0.0);
        self.pan = ((self.pan.0 + dx).clamp(-max_x, max_x), (self.pan.1 + dy).clamp(-max_y, max_y));
    }

    pub fn draw(&self, frame: &Frame, canvas: &mut Canvas, viewport: Rect) {
        let (width, height) = self.extent(frame.size(), viewport);
        let (x, y) = viewport.centre();
        let bounds = Rect::new(x + self.pan.0 - width * 0.5, y + self.pan.1 - height * 0.5, width, height);
        frame.draw_scaled(canvas, bounds, viewport);
    }
}

pub fn movie_back(theme: &Theme) -> Rect {
    let size = theme.m.dp(44.0);
    let inset = theme.m.dp(12.0);
    Rect::new(theme.m.w as f32 - size - inset, inset, size, size)
}

impl Frame {
    pub fn rgba(size: (u32, u32), pixels: Vec<u8>) -> Result<Self> {
        Self::shared_rgba(size, Arc::new(pixels))
    }

    pub fn shared_rgba(size: (u32, u32), pixels: Arc<Vec<u8>>) -> Result<Self> {
        ensure!(size.0 > 0 && size.1 > 0 && u64::from(size.0) * u64::from(size.1) <= MAX_PIXELS, "invalid media dimensions");
        ensure!(pixels.len() == size.0 as usize * size.1 as usize * 4, "invalid media pixel count");
        Ok(Self { size, pixels })
    }

    pub fn decode(bytes: &[u8], bounds: (u32, u32)) -> Result<Self> {
        ensure!(bytes.len() <= MAX_IMAGE_BYTES, "image exceeds 32 MiB");
        ensure!(bounds.0 > 0 && bounds.1 > 0 && bounds.0 <= MAX_EDGE && bounds.1 <= MAX_EDGE
            && u64::from(bounds.0) * u64::from(bounds.1) <= MAX_PIXELS, "invalid preview bounds");
        let mut reader = ImageReader::new(Cursor::new(bytes)).with_guessed_format()?;
        ensure!(matches!(reader.format(), Some(ImageFormat::Jpeg | ImageFormat::Png | ImageFormat::WebP | ImageFormat::Gif | ImageFormat::Bmp | ImageFormat::Ico | ImageFormat::Tiff)), "unsupported image format");
        let mut limits = Limits::default();
        limits.max_image_width = Some(MAX_EDGE);
        limits.max_image_height = Some(MAX_EDGE);
        limits.max_alloc = Some(128 * 1024 * 1024);
        reader.limits(limits);
        let mut decoder = reader.into_decoder()?;
        let (width, height) = decoder.dimensions();
        ensure!(width != 0 && height != 0 && width <= MAX_EDGE && height <= MAX_EDGE
            && u64::from(width) * u64::from(height) <= MAX_PIXELS, "image exceeds pixel limit");
        let orientation = decoder.orientation().context("read image orientation")?;
        let mut picture = DynamicImage::from_decoder(decoder).context("decode image")?;
        picture.apply_orientation(orientation);
        if picture.width() > bounds.0 || picture.height() > bounds.1 {
            picture = picture.resize(bounds.0, bounds.1, FilterType::Triangle);
        }
        let picture = picture.into_rgba8();
        Self::rgba(picture.dimensions(), picture.into_raw())
    }

    /// Draw this frame into `bounds`, limited to `clip`.
    pub fn draw_scaled(&self, canvas: &mut Canvas, bounds: Rect, clip: Rect) {
        let left = bounds.x.max(clip.x).round() as i32;
        let right = (bounds.x + bounds.w).min(clip.x + clip.w).round() as i32;
        let top = bounds.y.max(clip.y).round() as i32;
        let bottom = (bounds.y + bounds.h).min(clip.y + clip.h).round() as i32;
        let (width, height) = self.size;
        let (sx, sy) = (width as f32 / bounds.w, height as f32 / bounds.h);
        let columns = (left..right).map(|x| ((((x as f32 + 0.5 - bounds.x) * sx) as u32).min(width - 1) * 4) as usize).collect::<Vec<_>>();
        for y in top..bottom {
            let row = ((y as f32 + 0.5 - bounds.y) * sy) as u32;
            let offset = (row.min(height - 1) * width * 4) as usize;
            for (x, column) in (left..right).zip(&columns) {
                let pixel = &self.pixels[offset + column..][..4];
                canvas.blend(x, y, Rgba::rgb(pixel[0], pixel[1], pixel[2]).with_alpha(pixel[3]), 1.0);
            }
        }
    }

    /// Fill the whole canvas from a frame that is an exact integer
    /// divisor of it (for example 360x760 on a 720x1520 panel), by
    /// repeating each pixel into a block. This is a row of memcpy calls
    /// instead of a million blends, so a lower-resolution decode can
    /// still cover the whole screen smoothly.
    pub fn fill_video_factor(&self, canvas: &mut Canvas, factor: usize) -> bool {
        if !canvas.whole()
            || factor == 0
            || canvas.w != self.size.0 * factor as u32
            || canvas.h != self.size.1 * factor as u32
            || self.pixels.len() != (self.size.0 as usize * self.size.1 as usize * 4)
        {
            return false;
        }
        let sw = self.size.0 as usize;
        let sh = self.size.1 as usize;
        let stride = sw * 4;
        for y in 0..sh {
            let src = &self.pixels[y * stride..(y + 1) * stride];
            // Build one expanded row, then copy it factor times.
            let mut wide = Vec::with_capacity(stride * factor);
            for px in src.chunks_exact(4) {
                for _ in 0..factor {
                    wide.extend_from_slice(px);
                }
            }
            for dy in 0..factor {
                let row = (y * factor + dy) * canvas.w as usize * 4;
                canvas.data[row..row + wide.len()].copy_from_slice(&wide);
            }
        }
        true
    }

    pub fn fill_video(&self, canvas: &mut Canvas) {
        let (width, height) = self.size;
        if canvas.whole() && (canvas.w, canvas.h) == self.size {
            canvas.data.copy_from_slice(&self.pixels);
            return;
        }
        if canvas.whole() && width.is_multiple_of(2) && height.is_multiple_of(2)
            && (canvas.w * 2, canvas.h * 2) == (width * 3, height * 3)
        {
            let source_pitch = width as usize * 4;
            let pitch = canvas.w as usize * 4;
            let scale_row = |target: &mut [u8], source: &[u8]| {
                for (triple, pair) in target.as_chunks_mut::<12>().0.iter_mut().zip(source.as_chunks::<8>().0) {
                    let [red, green, blue, _, next_red, next_green, next_blue, _] = *pair;
                    *triple = [red, green, blue, 255, red, green, blue, 255, next_red, next_green, next_blue, 255];
                }
            };
            for (scaled, source) in canvas.data.chunks_exact_mut(pitch * 3).zip(self.pixels.chunks_exact(source_pitch * 2)) {
                let (first, rest) = scaled.split_at_mut(pitch);
                let (source_first, source_next) = source.split_at(source_pitch);
                let (second, third) = rest.split_at_mut(pitch);
                scale_row(first, source_first);
                second.copy_from_slice(first);
                scale_row(third, source_next);
            }
            return;
        }
        let columns = (0..canvas.w).map(|x| (x * width / canvas.w * 4) as usize).collect::<Vec<_>>();
        for y in canvas.held() {
            let row = (y * height / canvas.h * width * 4) as usize;
            canvas.paint_row(y, |x| {
                let pixel = &self.pixels[row + columns[x]..][..4];
                Rgba::rgb(pixel[0], pixel[1], pixel[2])
            });
        }
    }

    pub fn size(&self) -> (u32, u32) { self.size }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_frame_clips_to_canvas_band_without_rescaling() {
        let frame = BrowserFrame::bgrx((2, 2), vec![1, 2, 3, 0, 4, 5, 6, 0, 7, 8, 9, 0, 10, 11, 12, 0]).unwrap();
        let mut canvas = Canvas::band(4, 4, 1..4, 2..4, Rgba::rgb(0, 0, 0));
        frame.draw(&mut canvas, Rect::new(0.0, 0.0, 4.0, 4.0), Rect::new(0.0, 0.0, 4.0, 3.0));
        assert_eq!(canvas.data, [6, 5, 4, 255].repeat(2).into_iter()
            .chain([12, 11, 10, 255].repeat(2)).chain([0, 0, 0, 255].repeat(2)).collect::<Vec<_>>());
    }

    #[test]
    fn media_dispatch_is_case_insensitive_and_does_not_claim_flash_images() {
        assert_eq!(Kind::from_name("photo.JPEG"), Some(Kind::Image));
        assert_eq!(Kind::from_name("song.FLAC"), Some(Kind::Audio));
        assert_eq!(Kind::from_name("movie.MKV"), Some(Kind::Video));
        assert_eq!(Kind::from_name("recovery.img"), None);
        assert_eq!(Kind::from_name("list.m3u"), None);
    }

    #[test]
    fn decodes_images_without_cropping_and_rejects_invalid_data() {
        let screenshot = Canvas::filled(4, 2, Rgba::rgb(9, 31, 99));
        let mut png = Vec::new();
        screenshot.write_png(&mut png).unwrap();
        let frame = Frame::decode(&png, (2, 3)).unwrap();
        assert_eq!(frame.size(), (2, 1));
        assert_eq!(&frame.pixels[..4], &[9, 31, 99, 255]);
        assert!(Frame::decode(b"fake.png", (2, 3)).is_err());
        assert!(Frame::decode(&png, (0, 3)).is_err());
    }

    #[test]
    fn three_to_two_video_scaling_matches_the_generic_blit() {
        let pixels = (0..4 * 4 * 4).collect();
        let frame = Frame::rgba((4, 4), pixels).unwrap();
        let mut whole = Canvas::new(6, 6);
        frame.fill_video(&mut whole);
        let mut band = Canvas::band(6, 6, 1..5, 0..6, Rgba::rgb(0, 0, 0));
        frame.fill_video(&mut band);
        assert_eq!(&whole.data[24..120], &band.data);
        assert_eq!(&whole.data[..24], &[0, 1, 2, 255, 0, 1, 2, 255, 4, 5, 6, 255, 8, 9, 10, 255, 8, 9, 10, 255, 12, 13, 14, 255]);
    }
}
