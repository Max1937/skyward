use crate::waveform::{made, scaled, share, ticks, RATE, TICKS_RATE};
use anyhow::{anyhow, ensure, Context, Result};
use evdev::raw_stream::RawDevice;
use skyward_config::Strength;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// linux/input-event-codes.h
const EV_FF: u16 = 0x15;
const FF_PERIODIC: u16 = 0x51;
const FF_CUSTOM: u16 = 0x5d;

/// The ticks play at this share of the drive the driver gives samples at in
/// full, whatever the slider says: the 17 Ultra's own system plays them at
/// 3527 mV of the 8500 mV its device tree gives.
const TICKS_STRENGTH: f32 = 0.415;
/// The ticks of the screen going off stay loaded this long after their
/// samples have run out, so the motor comes to rest before they are taken
/// away.
const TICKS_REST: Duration = Duration::from_millis(40);

/// How long a click and the ticks play on a motor driven through sysfs,
/// where the driver takes a length rather than samples. The A57's timed
/// motor needs longer than the few swings a sample player does: 35 ms is
/// too short to be felt, while 150 ms is the length its own system uses.
const LEDS_CLICK: Duration = Duration::from_millis(250);
const LEDS_TICKS: Duration = Duration::from_millis(280);

/// The vibration motor, played either through the kernel's force-feedback
/// events or, on phones like the OPPO A57 whose driver is a timed output,
/// through the driver's own sysfs switch. The driver fills its queue with a
/// made click's samples as the click is loaded, refilling it for no second
/// play, and keeps the click playing after its samples have run out, even
/// when told to stop, until the click is taken away. So each click is loaded
/// as it is played, at the strength the slider gives, and taken away once it
/// has played out. A timed output takes a length and stops itself.
pub struct Haptics {
    /// The force-feedback device, on a phone whose driver plays samples.
    dev: Option<File>,
    /// The driver's own switch, on a phone whose motor is a timed output.
    leds: Option<Leds>,
    click: Click,
    ticks: Click,
    strength: Strength,
    /// Whether the driver is given the strength in the samples it plays.
    scale_samples: bool,
    /// The click playing, by its slot and its count, until it is taken
    /// away; a click taken away early by the next is not taken away again.
    playing: Arc<Mutex<Option<(i16, u64)>>>,
    clicks: u64,
}

/// What a click is.
enum Click {
    /// A waveform the driver keeps, by its number. The driver says how long
    /// it plays as it loads it.
    Kept(i16),
    /// Samples made at the motor's resonant frequency, which the driver
    /// plays as they are, at `rate` a second.
    Samples { data: Vec<i8>, rate: u32 },
}

/// A motor the driver runs for a length written to it, as the Qualcomm
/// haptics driver on the OPPO A57 does: the length goes in first, then how
/// hard it drives, then the switch that starts it.
struct Leds {
    duration: PathBuf,
    brightness: PathBuf,
    activate: PathBuf,
    max: u32,
}

impl Leds {
    /// The switch, where the phone's driver keeps it.
    fn open() -> Result<Leds> {
        let dir = Path::new("/sys/class/leds/vibrator");
        let (duration, brightness, activate) = (dir.join("duration"), dir.join("brightness"), dir.join("activate"));
        ensure!(
            duration.exists() && brightness.exists() && activate.exists(),
            "{} is not a motor this phone offers",
            dir.display()
        );
        let max = fs::read_to_string(dir.join("max_brightness"))
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .unwrap_or(100);
        // The driver starts at a conservative 2000 mV, which is barely felt
        // on this phone's motor; its own system and TWRP drive it harder.
        // Raise the voltage limit before any click, and leave it alone
        // where the driver does not offer the switch.
        let vmax = dir.join("vmax_mv");
        if vmax.exists() {
            let now = fs::read_to_string(&vmax).ok().and_then(|v| v.trim().parse::<u32>().ok()).unwrap_or(0);
            // The driver defaults to 2000 mV, barely felt on this motor; its
            // own system drives it harder. 8000 mV gives the firmest tap the
            // driver allows; the motor takes only what it needs.
            if now < 8000 && fs::write(&vmax, "8000").is_err() {
                eprintln!("haptics: the motor would not take a higher voltage");
            }
        }
        Ok(Leds { duration, brightness, activate, max })
    }

    /// Run the motor for `length` at `share` of its full drive. The driver
    /// stops it when the length runs out, so nothing has to stop it after.
    fn play(&self, share: f32, length: Duration) -> Result<()> {
        let level = (share.clamp(0.0, 1.0) * self.max as f32).round().max(1.0) as u32;
        fs::write(&self.duration, length.as_millis().to_string()).with_context(|| format!("set {}", self.duration.display()))?;
        fs::write(&self.brightness, level.to_string()).with_context(|| format!("set {}", self.brightness.display()))?;
        fs::write(&self.activate, "1").with_context(|| format!("set {}", self.activate.display()))?;
        Ok(())
    }
}

impl Haptics {
    /// The force-feedback device and the configured click, or the driver's
    /// own switch on a phone whose motor is a timed output. Loading a click
    /// fills the driver's queue with what it plays, so the click is loaded
    /// only as it is played.
    pub fn open(cfg: &skyward_config::Haptics) -> Result<Haptics> {
        let (dev, leds, hz) = match motor() {
            Ok((path, dev)) => {
                let hz = resonance(&cfg.resonance)?;
                eprintln!("haptics {}: motor swinging at {hz} Hz", path.display());
                (Some(dev), None, hz)
            }
            Err(e) => match Leds::open() {
                Ok(leds) => {
                    eprintln!("haptics: the motor is the driver's own switch, driven for a length");
                    (None, Some(leds), 150.0)
                }
                Err(_) => return Err(e),
            },
        };
        let click = match cfg.click {
            Some(id) => Click::Kept(id),
            None => Click::Samples { data: made(hz), rate: RATE },
        };
        let ticks = Click::Samples { data: ticks(hz), rate: TICKS_RATE };
        Ok(Haptics {
            dev,
            leds,
            click,
            ticks,
            strength: cfg.strength,
            scale_samples: cfg.scale_samples,
            playing: Arc::new(Mutex::new(None)),
            clicks: 0,
        })
    }

    /// One short click at the strength the slider's `position` gives, after
    /// taking away one still playing. Gives how long it plays.
    pub fn click(&mut self, position: f32) -> Result<Duration> {
        self.start(false, share(&self.strength, position))
    }

    /// The ticks of the screen going off, as strong as the phone's own
    /// system plays them whatever the slider says. Gives how long they play.
    pub fn ticks(&mut self) -> Result<Duration> {
        self.start(true, TICKS_STRENGTH)
    }

    /// Play the ticks, or else the click, at `share` of its full strength,
    /// after taking away what still plays.
    fn start(&mut self, ticks: bool, share: f32) -> Result<Duration> {
        // A timed output takes a length and stops itself; there is nothing
        // to load and nothing to take away.
        if let Some(leds) = &self.leds {
            let length = if ticks { LEDS_TICKS } else { LEDS_CLICK };
            leds.play(share, length)?;
            self.clicks += 1;
            return Ok(length);
        }
        let dev = self.dev.as_mut().context("the motor is not open")?;
        let mut playing = self.playing.lock().expect("no thread panics while it holds the click playing");
        if let Some((slot, _)) = playing.take() {
            erase(dev, slot).context("take away the click still playing")?;
        }
        let effect = if ticks { &self.ticks } else { &self.click };
        let loaded = upload(dev, effect, share, self.scale_samples).context("load the click")?;
        play(dev, loaded.slot).context("play the click")?;
        self.clicks += 1;
        let this = (loaded.slot, self.clicks);
        *playing = Some(this);
        drop(playing);
        let dev = dev.try_clone().context("share the motor")?;
        let length = loaded.length + if ticks { TICKS_REST } else { Duration::ZERO };
        // Timed from now: a thread may wait a while before it first runs.
        let until = Instant::now() + length;
        let playing = self.playing.clone();
        std::thread::spawn(move || {
            std::thread::sleep(until.saturating_duration_since(Instant::now()));
            let mut playing = playing.lock().expect("no thread panics while it holds the click playing");
            if *playing == Some(this) {
                *playing = None;
                if let Err(e) = erase(&dev, this.0) {
                    eprintln!("take away the click: {e}");
                }
            }
        });
        Ok(length)
    }
}

/// Play the configured click once at the slider's `position`, or else the
/// ticks of the screen going off, saying how strongly and for how long, for
/// trying out a motor.
pub fn probe(cfg: &skyward_config::Haptics, position: f32, ticks: bool) -> Result<()> {
    let mut haptics = Haptics::open(cfg)?;
    let (what, strength, length) = if ticks {
        ("ticks", TICKS_STRENGTH, haptics.ticks()?)
    } else {
        ("click", share(&cfg.strength, position), haptics.click(position)?)
    };
    // Once it has played out, what played goes with the device as the
    // command ends.
    std::thread::sleep(length);
    println!("played the {what} at {strength:.3} of the full strength, {} ms long", length.as_millis());
    Ok(())
}

/// The first input device under /dev/input that takes periodic
/// force-feedback effects, opened for writing.
fn motor() -> Result<(PathBuf, File)> {
    for (path, dev) in evdev::raw_stream::enumerate() {
        if takes_periodic(&dev) {
            let file = OpenOptions::new().read(true).write(true).open(&path).with_context(|| format!("open {}", path.display()))?;
            return Ok((path, file));
        }
    }
    Err(anyhow!("no input device takes force-feedback effects"))
}

fn takes_periodic(dev: &RawDevice) -> bool {
    dev.supported_ff().is_some_and(|ff| ff.contains(evdev::FFEffectCode::FF_PERIODIC))
}

/// The motor's resonant frequency in hertz, from the file the driver says
/// it in, in tenths of a hertz.
fn resonance(file: &str) -> Result<f32> {
    let text = fs::read_to_string(file).with_context(|| format!("read {file}"))?;
    let tenths: u32 = text.split_whitespace().next().and_then(|n| n.parse().ok()).with_context(|| format!("{file} holds {text:?}"))?;
    ensure!(tenths > 0, "{file} says the motor swings at 0 Hz");
    Ok(tenths as f32 / 10.0)
}

/// A click as the driver loaded it: the slot the kernel keeps it in, and
/// how long it plays.
struct Loaded {
    slot: i16,
    length: Duration,
}

/// Samples handed to the driver to play as they are, as its
/// `custom_fifo_data` lays them out.
#[repr(C)]
struct Samples {
    /// Unused by the driver.
    index: u32,
    length: u32,
    rate: u32,
    data: *const i8,
}

/// Load `click` at `share` of its full strength as a custom periodic
/// effect in a slot of its own. The driver drives the motor at the click's
/// highest voltage times the magnitude; where it is given the strength in
/// the samples it plays, `scale_samples`, they are made that share of
/// themselves and the magnitude is the full one.
fn upload(dev: &File, click: &Click, share: f32, scale_samples: bool) -> Result<Loaded> {
    let share = share.clamp(0.0, 1.0);
    // Kept until the driver has copied what the effect points to.
    let lighter = match click {
        Click::Samples { data, .. } if scale_samples => Some(scaled(data, share)),
        _ => None,
    };
    // The driver tells the two kinds apart by the length in bytes of what
    // the effect points to, and loads nothing for any other length, though
    // the upload still succeeds. For a waveform it keeps it reads the
    // waveform's number from the first of three values and writes how long
    // it plays into the other two, in whole seconds and then milliseconds.
    let mut kept: [i16; 3] = [0; 3];
    let mut samples = Samples { index: 0, length: 0, rate: RATE, data: std::ptr::null() };
    let (len, data) = match click {
        Click::Kept(id) => {
            kept[0] = *id;
            (std::mem::size_of_val(&kept), kept.as_mut_ptr())
        }
        Click::Samples { data, rate } => {
            samples.length = u32::try_from(data.len())?;
            samples.rate = *rate;
            samples.data = lighter.as_deref().unwrap_or(data).as_ptr();
            (std::mem::size_of::<Samples>(), (&mut samples as *mut Samples).cast::<i16>())
        }
    };
    let periodic = libc::ff_periodic_effect {
        waveform: FF_CUSTOM,
        period: 0,
        magnitude: if lighter.is_some() { i16::MAX } else { (share * f32::from(i16::MAX)).round() as i16 },
        offset: 0,
        phase: 0,
        envelope: libc::ff_envelope { attack_length: 0, attack_level: 0, fade_length: 0, fade_level: 0 },
        custom_len: len as u32,
        custom_data: data,
    };
    let mut effect = libc::ff_effect {
        type_: FF_PERIODIC,
        id: -1,
        direction: 0,
        trigger: libc::ff_trigger { button: 0, interval: 0 },
        replay: libc::ff_replay { length: 0, delay: 0 },
        u: [0; 4],
    };
    // The union holds the periodic effect; it is exactly as large.
    const _: () = assert!(std::mem::size_of::<libc::ff_periodic_effect>() == std::mem::size_of::<[u64; 4]>());
    effect.u = unsafe { std::mem::transmute::<libc::ff_periodic_effect, [u64; 4]>(periodic) };
    // EVIOCSFF: _IOW('E', 0x80, struct ff_effect)
    let size = std::mem::size_of::<libc::ff_effect>() as u32;
    let request = (1u32 << 30) | (size << 16) | (u32::from(b'E') << 8) | 0x80;
    if unsafe { libc::ioctl(dev.as_raw_fd(), request as _, &mut effect) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let length = match click {
        Click::Kept(id) => {
            let [_, seconds, millis] = kept;
            let length = Duration::from_secs(u64::try_from(seconds)?) + Duration::from_millis(u64::try_from(millis)?);
            ensure!(!length.is_zero(), "the driver loaded waveform {id} without saying how long it plays");
            length
        }
        // The queue is full before the samples start playing.
        Click::Samples { data, rate } => Duration::from_secs_f64(data.len() as f64 / f64::from(*rate)),
    };
    Ok(Loaded { slot: effect.id, length })
}

/// Start the loaded effect in slot `id`.
fn play(dev: &mut File, id: i16) -> io::Result<()> {
    let event = libc::input_event { time: libc::timeval { tv_sec: 0, tv_usec: 0 }, type_: EV_FF, code: id as u16, value: 1 };
    let bytes = unsafe { std::slice::from_raw_parts((&event as *const libc::input_event).cast::<u8>(), std::mem::size_of::<libc::input_event>()) };
    dev.write_all(bytes)
}

/// Take the effect in slot `id` away, which stops it for good.
fn erase(dev: &File, id: i16) -> io::Result<()> {
    // EVIOCRMFF: _IOW('E', 0x81, int)
    let request = (1u32 << 30) | ((std::mem::size_of::<libc::c_int>() as u32) << 16) | (u32::from(b'E') << 8) | 0x81;
    if unsafe { libc::ioctl(dev.as_raw_fd(), request as _, libc::c_int::from(id)) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
