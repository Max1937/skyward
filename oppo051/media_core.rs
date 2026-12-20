use anyhow::{Context, Result, bail, ensure};
use skyward_sys::worker::{Teller, Worker as Thread};
use skyward_ui::media::{Frame, Kind, MAX_IMAGE_BYTES};
use std::{
    fs::{File, OpenOptions}, io::{ErrorKind, Read, Seek, SeekFrom},
    os::{fd::{AsRawFd, RawFd}, unix::{fs::OpenOptionsExt, process::CommandExt}},
    path::Path, process::{Child, ChildStdout, Command, Stdio},
    sync::{Arc, Mutex, atomic::{AtomicBool, AtomicU64, Ordering}, mpsc::{self, RecvTimeoutError}}, time::{Duration, Instant},
};

const DECODER: &str = "/system/bin/skyward-ffmpeg";
const PROBE: &str = "/system/bin/skyward-ffprobe";
pub(crate) const PLAYER: &str = "/system/bin/skyward-tinyplay";

const AUDIO_FORMATS: &str = "mp3,flac,wav,mov,aac,ogg";
const MAX_COVER_BYTES: usize = 8 << 20;
const MAX_COVER_EDGE: u32 = 768;
const VIDEO_FORMATS: &str = "mov,matroska,webm,avi,mpeg,mpegts";
const VIDEO_RATE: u64 = 60;
const VIDEO_RATE_DEFAULT: (u64, u64) = (VIDEO_RATE, 1);
const VIDEO_THREADS: &str = "8";
const VIDEO_SHORT_EDGE: u32 = 1080;
const VIDEO_LONG_EDGE: u32 = 2340;
const VIDEO_PREFETCH: usize = 3;
const VIDEO_BUFFERS: usize = VIDEO_PREFETCH + 4;
const VIDEO_LATE_REFRESH: Duration = Duration::from_millis(33);

pub enum Event {
    Frame(Frame),
    Duration(Option<u32>),
    VideoReady,
    VideoFrame { frame: Frame, position: u32, generation: u32 },
    VideoEnd { position: u32, generation: u32 },
    AudioDuration(Option<u32>),
    AudioProgress { position: u32, generation: u32, ended: bool },
    Done(Result<()>),
}

#[derive(Default)]
struct Playback {
    paused: AtomicBool,
    request: AtomicU64,
}

#[derive(Default)]
struct VideoFrames(Mutex<Option<Event>>);

impl VideoFrames {
    fn publish(&self, frame: Event, wake: impl FnOnce() -> bool) -> bool {
        let already_ready = self.0.lock().unwrap().replace(frame).is_some();
        already_ready || wake()
    }

    fn take(&self) -> Option<Event> { self.0.lock().unwrap().take() }
}

pub struct Worker {
    cancelled: Arc<AtomicBool>,
    frames: Arc<VideoFrames>,
    playback: Arc<Playback>,
    worker: Thread<Event>,
}

impl Worker {
    pub fn start(path: String, kind: Kind, bounds: (u32, u32), raphael: bool, volume: u8) -> Result<Self> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let stop = cancelled.clone();
        let frames = Arc::new(VideoFrames::default());
        let pending = frames.clone();
        let playback = Arc::new(Playback::default());
        let controls = playback.clone();
        let worker = Thread::start("media", move |tell| {
            // A thread of its own starts with the keyrings of the one that
            // made it, which is not the keyring the user's files were let
            // into: it joins that one by name before it opens anything.
            let joined = unsafe {
                libc::syscall(
                    libc::SYS_keyctl,
                    1 as libc::c_long, // KEYCTL_JOIN_SESSION_KEYRING
                    b"skyward\0".as_ptr() as libc::c_long,
                )
            };
            let session = unsafe {
                libc::syscall(libc::SYS_keyctl, 0 as libc::c_long, -3 as libc::c_long, 0 as libc::c_long)
            };
            let _ = skyward_sys::kmsg(&format!("media: joined keyring {joined}, session {session}"));
            let result = open(Path::new(&path)).and_then(|file| match kind {
                Kind::Image => image(file, bounds).map(|frame| { tell.tell(Event::Frame(frame)); }),
                Kind::Video => video(file, bounds, raphael, volume, &controls, &stop, &pending, &tell),
                Kind::Audio => audio(file, raphael, volume, &controls, &stop, &tell),
            });
            tell.tell(Event::Done(result));
        })?;
        Ok(Self { cancelled, frames, playback, worker })
    }

    /// Same, with the file already opened by the caller: the thread that
    /// opens it must be one the user's key is in.
    pub fn start_opened(input: File, kind: Kind, bounds: (u32, u32), raphael: bool, volume: u8) -> Result<Self> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let stop = cancelled.clone();
        let frames = Arc::new(VideoFrames::default());
        let pending = frames.clone();
        let playback = Arc::new(Playback::default());
        let controls = playback.clone();
        let worker = Thread::start("media", move |tell| {
            let result = match kind {
                Kind::Image => image(input, bounds).map(|frame| { tell.tell(Event::Frame(frame)); }),
                Kind::Video => video(input, bounds, raphael, volume, &controls, &stop, &pending, &tell),
                Kind::Audio => audio(input, raphael, volume, &controls, &stop, &tell),
            };
            tell.tell(Event::Done(result));
        })?;
        Ok(Self { cancelled, frames, playback, worker })
    }

    pub fn fd(&self) -> RawFd { self.worker.fd() }
    pub fn cancel(&self) { self.cancelled.store(true, Ordering::Relaxed); }

    pub fn pause(&self, paused: bool) { self.playback.paused.store(paused, Ordering::Release); }

    pub fn seek(&self, position: u32, generation: u32) {
        self.playback.request.store(u64::from(generation) << 32 | u64::from(position), Ordering::Release);
    }

    pub fn events(&self) -> Vec<Event> {
        self.worker.events().into_iter().filter_map(|event| match event {
            Event::VideoReady => self.frames.take(),
            other => Some(other),
        }).collect()
    }
}

impl Drop for Worker {
    fn drop(&mut self) { self.cancel(); }
}

fn open(path: &Path) -> Result<File> {
    ensure!(path.is_absolute(), "invalid media path");
    let input = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path).context("open media file")?;
    ensure!(input.metadata()?.is_file(), "not a regular media file");
    Ok(input)
}

fn image(input: File, bounds: (u32, u32)) -> Result<Frame> {
    ensure!(input.metadata()?.len() <= MAX_IMAGE_BYTES as u64, "image exceeds 32 MiB");
    let mut bytes = Vec::new();
    input.take(MAX_IMAGE_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    Frame::decode(&bytes, (bounds.0.saturating_mul(2).clamp(1, 2160), bounds.1.saturating_mul(2).clamp(1, 4096)))
}

fn landscape_filter(screen: (u32, u32), profile: VideoProfile) -> ((u32, u32), String) {
    let (short, long) = (screen.0.min(screen.1).max(2), screen.0.max(screen.1).max(2));
    let width_at_short_limit = u64::from(long) * u64::from(short.min(profile.short_edge)) / u64::from(short);
    let width = (width_at_short_limit as u32).clamp(2, VIDEO_LONG_EDGE) & !1;
    let height = ((u64::from(width) * u64::from(short) / u64::from(long)) as u32).max(2) & !1;
    let (num, den) = profile.rate;
    let filter = format!("fps={num}/{den}:start_time=0,crop=w='max(1,min(iw,iw*{width}/{height}/if(gt(dar,0),dar,a)))':h=ih:exact=1,scale=w='max(2,min({width},2*round({height}*if(gt(dar,0),dar,a)/2)))':h={height}:flags=fast_bilinear:reset_sar=1,format=yuv420p,transpose=clock,pad={height}:{width}:0:(oh-ih)/2,format=rgba");
    ((height, width), filter)
}

#[derive(Clone, Copy, PartialEq)]
enum VideoCodec { H264, Hevc, Other }

#[derive(Clone, Copy)]
struct VideoProfile {
    rate: (u64, u64),
    short_edge: u32,
    codec: VideoCodec,
}

impl Default for VideoProfile {
    fn default() -> Self { Self { rate: VIDEO_RATE_DEFAULT, short_edge: VIDEO_SHORT_EDGE, codec: VideoCodec::Other } }
}

impl VideoProfile {
    fn frame_ms(self, count: u64) -> u32 {
        let (num, den) = self.rate;
        (u128::from(count) * 1000 * u128::from(den) / u128::from(num)).min(u128::from(u32::MAX)) as u32
    }

    fn interval(self) -> Duration {
        let (num, den) = self.rate;
        Duration::from_nanos(1_000_000_000 * den / num)
    }
}

#[derive(Default)]
struct MediaInfo {
    duration: Option<u32>,
    has_audio: bool,
    video: VideoProfile,
    cover: Option<u32>,
}

impl MediaInfo {
    fn from_probe(text: &str) -> Self {
        let mut info = Self::default();
        let mut found_video = false;
        let mut front_cover = false;
        for line in text.lines() {
            let get = |key: &str| line.split('|').filter_map(|field| field.split_once('='))
                .find_map(|(name, value)| (name == key).then_some(value));
            match get("codec_type") {
                Some("audio") => info.has_audio = true,
                Some("video") if get("disposition:attached_pic") == Some("1") => {
                    let front = get("tag:comment").is_some_and(|value| value.eq_ignore_ascii_case("Cover (front)"));
                    if (info.cover.is_none() || front && !front_cover)
                        && let Some(index) = get("index").and_then(|value| value.parse().ok())
                    {
                        info.cover = Some(index);
                        front_cover = front;
                    }
                }
                Some("video") if !found_video => {
                    found_video = true;
                    match get("codec_name") {
                        Some("h264") => info.video.codec = VideoCodec::H264,
                        Some("hevc") => info.video.codec = VideoCodec::Hevc,
                        _ => {}
                    }
                    if let Some((num, den)) = get("avg_frame_rate").and_then(|rate| rate.split_once('/'))
                        .and_then(|(num, den)| Some((num.parse::<u64>().ok()?, den.parse::<u64>().ok()?)))
                        && den > 0 && num >= den && num <= u64::from(u32::MAX) && num <= den.saturating_mul(VIDEO_RATE)
                    {
                        info.video.rate = (num, den);
                    }
                    let width = get("width").and_then(|value| value.parse::<u32>().ok()).unwrap_or(0);
                    let height = get("height").and_then(|value| value.parse::<u32>().ok()).unwrap_or(0);
                    if u64::from(width) * u64::from(height) > 1920 * 1080 {
                        info.video.short_edge = 720;
                    }
                }
                _ => {
                    if let Some(ms) = get("duration").and_then(|value| value.parse::<f64>().ok()).map(|secs| secs * 1000.0)
                        && ms.is_finite() && ms >= 1.0 && ms <= f64::from(u32::MAX)
                    {
                        info.duration = Some(ms.round() as u32);
                    }
                }
            }
        }
        info
    }
}

fn probe(input: File, stop: &AtomicBool, formats: &str) -> Option<MediaInfo> {
    let mut command = Command::new(PROBE);
    command.env_clear().current_dir("/").stdin(Stdio::from(input)).stdout(Stdio::piped()).stderr(Stdio::null())
        .args(["-v", "error", "-max_alloc", "67108864", "-protocol_whitelist", "fd", "-format_whitelist",
            formats, "-show_entries", "stream=index,codec_type,codec_name,width,height,avg_frame_rate:stream_disposition=attached_pic:stream_tags=comment:format=duration", "-of", "compact", "-i", "fd:"]);
    less_privilege(&mut command, 65534);
    let text = capture(command, 16 << 10, Duration::from_secs(3), || stop.load(Ordering::Relaxed))?;
    Some(MediaInfo::from_probe(std::str::from_utf8(&text).ok()?))
}

fn capture(mut command: Command, limit: usize, timeout: Duration, stopped: impl Fn() -> bool) -> Option<Vec<u8>> {
    let mut child = command.spawn().ok()?;
    drop(command);
    let result = (|| {
        let mut output = child.stdout.take()?;
        if unsafe { libc::fcntl(output.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } != 0 { return None }
        let mut bytes = Vec::new();
        let mut chunk = [0; 8192];
        let until = Instant::now() + timeout;
        let mut eof = false;
        while !stopped() && Instant::now() < until {
            if !eof {
                match output.read(&mut chunk) {
                    Ok(0) => eof = true,
                    Ok(count) if count <= limit - bytes.len() => {
                        bytes.extend_from_slice(&chunk[..count]);
                        continue;
                    }
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {},
                    _ => return None,
                }
            }
            if eof && let Some(status) = child.try_wait().ok()? {
                return status.success().then_some(bytes);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        None
    })();
    let _ = child.kill();
    let _ = child.wait();
    result
}

fn read_cover(input: File, stream: u32, stopped: impl Fn() -> bool) -> Option<Frame> {
    let mut command = decoder(input, "1");
    command.args(["-format_whitelist", AUDIO_FORMATS, "-i", "fd:", "-map", &format!("0:{stream}"),
        "-c:v", "copy", "-frames:v", "1", "-f", "image2pipe", "pipe:1"]);
    let bytes = capture(command, MAX_COVER_BYTES, Duration::from_secs(2), &stopped)?;
    if stopped() { return None }
    Frame::decode(&bytes, (MAX_COVER_EDGE, MAX_COVER_EDGE)).ok()
}

fn video(mut input: File, bounds: (u32, u32), raphael: bool, volume: u8,
    playback: &Playback, stop: &AtomicBool, frames: &VideoFrames, tell: &Teller<Event>) -> Result<()> {
    ensure!(Path::new(DECODER).is_file(), "video decoder is not bundled");
    let info = probe(input.try_clone()?, stop, VIDEO_FORMATS).unwrap_or_default();
    let profile = info.video;
    if !tell.tell(Event::Duration(info.duration)) { return Ok(()) }
    let usb = (info.has_audio && volume != 0).then(usb_output).flatten();
    let sound_input = if info.has_audio && volume != 0 && (raphael || usb.is_some()) && Path::new(PLAYER).is_file() {
        independent_input(&input).ok()
    } else { None };
    let mut previous = None;
    while !stop.load(Ordering::Relaxed) {
        let request = playback.request.load(Ordering::Acquire);
        if previous == Some(request) {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        }
        previous = Some(request);
        input.seek(SeekFrom::Start(0))?;
        let interrupted = || stop.load(Ordering::Relaxed) || playback.request.load(Ordering::Acquire) != request;
        let frame_input = input.try_clone()?;
        let result = if let Some(file) = &sound_input {
            let sound = VideoSound::default();
            std::thread::scope(|scope| {
                scope.spawn(|| sound.run(file, usb.as_ref(), volume, &interrupted));
                let result = decode_video(frame_input, bounds, profile, playback, request, &interrupted, frames, tell, Some(&sound));
                sound.close();
                result
            })
        } else {
            decode_video(frame_input, bounds, profile, playback, request, &interrupted, frames, tell, None)
        };
        if stop.load(Ordering::Relaxed) || playback.request.load(Ordering::Acquire) != request { continue }
        if let Some(position) = result?
            && !tell.tell(Event::VideoEnd { position, generation: (request >> 32) as u32 }) { break }
    }
    Ok(())
}

fn independent_input(input: &File) -> Result<File> {
    Ok(File::open(format!("/proc/self/fd/{}", input.as_raw_fd()))?)
}

fn decode_video(input: File, bounds: (u32, u32), profile: VideoProfile, playback: &Playback, request: u64, interrupted: &(impl Fn() -> bool + Sync),
    frames: &VideoFrames, tell: &Teller<Event>, sound: Option<&VideoSound>) -> Result<Option<u32>> {
    let start = request as u32;
    let generation = (request >> 32) as u32;
    let ((width, height), mut command) = video_decoder(input, bounds, profile, start);
    let mut child = command.spawn().context("start video decoder")?;
    let result = (|| {
        let output = child.stdout.take().context("video decoder has no output")?;
        let stop_reader = AtomicBool::new(false);
        let (send, read) = mpsc::sync_channel(VIDEO_PREFETCH);
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| read_frames(output, width as usize * height as usize * 4, send,
                &|| stop_reader.load(Ordering::Relaxed) || interrupted()));
            let result = present_video((width, height), start, generation, profile, playback, interrupted, frames, tell, sound, &read);
            stop_reader.store(true, Ordering::Relaxed);
            drop(read);
            let decoded = reader.join().expect("video reader panicked");
            let ended = result?;
            if let Some(position) = ended {
                decoded?;
                ensure!(position != start || start != 0, "unsupported video or empty frame stream");
                let timeout = Instant::now() + Duration::from_secs(2);
                while !interrupted() && Instant::now() < timeout {
                    if let Some(status) = child.try_wait()? {
                        ensure!(status.success(), "video decoding failed");
                        return Ok(Some(position));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                ensure!(interrupted(), "video decoder did not finish");
            }
            Ok(None)
        })
    })();
    let _ = child.kill();
    let _ = child.wait();
    result
}

fn video_decoder(input: File, bounds: (u32, u32), profile: VideoProfile, start: u32) -> ((u32, u32), Command) {
    let (size, filter) = landscape_filter(bounds, profile);
    let mut command = decoder(input, "2");
    // The phone's Venus decoder is the v4l2_m2m node /dev/video32. The
    // decoder runs as an unprivileged user, so the node is opened up first.
    let hardware = match profile.codec {
        VideoCodec::H264 if Path::new("/dev/video32").exists() => Some("h264_v4l2m2m"),
        VideoCodec::Hevc if Path::new("/dev/video32").exists() => Some("hevc_v4l2m2m"),
        _ => None,
    };
    if let Some(name) = hardware {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions("/dev/video32", std::fs::Permissions::from_mode(0o666));
        command.args(["-c:v", name]);
    }
    if start != 0 {
        command.args(["-ss", &format!("{}.{:03}", start / 1000, start % 1000)]);
    }
    command.args(["-format_whitelist", VIDEO_FORMATS, "-threads", VIDEO_THREADS, "-max_pixels", "8294400",
        "-i", "fd:", "-map", "0:V:0", "-an", "-sn", "-dn", "-vf", &filter, "-pix_fmt", "rgba",
        "-threads", "1", "-f", "rawvideo", "pipe:1"]);
    (size, command)
}

fn newer_late_frame<T>(read: &mpsc::Receiver<T>, last_shown: Option<Instant>, now: Instant) -> Option<T> {
    if last_shown.is_some_and(|last| now.saturating_duration_since(last) < VIDEO_LATE_REFRESH) {
        return read.try_recv().ok();
    }
    None
}

fn read_frames(mut output: ChildStdout, size: usize, send: mpsc::SyncSender<Arc<Vec<u8>>>, stop: &impl Fn() -> bool) -> Result<()> {
    let fd = output.as_raw_fd();
    let capacity = unsafe { libc::fcntl(fd, libc::F_GETPIPE_SZ) };
    if (0..1024 * 1024).contains(&capacity) {
        unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, 1024 * 1024) };
    }
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut buffers: [Arc<Vec<u8>>; VIDEO_BUFFERS] = std::array::from_fn(|_| Arc::new(vec![0; size]));
    while !stop() {
        let Some(slot) = buffers.iter().position(|buffer| Arc::strong_count(buffer) == 1) else {
            std::thread::sleep(Duration::from_millis(1));
            continue;
        };
        let pixels = Arc::get_mut(&mut buffers[slot]).expect("only the decoder holds this buffer");
        let mut used = 0;
        let mut timeout = Instant::now() + Duration::from_secs(12);
        while used < size {
            if stop() { return Ok(()) }
            match output.read(&mut pixels[used..]) {
                Ok(0) => {
                    ensure!(used == 0, "incomplete video frame");
                    return Ok(());
                }
                Ok(bytes) => {
                    used += bytes;
                    timeout = Instant::now() + Duration::from_secs(12);
                }
                Err(error) if matches!(error.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) => {
                    ensure!(Instant::now() < timeout, "video decoding timed out");
                    let mut ready = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
                    unsafe { libc::poll(&mut ready, 1, 25) };
                }
                Err(error) => return Err(error.into()),
            }
        }
        if send.send(buffers[slot].clone()).is_err() { break }
    }
    Ok(())
}

fn present_video(size: (u32, u32), start: u32, generation: u32, profile: VideoProfile, playback: &Playback, interrupted: &impl Fn() -> bool,
    frames: &VideoFrames, tell: &Teller<Event>, sound: Option<&VideoSound>, read: &mpsc::Receiver<Arc<Vec<u8>>>) -> Result<Option<u32>> {
        let mut count = 0_u64;
        let position = |count: u64| start.saturating_add(profile.frame_ms(count));
        let interval = profile.interval();
        let mut silent_due: Option<Instant> = None;
        let mut last_shown = None;
        let mut dropped = 0_u64;
        let mut max_audio_lead = 0;
        let mut audio_frames = 0_u64;
        while !interrupted() {
            if count != 0 && playback.paused.load(Ordering::Acquire) {
                if let Some(sound) = sound { sound.pause(); }
                std::thread::sleep(Duration::from_millis(20));
                silent_due = None;
                last_shown = None;
                continue;
            }
            let mut pixels = loop {
                if interrupted() { return Ok(None) }
                if playback.paused.load(Ordering::Acquire) && let Some(sound) = sound { sound.pause(); }
                match read.recv_timeout(Duration::from_millis(12)) {
                    Ok(pixels) => break pixels,
                    Err(RecvTimeoutError::Timeout) => {},
                    Err(RecvTimeoutError::Disconnected) => {
                        let _ = skyward_sys::kmsg(&format!("media: video EOF after {count} frames ({dropped} skipped, {audio_frames} audio-timed, max audio lead {max_audio_lead} ms)"));
                        return Ok(Some(position(count)));
                    }
                }
            };
            loop {
                if interrupted() { return Ok(None) }
                if playback.paused.load(Ordering::Acquire) {
                    if let Some(sound) = sound { sound.pause(); }
                    if count == 0 { break }
                    silent_due = None;
                    last_shown = None;
                    std::thread::sleep(Duration::from_millis(15));
                    continue;
                }
                let now = Instant::now();
                match sound.map_or(VideoPace::Silent, |sound| sound.pace(position(count), now)) {
                    VideoPace::Wait(wait) => {
                        silent_due = None;
                        std::thread::sleep(wait.min(Duration::from_millis(8)));
                    }
                    VideoPace::Late(lead) => {
                        silent_due = None;
                        let Some(newer) = newer_late_frame(read, last_shown, now) else {
                            audio_frames += 1;
                            max_audio_lead = max_audio_lead.max(lead);
                            break;
                        };
                        pixels = newer;
                        count += 1;
                        dropped += 1;
                    }
                    VideoPace::Show(lead) => {
                        silent_due = None;
                        audio_frames += 1;
                        max_audio_lead = max_audio_lead.max(lead);
                        break;
                    }
                    VideoPace::Silent => {
                        let mut due = silent_due.unwrap_or(now);
                        if now.saturating_duration_since(due) >= interval { due = now; }
                        if now >= due {
                            silent_due = Some(due + interval);
                            break;
                        }
                        std::thread::sleep(due - now);
                    }
                }
            }
            if interrupted() { return Ok(None) }
            let frame = Frame::shared_rgba(size, pixels)?;
            if !frames.publish(Event::VideoFrame { frame, position: position(count), generation }, || tell.tell(Event::VideoReady)) { return Ok(None) }
            last_shown = Some(Instant::now());
            count += 1;
        }
        Ok(None)
}

fn decoder(input: File, filter_threads: &str) -> Command {
    let mut command = Command::new(DECODER);
    command.env_clear().current_dir("/").stdin(Stdio::from(input)).stdout(Stdio::piped()).stderr(Stdio::null())
        .args(["-nostdin", "-hide_banner", "-loglevel", "error", "-xerror", "-max_alloc", "67108864", "-filter_threads", filter_threads, "-protocol_whitelist", "fd"]);
    less_privilege(&mut command, 65534);
    command
}

fn less_privilege(command: &mut Command, group: libc::gid_t) {
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::setgroups(0, std::ptr::null()) != 0 || libc::setgid(group) != 0 || libc::setuid(65534) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn usb_output() -> Option<(String, String)> {
    for node in std::fs::read_dir("/dev/snd").ok()?.flatten() {
        let name = node.file_name();
        let Some((card, device)) = name.to_str().and_then(|name| name.strip_prefix("pcmC"))
            .and_then(|name| name.strip_suffix('p')).and_then(|name| name.split_once('D')) else { continue };
        if card.parse::<u8>().is_ok() && device.parse::<u8>().is_ok()
            && Path::new(&format!("/proc/asound/card{card}/usbid")).is_file() {
            return Some((card.into(), device.into()));
        }
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
enum VideoPace { Wait(Duration), Show(u32), Late(u32), Silent }

#[derive(Clone, Copy, Default)]
enum SoundState {
    #[default]
    Idle,
    Starting { position: u32, since: Instant },
    Playing { position: u32, sampled: Instant },
    Silent,
    Closed,
}

#[derive(Default)]
struct VideoSound(Mutex<(u64, SoundState)>);

impl VideoSound {
    fn pace(&self, frame: u32, now: Instant) -> VideoPace {
        let mut clock = self.0.lock().unwrap();
        match clock.1 {
            SoundState::Idle => {
                clock.1 = SoundState::Starting { position: frame, since: now };
                VideoPace::Wait(Duration::from_millis(8))
            }
            SoundState::Starting { since, .. } if now.saturating_duration_since(since) < Duration::from_secs(12) => VideoPace::Wait(Duration::from_millis(8)),
            SoundState::Playing { position, sampled } if now.saturating_duration_since(sampled) < Duration::from_secs(1) => {
                let elapsed = now.saturating_duration_since(sampled).as_millis() as u32;
                let playing = position.saturating_add(elapsed);
                if frame > playing { VideoPace::Wait(Duration::from_millis(u64::from(frame - playing))) }
                else if playing - frame > 50 { VideoPace::Late(playing - frame) }
                else { VideoPace::Show(playing - frame) }
            }
            SoundState::Silent | SoundState::Closed => VideoPace::Silent,
            _ => {
                *clock = (clock.0 + 1, SoundState::Silent);
                VideoPace::Silent
            }
        }
    }

    fn pause(&self) {
        let mut clock = self.0.lock().unwrap();
        if matches!(clock.1, SoundState::Starting { .. } | SoundState::Playing { .. }) {
            *clock = (clock.0 + 1, SoundState::Idle);
        }
    }

    fn close(&self) {
        let mut clock = self.0.lock().unwrap();
        *clock = (clock.0 + 1, SoundState::Closed);
    }

    fn sample(&self, epoch: u64, position: u32, sampled: Instant) -> bool {
        let mut clock = self.0.lock().unwrap();
        if clock.0 != epoch { return false }
        let position = match clock.1 {
            SoundState::Playing { position: previous, sampled: before } => {
                let predicted = previous.saturating_add(sampled.saturating_duration_since(before).as_millis().min(1000) as u32);
                position.clamp(predicted.saturating_sub(8).max(previous), predicted.saturating_add(8))
            }
            SoundState::Starting { position: start, .. } if position == start => return true,
            _ => position,
        };
        clock.1 = SoundState::Playing { position, sampled };
        true
    }

    fn run(&self, mut file: &File, usb: Option<&(String, String)>, volume: u8, cancelled: &impl Fn() -> bool) {
        while !cancelled() {
            let (epoch, state) = *self.0.lock().unwrap();
            let start = match state {
                SoundState::Starting { position, .. } => position,
                SoundState::Silent | SoundState::Closed => break,
                _ => {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
            };
            let interrupted = || cancelled() || self.0.lock().unwrap().0 != epoch;
            let result = file.seek(SeekFrom::Start(0)).map_err(Into::into).and_then(|_| {
                audio_segment(file.try_clone()?, usb, volume, start, VIDEO_FORMATS, &interrupted,
                    |position| self.sample(epoch, position, Instant::now()))
            });
            if cancelled() { break }
            let mut clock = self.0.lock().unwrap();
            if clock.0 == epoch {
                if let Err(error) = result { let _ = skyward_sys::kmsg(&format!("media: video audio disabled: {error:#}")); }
                clock.1 = SoundState::Silent;
            }
        }
    }
}

fn audio(input: File, raphael: bool, volume: u8, playback: &Playback, stop: &AtomicBool, tell: &Teller<Event>) -> Result<()> {
    ensure!(Path::new(DECODER).is_file() && Path::new(PLAYER).is_file(), "audio runtime is not bundled");
    let usb = usb_output();
    ensure!(usb.is_some() || raphael, "no USB audio playback device found");
    let info = probe(input.try_clone()?, stop, AUDIO_FORMATS).unwrap_or_default();
    if stop.load(Ordering::Relaxed) || !tell.tell(Event::AudioDuration(info.duration)) { return Ok(()) }
    let finished = AtomicBool::new(false);
    std::thread::scope(|scope| {
        if let Some(stream) = info.cover && let Ok(file) = independent_input(&input) {
            let stopped = || stop.load(Ordering::Relaxed) || finished.load(Ordering::Relaxed);
            let _ = std::thread::Builder::new().name("album-cover".into()).spawn_scoped(scope, move || {
                if let Some(frame) = read_cover(file, stream, stopped) && !stopped() {
                    tell.tell(Event::Frame(frame));
                }
            });
        }
        let result = play_audio(input, usb, volume, playback, stop, tell);
        finished.store(true, Ordering::Relaxed);
        result
    })
}

fn play_audio(mut input: File, usb: Option<(String, String)>, volume: u8, playback: &Playback, stop: &AtomicBool,
    tell: &Teller<Event>) -> Result<()> {
    let mut current = None;
    let mut position = 0;
    let mut ended = false;
    while !stop.load(Ordering::Relaxed) {
        let request = playback.request.load(Ordering::Acquire);
        let generation = (request >> 32) as u32;
        if current != Some(request) {
            current = Some(request);
            position = request as u32;
            ended = false;
        }
        if ended || playback.paused.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        }
        input.seek(SeekFrom::Start(0))?;
        let interrupted = || stop.load(Ordering::Relaxed) || playback.paused.load(Ordering::Acquire)
            || playback.request.load(Ordering::Acquire) != request;
        let result = audio_segment(input.try_clone()?, usb.as_ref(), volume, position, AUDIO_FORMATS, &interrupted,
            |position| tell.tell(Event::AudioProgress { position, generation, ended: false }));
        if stop.load(Ordering::Relaxed) || playback.request.load(Ordering::Acquire) != request { continue }
        (position, ended) = result?;
        if !tell.tell(Event::AudioProgress { position, generation, ended }) { break }
    }
    Ok(())
}

fn audio_segment(input: File, usb: Option<&(String, String)>, volume: u8, start: u32, formats: &str,
    interrupted: &impl Fn() -> bool, mut report: impl FnMut(u32) -> bool) -> Result<(u32, bool)> {
    let mut command = decoder(input, "1");
    let video = formats == VIDEO_FORMATS;
    if start != 0 { command.args(["-ss", &format!("{}.{:03}", start / 1000, start % 1000)]); }
    command.args(["-format_whitelist", formats, "-threads", "1", "-i", "fd:", "-map", "0:a:0", "-vn", "-sn", "-dn"]);
    if video { command.args(["-af", "aresample=async=1:first_pts=0"]); }
    let mut decoded = command.args(["-c:a", "pcm_s16le", "-ac", "2", "-ar", "48000", "-f", "s16le", "pipe:1"])
        .spawn().context("start audio decoder")?;
    drop(command);
    let result = (|| {
        let pcm = decoded.stdout.take().context("audio decoder has no output")?;
        let mut command = Command::new(PLAYER);
        command.env_clear().current_dir("/").stdin(Stdio::from(pcm)).stdout(Stdio::piped()).stderr(Stdio::piped());
        if let Some((card, device)) = usb {
            command.args([card, device]);
            less_privilege(&mut command, 1005);
        } else {
            command.arg("raphael-speaker");
        }
        command.arg(volume.to_string());
        if video { command.arg("sync"); }
        let mut player = command.spawn().context("start audio output")?;
        drop(command);
        let mut progress = Progress::default();
        let mut position = start;
        let result = (|| -> Result<bool> {
            let mut output = player.stdout.take().context("PCM player has no progress output")?;
            let mut err_pipe = player.stderr.take();
            let fd = output.as_raw_fd();
            if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            loop {
                if interrupted() {
                    stop_audio_player(&mut player, &mut decoded);
                    progress.read(&mut output)?;
                    position = position.max(start.saturating_add(progress.position.unwrap_or(0)));
                    return Ok(false);
                }
                let previous = progress.position;
                progress.read(&mut output)?;
                if progress.position != previous && let Some(next) = progress.position {
                    position = start.saturating_add(next);
                    if !report(position) { return Ok(false); }
                }
                if let Some(status) = player.try_wait()? {
                    let at_end = status.code() == Some(5) && start != 0;
                    if !status.success() && !at_end {
                        let detail = err_pipe.take().and_then(|pipe| {
                            let mut buf = Vec::new();
                            let _ = pipe.take(512).read_to_end(&mut buf);
                            let text = String::from_utf8_lossy(&buf).trim().to_owned();
                            (!text.is_empty()).then_some(text)
                        });
                        if let Some(detail) = &detail {
                            let _ = skyward_sys::kmsg(&format!("media: player stderr: {detail}"));
                        }
                        bail!("{}", match status.code() {
                            Some(6) => "Raphael speaker: could not start ADSP; check firmware",
                            Some(7) => "Raphael speaker: the Tavil sound card or TFA9874 mixer is unavailable",
                            Some(8) => "Raphael speaker: could not set or restore the speaker route",
                            Some(5) => "audio decoder produced no complete PCM frames",
                            _ if usb.is_some() => "USB audio could not be played",
                            _ => "Raphael speaker: PCM playback failed",
                        });
                    }
                    progress.read(&mut output)?;
                    position = position.max(start.saturating_add(progress.position.unwrap_or(0)));
                    let until = Instant::now() + Duration::from_secs(2);
                    while !interrupted() && Instant::now() < until {
                        if let Some(status) = decoded.try_wait()? {
                            ensure!(status.success(), "audio decoding failed");
                            return Ok(true);
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    ensure!(interrupted(), "audio decoder did not finish");
                    return Ok(false);
                }
                std::thread::sleep(Duration::from_millis(if video { 8 } else { 20 }));
            }
        })();
        stop_audio_player(&mut player, &mut decoded);
        result.map(|ended| (position, ended))
    })();
    let _ = decoded.kill();
    let _ = decoded.wait();
    result
}

fn stop_audio_player(player: &mut Child, decoded: &mut Child) {
    if matches!(player.try_wait(), Ok(None)) {
        unsafe { libc::kill(player.id() as libc::pid_t, libc::SIGTERM); }
        let _ = decoded.kill();
        let until = Instant::now() + Duration::from_secs(3);
        while Instant::now() < until && matches!(player.try_wait(), Ok(None)) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = player.kill();
    }
    let _ = player.wait();
}

#[derive(Default)]
struct Progress {
    bytes: [u8; 4],
    used: usize,
    position: Option<u32>,
}

impl Progress {
    fn read(&mut self, output: &mut ChildStdout) -> Result<()> {
        loop {
            match output.read(&mut self.bytes[self.used..]) {
                Ok(0) => return Ok(()),
                Ok(count) => {
                    self.used += count;
                    if self.used == self.bytes.len() {
                        self.position = Some(self.position.unwrap_or(0).max(u32::from_le_bytes(self.bytes)));
                        self.used = 0;
                    }
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landscape_output_matches_raphaels_native_panel() {
        let profile = VideoProfile::default();
        let (size, filter) = landscape_filter((1080, 2340), profile);
        assert_eq!(size, (1080, 2340));
        assert!(filter.starts_with("fps=60/1:start_time=0"));
        assert_eq!(landscape_filter((180, 320), profile).0, (180, 320));
        assert_eq!(landscape_filter((1080, 3200), profile).0, (788, 2340));
    }

    #[test]
    fn probe_distinguishes_silent_videos_from_unknown_duration() {
        let silent = MediaInfo::from_probe("duration=5.055000\n");
        assert!(!silent.has_audio);
        assert_eq!(silent.duration, Some(5055));
        let audio = MediaInfo::from_probe("codec_type=audio\r\nduration=N/A\r\n");
        assert!(audio.has_audio);
        assert_eq!(audio.duration, None);
    }

    #[test]
    fn probe_prefers_the_front_cover_to_a_back_cover_or_motion_video() {
        let back = "stream|index=2|codec_type=video|disposition:attached_pic=1|tag:comment=Cover (back)\n";
        assert_eq!(MediaInfo::from_probe(back).cover, Some(2));
        let info = MediaInfo::from_probe(&format!("{back}stream|index=3|codec_type=video|disposition:attached_pic=1|tag:comment=Cover (front)\n\
            stream|index=4|codec_type=video|avg_frame_rate=25/1|disposition:attached_pic=0\n\
            stream|index=0|codec_type=audio\nformat|duration=5.000000\n"));
        assert_eq!(info.cover, Some(3));
        assert_eq!(info.video.rate, (25, 1));
        assert_eq!(info.duration, Some(5000));
        assert_eq!(MediaInfo::from_probe("stream|index=0|codec_type=audio\n").cover, None);
    }

    #[test]
    fn high_resolution_video_uses_lighter_output_without_rounding_ntsc_timestamps() {
        let info = MediaInfo::from_probe(concat!(
            "stream|codec_type=video|width=600|height=600|avg_frame_rate=30/1|disposition:attached_pic=1\n",
            "stream|codec_type=video|width=2560|height=1600|avg_frame_rate=60000/1001|disposition:attached_pic=0\n",
            "stream|codec_type=audio|avg_frame_rate=0/0\nformat|duration=201.584717\n",
        ));
        assert!(info.has_audio);
        assert_eq!(info.duration, Some(201585));
        assert_eq!(info.video.frame_ms(12083), 201584);
        let (size, filters) = landscape_filter((1080, 2340), info.video);
        assert_eq!(size, (720, 1560));
        assert!(filters.starts_with("fps=60000/1001:start_time=0"));
    }

    #[test]
    fn video_sound_resumes_at_the_next_frame_and_rejects_old_samples() {
        let sound = VideoSound::default();
        let now = Instant::now();
        assert!(matches!(sound.pace(750, now), VideoPace::Wait(_)));
        assert!(sound.sample(0, 750, now));
        assert!(matches!(sound.pace(750, now), VideoPace::Wait(_)));
        assert!(sound.sample(0, 754, now));
        assert_eq!(sound.pace(750, now), VideoPace::Show(4));
        assert_eq!(sound.pace(766, now), VideoPace::Wait(Duration::from_millis(12)));
        assert_eq!(sound.pace(766, now + Duration::from_millis(12)), VideoPace::Show(0));
        sound.pause();
        assert!(!sound.sample(0, 850, now));
        assert!(matches!(sound.pace(783, now), VideoPace::Wait(_)));
        assert!(matches!(sound.0.lock().unwrap().1, SoundState::Starting { position: 783, .. }));
        assert!(sound.sample(1, 783, now));
        sound.close();
        assert!(!sound.sample(1, 850, now));
    }

    #[test]
    fn video_flags_late_frames_and_continues_when_sound_times_out() {
        let sound = VideoSound::default();
        let now = Instant::now();
        assert!(matches!(sound.pace(0, now), VideoPace::Wait(_)));
        assert!(sound.sample(0, 200, now));
        assert_eq!(sound.pace(100, now), VideoPace::Late(100));
        assert_eq!(sound.pace(800, now + Duration::from_millis(500)), VideoPace::Wait(Duration::from_millis(100)));
        assert_eq!(sound.pace(400, now + Duration::from_secs(1)), VideoPace::Silent);
        assert!(!sound.sample(0, 400, now));
        assert_eq!(sound.pace(500, now), VideoPace::Silent);
    }

    #[test]
    fn late_video_keeps_first_last_and_periodic_frames() {
        let (send, read) = mpsc::sync_channel(2);
        send.send(1).unwrap();
        send.send(2).unwrap();
        let now = Instant::now();
        assert_eq!(newer_late_frame(&read, None, now), None);
        assert_eq!(newer_late_frame(&read, Some(now), now + Duration::from_millis(16)), Some(1));
        assert_eq!(newer_late_frame(&read, Some(now), now + Duration::from_millis(33)), None);
        assert_eq!(read.try_recv().unwrap(), 2);
        assert_eq!(newer_late_frame(&read, Some(now), now), None);
        drop(send);
        assert_eq!(newer_late_frame(&read, Some(now), now), None);
    }

    #[test]
    fn audio_progress_jitter_only_applies_a_small_clock_correction() {
        let sound = VideoSound::default();
        let now = Instant::now();
        assert!(matches!(sound.pace(0, now), VideoPace::Wait(_)));
        assert!(sound.sample(0, 4, now));
        let later = now + Duration::from_millis(16);
        assert!(sound.sample(0, 70, later));
        assert_eq!(sound.pace(29, later), VideoPace::Wait(Duration::from_millis(1)));
        let later = later + Duration::from_millis(16);
        assert!(sound.sample(0, 32, later));
        assert_eq!(sound.pace(37, later), VideoPace::Wait(Duration::from_millis(1)));
    }

    #[test]
    fn video_mailbox_replaces_old_frames_with_one_pending_wake() {
        let frames = VideoFrames::default();
        let event = |position, generation| Event::VideoFrame {
            frame: Frame::rgba((1, 1), vec![0, 0, 0, 255]).unwrap(), position, generation,
        };
        assert!(frames.publish(event(0, 0), || true));
        assert!(frames.publish(event(500, 1), || panic!("wake already pending")));
        assert!(matches!(frames.take(), Some(Event::VideoFrame { position: 500, generation: 1, .. })));
        assert!(frames.take().is_none());
        assert!(frames.publish(event(517, 1), || true));
        assert!(matches!(frames.take(), Some(Event::VideoFrame { position: 517, generation: 1, .. })));
    }

    #[test]
    #[ignore = "requires the bundled Android decoder and SKYWARD_VIDEO_FIXTURE (an 8-second 1080p60 clip)"]
    fn measure_device_video_pipeline() -> Result<()> {
        let input = File::open(std::env::var("SKYWARD_VIDEO_FIXTURE")?)?;
        let ((width, height), mut command) = video_decoder(input, (1080, 2340), VideoProfile::default(), 0);
        let mut child = command.spawn()?;
        let output = child.stdout.take().context("missing video output")?;
        let (send, read) = mpsc::sync_channel(VIDEO_PREFETCH);
        let stride = (width * height * 4) as usize;
        let start = Instant::now();
        let count = std::thread::scope(|scope| -> Result<usize> {
            let reader = scope.spawn(move || read_frames(output, stride, send, &|| false));
            let mut sink = vec![0; stride];
            let mut count = 0;
            for pixels in read {
                sink.copy_from_slice(&pixels);
                std::hint::black_box(&sink);
                count += 1;
            }
            reader.join().expect("video reader panicked")?;
            Ok(count)
        });
        ensure!(child.wait()?.success(), "video decoder failed");
        let count = count?;
        let elapsed = start.elapsed().as_secs_f64();
        eprintln!("{count} frames at {width}×{height} in {elapsed:.2}s ({:.1} fps)", count as f64 / elapsed);
        assert_eq!(count, 480);
        Ok(())
    }

    #[test]
    #[ignore = "requires the bundled Android decoder and SKYWARD_VIDEO_FIXTURE"]
    fn measure_device_video_cadence() -> Result<()> {
        let fixture = std::env::var("SKYWARD_VIDEO_FIXTURE")?;
        let info = probe(open(Path::new(&fixture))?, &AtomicBool::new(false), VIDEO_FORMATS).context("probe fixture")?;
        let expected = info.duration.context("fixture has no duration")?;
        let volume = std::env::var("SKYWARD_VIDEO_VOLUME").ok().map(|value| value.parse()).transpose()?.unwrap_or(0);
        let worker = Worker::start(fixture, Kind::Video, (1080, 2340), true, volume)?;
        let deadline = Instant::now() + Duration::from_millis(u64::from(expected)) + Duration::from_secs(15);
        let mut previous = None;
        let mut frames = 0;
        let mut longest_gap = Duration::ZERO;
        let mut first = None;
        while Instant::now() < deadline {
            let mut ready = libc::pollfd { fd: worker.fd(), events: libc::POLLIN, revents: 0 };
            if unsafe { libc::poll(&mut ready, 1, 50) } <= 0 { continue }
            for event in worker.events() {
                let now = Instant::now();
                match event {
                    Event::VideoFrame { position, generation, .. } => {
                        assert_eq!(generation, 0);
                        if let Some((last_position, last_at)) = previous.replace((position, now)) {
                            assert!(position > last_position);
                            longest_gap = longest_gap.max(now - last_at);
                        }
                        first.get_or_insert(now);
                        frames += 1;
                    }
                    Event::VideoEnd { position, generation } => {
                        assert_eq!(generation, 0);
                        assert!(position.abs_diff(expected) <= 150, "decoded {position} ms, expected {expected} ms");
                        assert!(previous.is_some_and(|(last, _)| position - last <= 50));
                        let elapsed = (now - first.context("no frames reached the UI")?).as_secs_f64();
                        eprintln!("{frames} frames in {elapsed:.2}s, longest gap {longest_gap:?}");
                        return Ok(());
                    }
                    Event::Done(result) => { result?; bail!("video stopped before reaching its end"); }
                    _ => {}
                }
            }
        }
        bail!("video cadence test timed out")
    }

    #[test]
    fn simultaneous_decoders_have_independent_file_offsets() -> Result<()> {
        use std::io::Write;
        let mut picture = tempfile::tempfile()?;
        picture.write_all(b"same file, separate offsets")?;
        let mut audio = independent_input(&picture)?;
        assert_eq!(audio.stream_position()?, 0);
        picture.seek(SeekFrom::Start(5))?;
        let mut bytes = [0; 4];
        audio.read_exact(&mut bytes)?;
        assert_eq!(&bytes, b"same");
        assert_eq!(picture.stream_position()?, 5);
        Ok(())
    }
}
