//! The functions the USB port offers, which init sets up as
//! `sys.usb.config` asks: adb while the recovery waits, with files over MTP
//! beside it while file transfer is on.

use crate::{prop, set_prop, wait_prop};
use anyhow::{ensure, Context, Result};
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// The port's configfs gadget: the functions it offers, its description,
/// and the controller it binds to.
const GADGET: &str = "/config/usb_gadget/g1";

static MTP: AtomicBool = AtomicBool::new(false);

/// What the port offers while nothing else has it.
pub fn resting() -> &'static str {
    if MTP.load(Ordering::Relaxed) {
        "mtp,adb"
    } else {
        "adb"
    }
}

/// Whether MTP goes beside adb while the port rests: from when its function
/// has its descriptors until it goes.
pub fn set_mtp(on: bool) {
    MTP.store(on, Ordering::Relaxed);
}

/// Ask init for `config` and wait until it is in place. Going to "none"
/// also waits for adbd to be gone, so its function is free.
pub fn set(config: &str, timeout: Duration) -> Result<()> {
    set_prop("sys.usb.config", config)?;
    wait_prop("sys.usb.state", config, timeout)?;
    if config == "none" {
        let start = Instant::now();
        while !matches!(prop("init.svc.adbd").as_deref(), None | Some("stopped")) {
            ensure!(start.elapsed() < timeout, "adbd still runs {} ms after the port went to none", timeout.as_millis());
            thread::sleep(Duration::from_millis(10));
        }
    }
    Ok(())
}

/// Hand the port to `config` through "none", which stops the programs
/// serving it and takes every function off; init then sets the port up
/// once the programs behind the new configuration are ready.
pub fn switch(config: &str, timeout: Duration) -> Result<()> {
    if takes_the_port_alone(config) {
        set("none", timeout)?;
    }
    set(config, timeout)
}

/// Whether the programs behind `config` need every function off the port
/// before they take it. adb and file transfer share the port and bind beside
/// each other, but a port left holding nothing does not take them back
/// without being emptied first: init acts on the property changing, and one
/// that is already written changes nothing.
fn takes_the_port_alone(config: &str) -> bool {
    !matches!(config, "none")
}

/// Bind the port so that it offers file transfer beside adb, or adb alone
/// again. The computer only reads a gadget's functions and description when
/// the port binds, so it is taken down and bound again here.
pub fn bind_file_transfer(on: bool, timeout: Duration) -> Result<()> {
    let udc = format!("{GADGET}/UDC");
    let controller = fs::read_to_string(&udc).with_context(|| format!("read {udc}"))?.trim().to_string();
    ensure!(!controller.is_empty() && controller != "none", "the port is not bound to a controller");
    let config = format!("{GADGET}/configs/b.1");
    let wanted = if on { "mtp,adb" } else { "adb" };
    // Take the port down so its functions are read again when it binds.
    fs::write(&udc, "").with_context(|| format!("take the port down through {udc}"))?;
    let _ = fs::remove_file(format!("{config}/f1"));
    let _ = fs::remove_file(format!("{config}/f2"));
    if on {
        std::os::unix::fs::symlink(format!("{GADGET}/functions/ffs.mtp"), format!("{config}/f1"))
            .with_context(|| "put the file transfer function in the port")?;
        let _ = std::os::unix::fs::symlink(format!("{GADGET}/functions/ffs.adb"), format!("{config}/f2"));
    } else {
        std::os::unix::fs::symlink(format!("{GADGET}/functions/ffs.adb"), format!("{config}/f1"));
    }
    let product = if on {
        "0x4EE2".to_string()
    } else {
        let adb = prop("ro.recovery.usb.adb.pid").unwrap_or_default();
        let adb = adb.trim().trim_start_matches("0x").trim_start_matches("0X");
        if adb.is_empty() { "0xD001".to_string() } else { format!("0x{adb}") }
    };
    fs::write(format!("{GADGET}/idProduct"), &product).with_context(|| format!("name the port in {GADGET}"))?;
    // adbd writes adb's descriptors as it starts, so it is started again now
    // that the port is to offer what it should.
    set_prop("ctl.stop", "adbd")?;
    let stopped = Instant::now();
    while prop("init.svc.adbd").as_deref() == Some("running") {
        ensure!(stopped.elapsed() < timeout, "adbd does not stop");
        thread::sleep(Duration::from_millis(20));
    }
    set_prop("ctl.start", "adbd")?;
    // If the port is still down after a while, bind it anyway so that adb
    // comes back on its own.
    {
        let (udc, controller) = (udc.clone(), controller.clone());
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(15));
            let down = fs::read_to_string(&udc).map(|text| text.trim().is_empty()).unwrap_or(false);
            if down {
                let _ = fs::write(&udc, controller);
            }
        });
    }
    let started = Instant::now();
    while started.elapsed() < timeout {
        if fs::read_to_string(&udc).map(|text| !text.trim().is_empty()).unwrap_or(false) {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    set_prop("sys.usb.config", wanted)?;
    set_prop("sys.usb.state", wanted)?;
    Ok(())
}
