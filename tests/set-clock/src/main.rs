#![no_main]
#![no_std]

use aros::{AppStatus, Context, Device, Error, Request, RequestKind, Stdout};
use aros_timer::Timer;

const TR_SETSYSTIME: u16 = 11;

/// The last argument as a number of seconds since 1 January 1978.
fn seconds(context: &Context) -> Option<u32> {
    core::str::from_utf8(context.args().last()?)
        .ok()?
        .parse()
        .ok()
}

fn set(context: &Context, seconds: u32) -> Result<bool, Error> {
    let name = aros::BytePath::new(b"timer.device")?;
    let device = Device::open(context, &name, 1, 0)?;
    let mut request = Request::new(&device, RequestKind::Timer, 0)?;
    request.prepare(TR_SETSYSTIME, 0, 0, 0)?;
    request.set_time(seconds, 0)?;
    request.do_io()?;
    let now = Timer::open(context)?.system_time()?.amiga_seconds();
    Ok((seconds..seconds.saturating_add(5)).contains(&now))
}

fn application(context: &Context) -> AppStatus {
    let Some(seconds) = seconds(context) else {
        return AppStatus::Fatal;
    };
    let text: &[u8] = match set(context, seconds) {
        Ok(true) => b"RESULT clock set\n",
        Ok(false) => b"RESULT clock FAIL: reads another time\n",
        Err(_) => b"RESULT clock FAIL: native error\n",
    };
    let written = Stdout::new(context).and_then(|mut out| out.write_all(text));
    if written.is_ok() && text.ends_with(b"set\n") {
        AppStatus::Success
    } else {
        AppStatus::Error
    }
}

aros::entry!(application);
