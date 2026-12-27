// AT argument checks take a list of allowed ranges, so a single range is normal.
#![allow(clippy::single_range_in_vec_init)]

mod at;
mod clock;
mod event;
mod identity;
mod modem;
mod sms;

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::sync::mpsc::{self, Sender};
use std::thread;

use color_eyre::Section;
use eyre::WrapErr;
use tracing::{info_span, trace, warn};
use tracing_error::ErrorLayer;
use tracing_subscriber::{EnvFilter, fmt, prelude::*};

use crate::event::Event;
use crate::identity::{MANUFACTURER, MODEL, REVISION};
use crate::modem::Modem;

/// Port opened by the mock; ModemManager talks to the other end of the pair.
const MOCK_PORT: &str = "/dev/smd1";
const HOST_PORT: &str = "/dev/smd0";

/// Everything the main loop reacts to.
enum Input {
    /// A command line from the host, without its terminator.
    Line(Vec<u8>),
    /// A simulated event typed on stdin.
    Event(Event),
    PortClosed,
    PortError(io::Error),
}

/// Reads command lines from the port and forwards them.
fn read_port(port: File, tx: Sender<Input>) {
    let mut reader = BufReader::new(port);
    let mut buf = Vec::new();

    loop {
        buf.clear();

        let input = match reader.read_until(b'\r', &mut buf) {
            Ok(0) => Input::PortClosed,
            Ok(bytes) => {
                trace!(bytes, raw = %buf.escape_ascii(), "read from port");

                // Drop the terminator, and the "\n" left over from a "\r\n"
                // line end
                let line = buf.strip_suffix(b"\r").unwrap_or(&buf).trim_ascii();
                if line.is_empty() {
                    trace!("empty line ignored");
                    continue;
                }

                Input::Line(line.to_vec())
            }
            Err(err) => Input::PortError(err),
        };

        let last = !matches!(input, Input::Line(_));
        if tx.send(input).is_err() || last {
            return;
        }
    }
}

/// Reads simulated events from stdin. Ends quietly at EOF, so the mock also
/// runs without a terminal.
fn read_events(tx: Sender<Input>) {
    for line in io::stdin().lock().lines() {
        let Ok(line) = line else {
            return;
        };
        if line.trim().is_empty() {
            continue;
        }

        match Event::parse(&line) {
            Ok(event) => {
                if tx.send(Input::Event(event)).is_err() {
                    return;
                }
            }
            Err(error) => warn!(%error, events = event::HELP, "invalid event"),
        }
    }
}

/// Appends the queued URCs to `out`, after any reply already in it.
fn append_urcs(out: &mut Vec<u8>, modem: &mut Modem) {
    for urc in modem.take_urcs() {
        tracing::info!(urc = ?urc.trim(), "-> urc");
        out.extend_from_slice(urc.as_bytes());
    }
}

fn main() -> eyre::Result<()> {
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(fmt::layer().with_writer(io::stderr))
        .with(ErrorLayer::default())
        .init();
    color_eyre::install()?;

    tracing::info!(
        manufacturer = MANUFACTURER,
        model = MODEL,
        revision = REVISION,
        port = MOCK_PORT,
        host_port = HOST_PORT,
        "mock modem started"
    );

    // Open our end of the null-modem pair
    let port = OpenOptions::new()
        .read(true)
        .write(true)
        .open(MOCK_PORT)
        .wrap_err_with(|| format!("failed to open {MOCK_PORT}"))
        .suggestion(format!(
            "Is the null-modem pair set up? ModemManager should use {HOST_PORT}"
        ))?;
    let mut writer = port
        .try_clone()
        .wrap_err("failed to clone the port handle")?;

    let (tx, rx) = mpsc::channel();
    let port_tx = tx.clone();
    thread::Builder::new()
        .name("port-reader".into())
        .spawn(move || read_port(port, port_tx))
        .wrap_err("failed to start the port reader")?;
    thread::Builder::new()
        .name("stdin-events".into())
        .spawn(move || read_events(tx))
        .wrap_err("failed to start the event reader")?;
    tracing::info!(
        events = event::HELP,
        "type events on stdin to simulate the network"
    );

    let mut modem = Modem::default();

    for input in rx {
        match input {
            Input::Line(line) => {
                let _span = info_span!("at", cmd = %line.escape_ascii()).entered();
                tracing::info!("<- command");

                let response = modem.respond(&line);

                let mut reply = Vec::with_capacity(line.len() + 1 + response.len());
                if modem.echo() {
                    reply.extend_from_slice(&line);
                    reply.push(b'\r');
                }
                reply.extend_from_slice(response.as_bytes());
                tracing::info!(response = ?response.trim(), "-> response");

                append_urcs(&mut reply, &mut modem);
                writer
                    .write_all(&reply)
                    .wrap_err("failed to write reply to port")?;
            }
            Input::Event(event) => {
                let _span = info_span!("event", ?event).entered();
                modem.handle_event(event);

                let mut urcs = Vec::new();
                append_urcs(&mut urcs, &mut modem);
                if !urcs.is_empty() {
                    writer
                        .write_all(&urcs)
                        .wrap_err("failed to write URC to port")?;
                }
            }
            Input::PortClosed => {
                tracing::info!("port closed");
                break;
            }
            Input::PortError(err) => return Err(err).wrap_err("failed to read from port"),
        }
    }

    Ok(())
}
