//! `boxlet-agent` — in-guest exec agent for the boxlet guest-agent contract
//! (`boxlet-guest/v1`, ADR-014). Runs inside the microVM, listens on the
//! well-known vsock port, and serves framed exec requests by spawning
//! processes and streaming their output back to the host.
//!
//! Build for the guest with a static target (e.g. `x86_64-unknown-linux-musl`)
//! so it runs in minimal rootfs images.

#[cfg(target_os = "linux")]
mod agent {
    use std::io::{Read, Write};
    use std::os::unix::io::{FromRawFd, RawFd};
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Mutex};

    use boxlet::guestproto::{self, Message, AGENT_PORT, PROTOCOL_VERSION};

    const AF_VSOCK: i32 = 40;
    const SOCK_STREAM: i32 = 1;
    /// VMADDR_CID_ANY — accept connections on any CID.
    const VMADDR_CID_ANY: u32 = 0xFFFF_FFFF;

    /// Shared socket writer — all frame writes are serialized through this
    /// mutex so concurrent stdout/stderr pumps cannot interleave frames.
    type Writer = Arc<Mutex<std::fs::File>>;

    #[repr(C)]
    struct SockaddrVm {
        svm_family: u16,
        reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
        flags: u8,
        zero: [u8; 3],
    }

    fn sockaddr(port: u32, cid: u32) -> SockaddrVm {
        SockaddrVm {
            svm_family: AF_VSOCK as u16,
            reserved1: 0,
            svm_port: port.to_be(),
            svm_cid: cid.to_be(),
            flags: 0,
            zero: [0; 3],
        }
    }

    fn fail(msg: impl std::fmt::Display) -> ! {
        eprintln!("boxlet-agent: {msg}");
        std::process::exit(1);
    }

    pub fn run() {
        // Safety: socket/bind/listen with constant args.
        let listener = unsafe { libc::socket(AF_VSOCK, SOCK_STREAM, 0) };
        if listener < 0 {
            fail(format!(
                "socket(AF_VSOCK): {}",
                std::io::Error::last_os_error()
            ));
        }
        let addr = sockaddr(AGENT_PORT, VMADDR_CID_ANY);
        // Safety: addr valid sockaddr_vm.
        let rc = unsafe {
            libc::bind(
                listener,
                &addr as *const SockaddrVm as *const libc::sockaddr,
                std::mem::size_of::<SockaddrVm>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            fail(format!(
                "bind vsock port {AGENT_PORT}: {}",
                std::io::Error::last_os_error()
            ));
        }
        // Safety: listener valid.
        if unsafe { libc::listen(listener, 8) } != 0 {
            fail(format!("listen: {}", std::io::Error::last_os_error()));
        }
        eprintln!("boxlet-agent: listening on vsock port {AGENT_PORT} (v{PROTOCOL_VERSION})");

        loop {
            // Safety: listener valid; accept blocks.
            let client =
                unsafe { libc::accept(listener, std::ptr::null_mut(), std::ptr::null_mut()) };
            if client < 0 {
                continue;
            }
            // Handle each connection on its own thread.
            std::thread::spawn(move || handle_client(client));
        }
    }

    fn handle_client(fd: RawFd) {
        // Safety: fd is a fresh accepted socket.
        let mut stream = unsafe { std::fs::File::from_raw_fd(fd) };
        let writer: Writer = Arc::new(Mutex::new(
            stream.try_clone().expect("clone accepted socket"),
        ));

        send_frame(
            &writer,
            Message::Hello {
                version: PROTOCOL_VERSION,
                agent_version: env!("CARGO_PKG_VERSION").to_string(),
            },
        );

        let mut rx = Vec::new();
        let mut tmp = [0u8; 8192];
        loop {
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    rx.extend_from_slice(&tmp[..n]);
                    loop {
                        match guestproto::decode_frame(&rx) {
                            Ok(Some((msg, used))) => {
                                rx.drain(..used);
                                handle_message(&writer, msg);
                            }
                            Ok(None) => break,
                            Err(e) => {
                                send_error(&writer, &e);
                                return;
                            }
                        }
                    }
                }
            }
        }
    }

    fn send_frame(writer: &Writer, msg: Message) {
        if let Ok(frame) = guestproto::encode_frame(&msg) {
            if let Ok(mut w) = writer.lock() {
                let _ = w.write_all(&frame);
            }
        }
    }

    fn send_error(writer: &Writer, msg: &str) {
        send_frame(
            writer,
            Message::Error {
                message: msg.to_string(),
            },
        );
    }

    fn handle_message(writer: &Writer, msg: Message) {
        let Message::Exec { id, argv, env, cwd } = msg else {
            send_error(writer, "expected exec message");
            return;
        };
        if argv.is_empty() {
            send_error(writer, "empty argv");
            return;
        }

        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .current_dir(if cwd.is_empty() { "/" } else { cwd.as_str() });
        for kv in &env {
            if let Some((k, v)) = kv.split_once('=') {
                cmd.env(k, v);
            }
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                send_frame(
                    writer,
                    Message::Error {
                        message: format!("spawn {}: {e}", argv[0]),
                    },
                );
                return;
            }
        };

        // Stream stdout/stderr on reader threads; all writes go through the
        // shared mutex so frames never interleave.
        let mut out = child.stdout.take().expect("stdout piped");
        let mut err = child.stderr.take().expect("stderr piped");
        let w_out = Arc::clone(writer);
        let w_err = Arc::clone(writer);
        let h_out = std::thread::spawn(move || pump(&mut out, id, false, &w_out));
        let h_err = std::thread::spawn(move || pump(&mut err, id, true, &w_err));

        let status = child.wait();
        let _ = h_out.join();
        let _ = h_err.join();

        let (exit_code, signal) = match status {
            Ok(s) => (s.code(), s.signal()),
            Err(e) => {
                send_frame(
                    writer,
                    Message::Error {
                        message: format!("wait: {e}"),
                    },
                );
                return;
            }
        };
        send_frame(
            writer,
            Message::Exit {
                id,
                exit_code,
                signal,
            },
        );
    }

    fn pump<R: Read>(r: &mut R, id: u64, is_err: bool, writer: &Writer) {
        let mut buf = [0u8; 8192];
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => send_frame(
                    writer,
                    Message::Output {
                        id,
                        stderr: is_err,
                        data: buf[..n].to_vec(),
                    },
                ),
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn main() {
    agent::run();
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("boxlet-agent requires Linux (AF_VSOCK)");
    std::process::exit(1);
}
