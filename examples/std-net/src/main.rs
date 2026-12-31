//! Sockets in `std` on AROS: `TcpStream`, `TcpListener`, `UdpSocket` and name lookup over
//! `bsdsocket.library`. One behaviour per run, chosen by the first argument; the expected results are in
//! README.md. All traffic is on the loopback interface. The run must create `RAM:ami-rust-m1` and start in it.

#![feature(restricted_std)]
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::ExitCode;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

struct T {
    failed: u32,
    total: u32,
}

impl T {
    fn check(&mut self, name: &str, ok: bool, detail: String) {
        self.total += 1;
        if !ok {
            self.failed += 1;
        }
        println!("RESULT net {name} {}{}", if ok { "ok" } else { "FAIL" }, if detail.is_empty() { String::new() } else { format!(" ({detail})") });
    }

    fn is<V: PartialEq + std::fmt::Debug>(&mut self, name: &str, got: V, want: V) {
        let ok = got == want;
        self.check(name, ok, if ok { String::new() } else { format!("got {got:?}, wanted {want:?}") });
    }
}

fn kind<V>(result: &std::io::Result<V>) -> String {
    match result {
        Ok(_) => "Ok".to_string(),
        Err(e) => format!("{:?}", e.kind()),
    }
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// No network stack is running: every entry point returns `Unsupported` at once.
fn nostack(t: &mut T) {
    let start = Instant::now();
    let tcp = TcpStream::connect(loopback(9));
    t.is("connect-unsupported", kind(&tcp), "Unsupported".to_string());
    if let Err(e) = &tcp {
        println!("INFO message: {e}");
    }
    t.is("bind-unsupported", kind(&TcpListener::bind(loopback(0))), "Unsupported".to_string());
    t.is("udp-unsupported", kind(&UdpSocket::bind(loopback(0))), "Unsupported".to_string());
    t.is("lookup-unsupported", kind(&("localhost", 80).to_socket_addrs()), "Unsupported".to_string());
    t.is("numeric-lookup-needs-no-stack", ("127.0.0.1", 80).to_socket_addrs().map(|mut a| a.next()).ok().flatten(), Some(loopback(80)));
    t.check("no-wait", start.elapsed() < Duration::from_secs(5), format!("{:?}", start.elapsed()));
}

fn tcp(t: &mut T) {
    // The server is a thread: it makes the listener, so the thread that accepts is the thread that made it.
    let (tx, rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let listener = TcpListener::bind(loopback(0)).expect("bind");
        tx.send(listener.local_addr().unwrap()).unwrap();
        let (mut stream, peer) = listener.accept().expect("accept");
        let mut got = [0u8; 5];
        stream.read_exact(&mut got).expect("server read");
        stream.write_all(&got).expect("server write");
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).expect("server read to end");
        (peer.ip(), got, rest.len())
    });
    let addr = rx.recv().unwrap();
    t.check("listener-port", addr.port() != 0 && addr.ip().is_loopback(), format!("{addr}"));
    let mut client = TcpStream::connect(addr).expect("connect");
    t.is("peer-addr", client.peer_addr().unwrap(), addr);
    t.check("local-addr", client.local_addr().map(|a| a.ip().is_loopback() && a.port() != 0).unwrap_or(false), String::new());
    client.write_all(b"hello").unwrap();
    let mut echo = [0u8; 5];
    client.read_exact(&mut echo).unwrap();
    t.is("echo", &echo, b"hello");
    // a read with a timeout ends with an error of its own kind, and the stream stays usable
    client.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    t.is("read-timeout-set", client.read_timeout().unwrap(), Some(Duration::from_millis(300)));
    let start = Instant::now();
    let mut one = [0u8; 1];
    let timed = client.read(&mut one);
    let waited = start.elapsed();
    t.check("read-timeout-kind", matches!(&timed, Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut), kind(&timed));
    t.check("read-timeout-time", waited >= Duration::from_millis(250) && waited < Duration::from_secs(3), format!("{waited:?}"));
    client.set_read_timeout(None).unwrap();
    // non-blocking mode
    client.set_nonblocking(true).unwrap();
    let nb = client.read(&mut one);
    t.check("nonblocking-would-block", matches!(&nb, Err(e) if e.kind() == ErrorKind::WouldBlock), kind(&nb));
    client.set_nonblocking(false).unwrap();
    // options
    t.check("nodelay", client.set_nodelay(true).is_ok() && client.nodelay().unwrap_or(false), String::new());
    t.check("ttl", client.set_ttl(33).is_ok() && client.ttl().ok() == Some(33), format!("{:?}", client.ttl()));
    t.is("take-error", client.take_error().ok().map(|e| e.is_none()), Some(true));
    t.is("duplicate", kind(&client.try_clone()), "Ok".to_string());
    client.write_all(b"tail").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let (peer_ip, got, rest) = server.join().unwrap();
    t.is("server-saw", (peer_ip, &got, rest), (Ipv4Addr::LOCALHOST.into(), b"hello", 4));
    // the server thread has ended: its sockets are closed, the client reads the end of the stream
    let mut tail = Vec::new();
    t.is("eof-after-server", client.read_to_end(&mut tail).map(|n| n).ok(), Some(0));
    // a port nobody listens on
    let closed = {
        let l = TcpListener::bind(loopback(0)).unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        port
    };
    let refused = TcpStream::connect(loopback(closed));
    t.is("connect-refused", kind(&refused), "ConnectionRefused".to_string());
    let timeout = TcpStream::connect_timeout(&loopback(closed), Duration::from_secs(2));
    t.is("connect-timeout-refused", kind(&timeout), "ConnectionRefused".to_string());
}

fn udp(t: &mut T) {
    let a = UdpSocket::bind(loopback(0)).expect("bind a");
    let b = UdpSocket::bind(loopback(0)).expect("bind b");
    let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
    t.check("two-ports", a_addr.port() != b_addr.port() && a_addr.port() != 0, format!("{a_addr} {b_addr}"));
    t.is("send-to", a.send_to(b"ping", b_addr).ok(), Some(4));
    let mut buf = [0u8; 16];
    b.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let peeked = b.peek_from(&mut buf).map(|(n, from)| (n, from.port()));
    t.is("peek-from", peeked.ok(), Some((4, a_addr.port())));
    let got = b.recv_from(&mut buf).map(|(n, from)| (n, from.port()));
    t.is("recv-from", got.ok(), Some((4, a_addr.port())));
    t.is("payload", &buf[..4], b"ping");
    // a connected pair
    a.connect(b_addr).unwrap();
    b.connect(a_addr).unwrap();
    t.is("connected-peer", a.peer_addr().unwrap(), b_addr);
    t.is("send", b.send(b"pong").ok(), Some(4));
    t.is("recv", a.recv(&mut buf).ok(), Some(4));
    // nothing to read: the timeout ends the call
    a.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    let start = Instant::now();
    let none = a.recv(&mut buf);
    t.check("recv-timeout", matches!(&none, Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut) && start.elapsed() >= Duration::from_millis(250), format!("{} {:?}", kind(&none), start.elapsed()));
    t.check("broadcast", a.set_broadcast(true).is_ok() && a.broadcast().unwrap_or(false), String::new());
    t.is("multicast-unsupported", kind(&a.join_multicast_v4(&Ipv4Addr::new(224, 0, 0, 9), &Ipv4Addr::UNSPECIFIED)), "Unsupported".to_string());
    t.is("duplicate", kind(&a.try_clone()), "Ok".to_string());
    // a datagram larger than a few hundred bytes
    let big = [7u8; 1200];
    let c = UdpSocket::bind(loopback(0)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.send_to(&big, c.local_addr().unwrap()).unwrap();
    let mut large = [0u8; 2048];
    t.is("large-datagram", c.recv(&mut large).ok(), Some(1200));
}

fn lookup(t: &mut T) {
    let numeric: Vec<SocketAddr> = ("127.0.0.1", 4000).to_socket_addrs().map(|a| a.collect()).unwrap_or_default();
    t.is("numeric", numeric, vec![loopback(4000)]);
    let named = ("localhost", 4000).to_socket_addrs().map(|a| a.collect::<Vec<_>>());
    t.check("localhost", matches!(&named, Ok(v) if v.contains(&loopback(4000))), format!("{named:?}"));
    let unknown = ("no-such-host.invalid", 80).to_socket_addrs();
    t.check("unknown-host", unknown.is_err(), kind(&unknown));
    t.is("nul-byte", kind(&("a\0b", 80).to_socket_addrs()), "InvalidInput".to_string());
}

fn threads(t: &mut T, workers_wanted: u8) {
    // a socket made in this thread, used in another: only where the stack shares the sockets of a program
    let listener = TcpListener::bind(loopback(0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let foreign = thread::spawn(move || {
        let r = listener.local_addr();
        let k = kind(&r);
        // the listener is dropped here, in a thread that did not make it
        (k, 0)
    })
    .join()
    .unwrap();
    t.is("foreign-use", foreign.0, if SHARED { "Ok" } else { "Unsupported" }.to_string());
    // several threads, each with its own pair: they run at once
    let start = Instant::now();
    let workers: Vec<_> = (0..workers_wanted)
        .map(|n| {
            thread::spawn(move || {
                // the server thread makes its own listener: a socket is used by the thread that made it
                let (tx, rx) = mpsc::channel();
                let server = thread::spawn(move || {
                    let s0 = Instant::now();
                    let listener = TcpListener::bind(loopback(0)).unwrap();
                    tx.send(listener.local_addr().unwrap()).unwrap();
                    let listening = s0.elapsed();
                    let (mut s, _) = listener.accept().unwrap();
                    let accepted = s0.elapsed();
                    let mut b = [0u8; 1];
                    s.read_exact(&mut b).unwrap();
                    let read = s0.elapsed();
                    s.write_all(&[b[0] + 1]).unwrap();
                    (listening, accepted, read, s0.elapsed())
                });
                let started = Instant::now();
                let addr = rx.recv().unwrap();
                let got_addr = started.elapsed();
                let mut c = TcpStream::connect(addr).unwrap();
                let connected = started.elapsed();
                c.write_all(&[n]).unwrap();
                let mut b = [0u8; 1];
                c.read_exact(&mut b).unwrap();
                let answered = started.elapsed();
                let sv = server.join().unwrap();
                (b[0], got_addr, connected, started.elapsed(), answered, sv)
            })
        })
        .collect();
    let mut results = Vec::new();
    for (n, w) in workers.into_iter().enumerate() {
        let (value, got_addr, connected, done, answered, sv) = w.join().unwrap();
        println!("INFO w{n} client: addr {got_addr:?} conn {connected:?}");
        println!("INFO w{n} client: answered {answered:?} done {done:?}");
        println!("INFO w{n} server: accept {:?}", sv.1);
        println!("INFO w{n} server: listen {:?}", sv.0);
        println!("INFO w{n} server: read {:?} written {:?}", sv.2, sv.3);
        results.push(value);
    }
    t.is("pairs", results, (1..=workers_wanted).collect::<Vec<u8>>());
    t.check("pairs-time", start.elapsed() < Duration::from_secs(20), format!("{:?}", start.elapsed()));
    // the listener was dropped in another thread: closed there, or by this thread at its next call
    let again = TcpListener::bind(addr);
    t.check("rebind-after-foreign-drop", again.is_ok(), kind(&again));
}

fn many(t: &mut T) {
    // opening and closing many sockets leaves nothing behind
    let mut ok = 0;
    for _ in 0..200 {
        match UdpSocket::bind(loopback(0)) {
            Ok(s) => {
                drop(s);
                ok += 1;
            }
            Err(e) => {
                println!("INFO bind failed after {ok}: {e}");
                break;
            }
        }
    }
    t.is("udp-open-close", ok, 200);
    let mut held = Vec::new();
    for _ in 0..20 {
        if let Ok(s) = UdpSocket::bind(loopback(0)) {
            held.push(s);
        }
    }
    t.is("hold-twenty", held.len(), 20);
    drop(held);
    let (tx, rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let listener = TcpListener::bind(loopback(0)).unwrap();
        tx.send(listener.local_addr().unwrap()).unwrap();
        let mut served = 0;
        for _ in 0..30 {
            let (mut s, _) = listener.accept().unwrap();
            let mut b = [0u8; 1];
            if s.read(&mut b).unwrap_or(0) == 1 {
                served += 1;
            }
        }
        served
    });
    let addr = rx.recv().unwrap();
    for i in 0..30u8 {
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(&[i]).unwrap();
    }
    t.is("thirty-connections", server.join().unwrap(), 30);
}

/// On ABI-v1 the threads of a program share their sockets; the stack of ABI-v11 cannot do that, and it can hold
/// only 32 sockets for a thread.
const SHARED: bool = cfg!(target_abi = "abi1");

/// The sockets a thread can hold: never one that takes the place of another.
fn limit(t: &mut T) {
    let mut held: Vec<(UdpSocket, u16)> = Vec::new();
    let mut end = "Ok".to_string();
    while held.len() < 100 {
        match UdpSocket::bind(loopback(0)) {
            Ok(s) => {
                let port = s.local_addr().unwrap().port();
                held.push((s, port));
            }
            Err(e) => {
                println!("INFO socket {}: {e}", held.len() + 1);
                end = format!("{:?}", e.raw_os_error());
                break;
            }
        }
    }
    t.is("held", held.len(), if SHARED { 100 } else { 32 });
    t.is("end", end, if SHARED { "Ok".to_string() } else { "Some(24)".to_string() });
    let moved: Vec<usize> = held.iter().enumerate().filter(|(_, (s, port))| s.local_addr().map(|a| a.port()).ok() != Some(*port)).map(|(i, _)| i).collect();
    t.is("own-port", moved, Vec::new());
    let mut delivered = 0;
    for (i, (s, port)) in held.iter().enumerate() {
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut b = [0u8; 4];
        if held[(i + 1) % held.len()].0.send_to(&[i as u8], loopback(*port)).is_ok() && s.recv(&mut b).ok() == Some(1) && b[0] == i as u8 {
            delivered += 1;
        }
    }
    t.is("own-data", delivered, held.len());
    // a place is free again after a close, also for a socket that `accept` makes
    held.truncate(held.len() - 3);
    let listener = TcpListener::bind(loopback(0)).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let accepted = listener.accept();
    t.check("accept-in-the-last-place", accepted.is_ok(), kind(&accepted));
    if !SHARED {
        drop(client);
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let full = listener.accept();
        t.is("accept-without-a-place", full.as_ref().err().and_then(|e| e.raw_os_error()), Some(24));
        drop(accepted);
        t.check("accept-after-a-close", listener.accept().is_ok(), String::new());
    }
    let first = held[0].0.local_addr().map(|a| a.port()).ok();
    t.is("first-unchanged", first, Some(held[0].1));
}

/// `try_clone`: both handles are the same socket, and it closes with the last of them.
fn clones(t: &mut T) {
    let listener = TcpListener::bind(loopback(0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let second = listener.try_clone().unwrap();
    t.is("listener", second.local_addr().ok(), Some(addr));
    let mut client = TcpStream::connect(addr).unwrap();
    let (mut server, _) = second.accept().unwrap();
    let mut reader = client.try_clone().unwrap();
    client.set_read_timeout(Some(Duration::from_millis(1500))).unwrap();
    t.is("timeout-is-shared", reader.read_timeout().unwrap(), Some(Duration::from_millis(1500)));
    server.write_all(b"ab").unwrap();
    let mut one = [0u8; 1];
    let a = client.read(&mut one).map(|n| (n, one[0])).ok();
    let b = reader.read(&mut one).map(|n| (n, one[0])).ok();
    t.is("one-stream", (a, b), (Some((1, b'a')), Some((1, b'b'))));
    drop(client);
    t.is("open-after-first-drop", reader.write(b"x").ok(), Some(1));
    t.is("data-after-first-drop", server.read(&mut one).map(|n| (n, one[0])).ok(), Some((1, b'x')));
    drop(reader);
    t.is("closed-after-last-drop", server.read(&mut one).ok(), Some(0));
    drop(listener);
    t.is("address-still-taken", kind(&TcpStream::connect(addr)), "Ok".to_string());
    let udp = UdpSocket::bind(loopback(0)).unwrap();
    let other = udp.try_clone().unwrap();
    other.send_to(b"u", udp.local_addr().unwrap()).unwrap();
    t.is("udp", udp.recv(&mut one).ok(), Some(1));
}

/// Sockets used by several threads (ABI-v1).
fn shared(t: &mut T) {
    // one listener, four threads that accept, and streams that move on to another thread
    let listener = std::sync::Arc::new(TcpListener::bind(loopback(0)).unwrap());
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel::<TcpStream>();
    let acceptors: Vec<_> = (0..4)
        .map(|_| {
            let (listener, tx) = (listener.clone(), tx.clone());
            thread::spawn(move || {
                for _ in 0..5 {
                    tx.send(listener.accept().unwrap().0).unwrap();
                }
            })
        })
        .collect();
    drop(tx);
    let echo = thread::spawn(move || {
        let mut served = 0;
        for mut s in rx {
            let mut b = [0u8; 3];
            s.read_exact(&mut b).unwrap();
            s.write_all(&b).unwrap();
            served += 1;
        }
        served
    });
    let clients: Vec<_> = (0..4u8)
        .map(|n| {
            thread::spawn(move || {
                (0..5u8).filter(|i| {
                    let mut c = TcpStream::connect(addr).unwrap();
                    c.write_all(&[n, *i, 7]).unwrap();
                    let mut b = [0u8; 3];
                    c.read_exact(&mut b).unwrap();
                    b == [n, *i, 7]
                }).count()
            })
        })
        .collect();
    t.is("clients", clients.into_iter().map(|c| c.join().unwrap()).collect::<Vec<_>>(), vec![5; 4]);
    acceptors.into_iter().for_each(|a| a.join().unwrap());
    t.is("served", echo.join().unwrap(), 20);
    // the sockets of a thread that has ended stay open
    let (mut a, mut b) = thread::spawn(|| {
        let l = TcpListener::bind(loopback(0)).unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (c, l.accept().unwrap().0)
    })
    .join()
    .unwrap();
    // one thread reads while another writes on the same stream, in both directions at once
    const BYTES: usize = 200_000;
    fn pump(s: &mut TcpStream, seed: u8) -> thread::JoinHandle<bool> {
        let mut w = s.try_clone().unwrap();
        thread::spawn(move || {
            let data: Vec<u8> = (0..BYTES).map(|i| (i % 251) as u8 ^ seed).collect();
            w.write_all(&data).is_ok() && w.shutdown(Shutdown::Write).is_ok()
        })
    }
    fn drain(mut s: TcpStream, seed: u8) -> thread::JoinHandle<bool> {
        thread::spawn(move || {
            let mut got = Vec::new();
            s.read_to_end(&mut got).is_ok() && got.len() == BYTES && got.iter().enumerate().all(|(i, v)| *v == (i % 251) as u8 ^ seed)
        })
    }
    let jobs = [pump(&mut a, 0x11), pump(&mut b, 0x22), drain(a, 0x22), drain(b, 0x11)];
    t.is("both-directions", jobs.map(|j| j.join().unwrap()), [true; 4]);
    // every thread gets the error of its own call
    // (a port below the ones the stack chooses from: with the port of a dropped listener, the stack once in
    // some thousand calls chose the same port for the client, which then was connected to itself)
    let closed = loopback(1);
    let quiet = UdpSocket::bind(loopback(0)).unwrap();
    quiet.set_nonblocking(true).unwrap();
    let refused = thread::spawn(move || {
        (0..100)
            .map(|_| TcpStream::connect(closed).map(|s| (s.local_addr(), s.peer_addr())))
            .filter(|r| kind(r) != "ConnectionRefused")
            .map(|r| format!("{r:?}"))
            .collect::<Vec<_>>()
    });
    let mut would_block = 0;
    for _ in 0..500 {
        let mut b = [0u8; 1];
        if kind(&quiet.recv(&mut b)) == "WouldBlock" {
            would_block += 1;
        }
        thread::yield_now();
    }
    t.is("own-errors", (refused.join().unwrap(), would_block), (Vec::new(), 500));
    // names are looked up on several threads at once
    let lookups: Vec<_> = (0..4)
        .map(|n| {
            thread::spawn(move || {
                let name = if n % 2 == 0 { "localhost" } else { "no-such-host.invalid" };
                (0..20).filter(|_| (name, 1).to_socket_addrs().map(|a| a.collect::<Vec<_>>()).ok() == (n % 2 == 0).then(|| vec![loopback(1)])).count()
            })
        })
        .collect();
    t.is("lookups", lookups.into_iter().map(|l| l.join().unwrap()).collect::<Vec<_>>(), vec![20; 4]);
    // a drop in another thread closes the socket at once
    let again = thread::spawn(move || drop(listener)).join().is_ok() && TcpListener::bind(addr).is_ok();
    t.check("closed-by-another-thread", again, String::new());
}

/// Timeouts at the edges, and with a socket that does not block.
fn bounds(t: &mut T) {
    let listener = TcpListener::bind(loopback(0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    t.is("read-timeout-zero", kind(&client.set_read_timeout(Some(Duration::ZERO))), "InvalidInput".to_string());
    t.is("write-timeout-zero", kind(&client.set_write_timeout(Some(Duration::ZERO))), "InvalidInput".to_string());
    t.is("connect-timeout-zero", kind(&TcpStream::connect_timeout(&addr, Duration::ZERO)), "InvalidInput".to_string());
    // a socket that does not block does not wait for its timeout
    client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    client.set_nonblocking(true).unwrap();
    let start = Instant::now();
    let r = (&client).read(&mut [0u8; 4]);
    t.check("nonblocking-with-timeout", kind(&r) == "WouldBlock" && start.elapsed() < Duration::from_secs(1), format!("{} after {:?}", kind(&r), start.elapsed()));
    client.set_nonblocking(false).unwrap();
    let udp = UdpSocket::bind(loopback(0)).unwrap();
    udp.set_nonblocking(true).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let start = Instant::now();
    let r = udp.recv(&mut [0u8; 4]);
    t.check("udp-nonblocking-with-timeout", kind(&r) == "WouldBlock" && start.elapsed() < Duration::from_secs(1), format!("{} after {:?}", kind(&r), start.elapsed()));
    // very long timeouts
    for long in [Duration::from_secs(100_000_001), Duration::from_secs(1 << 32), Duration::MAX] {
        client.set_read_timeout(Some(long)).unwrap();
        server.write_all(b"data").unwrap();
        let mut got = [0u8; 4];
        let r = (&client).read_exact(&mut got);
        t.check(&format!("read-timeout-{}s", long.as_secs()), r.is_ok() && &got == b"data", format!("{r:?}"));
    }
    udp.set_nonblocking(false).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(1 << 32))).unwrap();
    let (me, stop) = (udp.local_addr().unwrap(), Instant::now());
    let other = thread::spawn(move || { thread::sleep(Duration::from_millis(400)); UdpSocket::bind(loopback(0)).unwrap().send_to(b"late", me).unwrap(); });
    let r = udp.recv(&mut [0u8; 8]);
    t.check("a-long-timeout-waits", r.is_ok(), format!("{r:?} after {:?}", stop.elapsed()));
    other.join().unwrap();
    // a write that the other side does not take ends with its timeout
    thread::spawn(|| { thread::sleep(Duration::from_secs(25)); println!("RESULT net write-timeout FAIL (still waiting)"); std::process::exit(10); });
    client.set_write_timeout(Some(Duration::from_millis(500))).unwrap();
    let block = vec![7u8; 4 << 20];
    let start = Instant::now();
    let r = loop { match (&client).write(&block) { Ok(_) => {} r => break r } };
    t.check("write-timeout", matches!(kind(&r).as_str(), "WouldBlock" | "TimedOut") && start.elapsed() < Duration::from_secs(20), format!("{} after {:?}", kind(&r), start.elapsed()));
}

/// Ctrl-C interrupts one call; the ones after it wait again.
fn break_(t: &mut T) {
    let socket = UdpSocket::bind(loopback(0)).unwrap();
    let me = socket.local_addr().unwrap();
    let sender = thread::spawn(move || {
        let status = std::process::Command::new("C:Status").output().unwrap();
        let text = String::from_utf8_lossy(&status.stdout).into_owned();
        println!("INFO Status: {text:?}");
        let number: String = text.lines().find(|l| l.contains("prog")).map(|l| l.chars().skip_while(|c| !c.is_ascii_digit()).take_while(|c| c.is_ascii_digit()).collect()).unwrap_or_default();
        thread::sleep(Duration::from_millis(300));
        let r = std::process::Command::new("C:Break").args([number.as_str(), "C"]).status();
        println!("INFO Break {number}: {r:?}");
        thread::sleep(Duration::from_millis(500));
        UdpSocket::bind(loopback(0)).unwrap().send_to(b"x", me).unwrap();
    });
    let mut interrupted = 0u32;
    let mut b = [0u8; 4];
    let got = loop {
        match socket.recv(&mut b) {
            Err(e) if e.kind() == ErrorKind::Interrupted => { interrupted += 1; if interrupted > 100_000 { break None; } }
            r => break Some(r.map_err(|e| e.kind())),
        }
    };
    t.is("one-break-one-interruption", (got, interrupted), (Some(Ok(1)), 1));
    let _ = sender.join();
}

/// The program ends although two threads wait on sockets.
fn exit(t: &mut T) {
    let (tx, rx) = mpsc::channel();
    let tx2 = tx.clone();
    thread::spawn(move || {
        let l = TcpListener::bind(loopback(0)).unwrap();
        tx.send(()).unwrap();
        let _ = l.accept();
        println!("RESULT net accept-returned FAIL");
    });
    thread::spawn(move || {
        let u = UdpSocket::bind(loopback(0)).unwrap();
        tx2.send(()).unwrap();
        let mut b = [0u8; 1];
        // a loop that tries again after an interruption, as `read_exact` does
        while let Err(e) = u.recv(&mut b) {
            if e.kind() != ErrorKind::Interrupted {
                break;
            }
        }
        println!("RESULT net recv-returned FAIL");
    });
    rx.recv().unwrap();
    rx.recv().unwrap();
    thread::sleep(Duration::from_millis(300));
    t.check("threads-wait", true, String::new());
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("");
    let mut t = T { failed: 0, total: 0 };
    match mode {
        "nostack" => nostack(&mut t),
        "tcp" => tcp(&mut t),
        "udp" => udp(&mut t),
        "lookup" => lookup(&mut t),
        "threads" => threads(&mut t, args.get(2).and_then(|n| n.parse().ok()).unwrap_or(4)),
        "many" => many(&mut t),
        "limit" => limit(&mut t),
        "clones" => clones(&mut t),
        "shared" => shared(&mut t),
        "bounds" => bounds(&mut t),
        "break" => break_(&mut t),
        "exit" => exit(&mut t),
        _ => {
            eprintln!("usage: std-net nostack|tcp|udp|lookup|threads|many|limit|clones|shared|exit");
            return ExitCode::from(5);
        }
    }
    println!("RESULT net summary {} of {} checks passed", t.total - t.failed, t.total);
    if t.failed == 0 { ExitCode::SUCCESS } else { ExitCode::from(10) }
}
