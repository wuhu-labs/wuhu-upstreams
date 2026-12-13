//! RFC 6455 conformance of both roles, with tungstenite's own client and server as the peer:
//! its handshake, its frame encoder for what it can be made to send, its parser and checks for
//! everything this crate sends. What its encoder cannot write (a frame masked the wrong way, a
//! length not in its shortest form) goes onto its stream as bytes.

mod common;

use std::{
    io::Write,
    net::{TcpListener, TcpStream},
    time::Duration,
};

use bytes::Bytes;
use common::*;
use tungstenite::{
    Message, WebSocket,
    protocol::{
        CloseFrame, WebSocketConfig as PeerConfig,
        frame::{
            Frame, FrameHeader,
            coding::{CloseCode, OpCode},
        },
    },
};

/// Which end this crate is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ours {
    Client,
    Server,
}

const ROLES: [Ours; 2] = [Ours::Client, Ours::Server];

struct Pair {
    role: Ours,
    ours: Socket,
    peer: WebSocket<TcpStream>,
    server: Option<TestServer>,
}

fn peer_config() -> PeerConfig {
    PeerConfig::default()
        .max_frame_size(Some(128 << 20))
        .max_message_size(Some(128 << 20))
}

fn timed(stream: TcpStream) -> TcpStream {
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream.set_nodelay(true).unwrap();
    stream
}

/// This crate in `role`, opened against tungstenite in the other.
fn against(role: Ours, config: WebSocketConfig) -> Pair {
    match role {
        Ours::Client => {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let mut dialing = Dialing::new(&format!("ws://127.0.0.1:{port}/conformance"), &[]);
            dialing.config = config;
            let ours = dialing.connect();
            let (stream, _) = listener.accept().unwrap();
            let peer = tungstenite::accept_with_config(timed(stream), Some(peer_config()))
                .unwrap_or_else(|error| panic!("tungstenite refused our handshake: {error}"));
            ours.opened().wait().ok();
            Pair {
                role,
                ours,
                peer,
                server: None,
            }
        }
        Ours::Server => {
            let server = serve(ServerConfig::local());
            let port = server.port;
            let connecting = std::thread::spawn(move || {
                let stream = timed(TcpStream::connect(("127.0.0.1", port)).unwrap());
                let url = format!("ws://127.0.0.1:{port}/conformance");
                tungstenite::client::client_with_config(url, stream, Some(peer_config()))
                    .unwrap_or_else(|error| panic!("tungstenite refused our answer: {error}"))
                    .0
            });
            let request = server.request();
            let ours = request.upgrade(&[], config);
            request.free();
            let peer = connecting.join().unwrap();
            ours.opened().wait().ok();
            Pair {
                role,
                ours,
                peer,
                server: Some(server),
            }
        }
    }
}

const FIN: u8 = 0x80;
const CONTINUE: u8 = 0;
const TEXT_FRAME: u8 = 1;
const BINARY_FRAME: u8 = 2;
const CLOSE_FRAME: u8 = 8;
const PING_FRAME: u8 = 9;
const PONG_FRAME: u8 = 10;

/// A frame for tungstenite's encoder: `first` is the first byte of its header.
fn framed(first: u8, payload: &[u8]) -> Message {
    let header = FrameHeader {
        is_final: first & 0x80 != 0,
        rsv1: first & 0x40 != 0,
        rsv2: first & 0x20 != 0,
        rsv3: first & 0x10 != 0,
        opcode: OpCode::from(first & 0x0f),
        mask: None,
    };
    Message::Frame(Frame::from_payload(header, Bytes::copy_from_slice(payload)))
}

/// A frame as bytes, its length in the form of `extra` more length bytes (0, 2 or 8).
fn bytes_of(first: u8, masked: bool, extra: usize, length: u64, payload: &[u8]) -> Vec<u8> {
    let mask_bit = if masked { 0x80 } else { 0 };
    let mut frame = vec![first];
    match extra {
        0 => frame.push(mask_bit | length as u8),
        2 => {
            frame.push(mask_bit | 126);
            frame.extend((length as u16).to_be_bytes());
        }
        _ => {
            frame.push(mask_bit | 127);
            frame.extend(length.to_be_bytes());
        }
    }
    if masked {
        let mask = [0x1d, 0xc0, 0x5a, 0x77];
        frame.extend(mask);
        frame.extend(payload.iter().enumerate().map(|(at, b)| b ^ mask[at & 3]));
    } else {
        frame.extend(payload);
    }
    frame
}

fn close_payload(code: u16, reason: &[u8]) -> Vec<u8> {
    let mut payload = code.to_be_bytes().to_vec();
    payload.extend(reason);
    payload
}

impl Pair {
    fn label(&self, what: &str) -> String {
        format!("as {:?}: {what}", self.role)
    }

    /// Whether the peer's frames are masked: a client's are.
    fn peer_masks(&self) -> bool {
        self.role == Ours::Server
    }

    fn peer_sends(&mut self, message: Message) {
        self.peer.send(message).expect("the peer writes");
    }

    fn peer_writes(&mut self, bytes: &[u8]) {
        self.peer
            .get_mut()
            .write_all(bytes)
            .expect("the peer writes");
    }

    /// What the peer reads next that is not a ping or a pong.
    fn peer_reads(&mut self) -> Message {
        loop {
            match self.peer.read() {
                Ok(Message::Ping(_) | Message::Pong(_)) => {}
                Ok(message) => return message,
                Err(error) => panic!("{}", self.label(&format!("tungstenite: {error}"))),
            }
        }
    }

    /// The close frame the peer reads next: its code (1005 for none) and reason.
    fn peer_hears_close(&mut self) -> (u16, String) {
        match self.peer_reads() {
            Message::Close(None) => (1005, String::new()),
            Message::Close(Some(frame)) => (frame.code.into(), frame.reason.to_string()),
            other => panic!("{}", self.label(&format!("not a close frame: {other:?}"))),
        }
    }

    /// The transport ends for the peer, after frames it may still read.
    fn peer_sees_the_end(&mut self) {
        loop {
            match self.peer.read() {
                Ok(_) => {}
                Err(tungstenite::Error::Io(error))
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut =>
                {
                    panic!("{}", self.label("the transport stayed open"))
                }
                Err(_) => return,
            }
        }
    }

    /// The peer closes its socket, as one does that has seen the close through: ours is then
    /// closed without the second it would wait for a silent peer.
    fn peer_leaves(&mut self) {
        // Its write side alone: macOS refuses to shut a socket whose peer already ended it
        // for reading too, and then ends neither side.
        let _ = self.peer.get_mut().shutdown(std::net::Shutdown::Write);
    }

    fn done(mut self) {
        self.peer_leaves();
        self.ours.free();
        if let Some(server) = self.server {
            server.event(CONNECTION_CLOSED);
            let events = server.events();
            assert!(
                events.iter().all(|event| event.0 != CONNECTION_ERROR),
                "{events:?}"
            );
            server.free();
        }
    }
}

/// The peer does `breach`; this crate must fail the receive, send a close frame with `code`
/// and close the transport by itself.
#[track_caller]
fn refused(what: &str, code: u16, breach: impl Fn(&mut Pair)) {
    refused_after(what, code, |_| {}, breach);
}

/// As `refused`, after an exchange that is in order.
#[track_caller]
fn refused_after(what: &str, code: u16, before: impl Fn(&mut Pair), breach: impl Fn(&mut Pair)) {
    for role in ROLES {
        let mut pair = against(role, WebSocketConfig::roomy());
        before(&mut pair);
        let receiving = pair.ours.receive();
        breach(&mut pair);
        let failed = receiving.wait();
        assert_eq!(
            (failed.status, failed.code),
            (ERROR, E_PROTOCOL),
            "{}: {}",
            pair.label(what),
            failed.describe()
        );
        assert_eq!(pair.peer_hears_close().0, code, "{}", pair.label(what));
        pair.peer_sees_the_end();
        pair.peer_leaves();
        pair.ours.receive().wait().error(E_PROTOCOL);
        pair.ours.send(TEXT, b"x").wait().error(E_STATE);
        pair.ours.close(1000, "").wait().ok();
        pair.done();
    }
}

#[test]
fn messages_cross_in_every_length_form_both_ways() {
    for role in ROLES {
        let mut pair = against(role, WebSocketConfig::roomy());
        for size in [0usize, 1, 125, 126, 127, 65535, 65536, 65537, 3 << 20] {
            let payload: Vec<u8> = (0..size).map(|n| (n % 253) as u8).collect();
            let text = "é".repeat(size / 2);
            // Ours to tungstenite, which checks the masking and the length's form.
            let sending = pair.ours.send(BINARY, &payload);
            match pair.peer_reads() {
                Message::Binary(read) => assert!(read == payload, "{}", pair.label("binary")),
                other => panic!("{other:?}"),
            }
            sending.wait().ok();
            let sending = pair.ours.send(TEXT, text.as_bytes());
            match pair.peer_reads() {
                Message::Text(read) => assert!(read.as_str() == text, "{}", pair.label("text")),
                other => panic!("{other:?}"),
            }
            sending.wait().ok();
            // And back.
            let receiving = pair.ours.receive();
            pair.peer_sends(Message::Binary(payload.clone().into()));
            let got = receiving.wait().ok();
            assert!(
                got.code == BINARY && got.bytes == payload,
                "{}",
                pair.label("binary back")
            );
            let receiving = pair.ours.receive();
            pair.peer_sends(Message::Text(text.clone().into()));
            let got = receiving.wait().ok();
            assert!(
                got.code == TEXT && got.bytes == text.as_bytes(),
                "{}",
                pair.label("text back")
            );
        }
        // The same boundaries with the length in tungstenite's frames of a fragmented message.
        let receiving = pair.ours.receive();
        let mut whole = Vec::new();
        for (at, size) in [125usize, 126, 65535, 65536, 0].into_iter().enumerate() {
            let part = vec![at as u8; size];
            let first = if at == 0 { BINARY_FRAME } else { CONTINUE };
            let fin = if at == 4 { FIN } else { 0 };
            pair.peer_sends(framed(fin | first, &part));
            whole.extend(part);
        }
        assert!(
            receiving.wait().ok().bytes == whole,
            "{}",
            pair.label("fragments")
        );
        pair.ours.abort();
        pair.done();
    }
}

#[test]
fn fragments_join_with_control_frames_between_them_and_pings_are_answered() {
    for role in ROLES {
        let mut pair = against(role, WebSocketConfig::roomy());
        let receiving = pair.ours.receive();
        let text = "Hello wörld, héllo!".as_bytes();
        // The first cut is inside the two bytes of "ö".
        let cut = text.iter().position(|byte| *byte == 0xc3).unwrap() + 1;
        pair.peer_sends(framed(TEXT_FRAME, &text[..cut]));
        pair.peer_sends(framed(FIN | PING_FRAME, b"between"));
        pair.peer_sends(framed(CONTINUE, &text[cut..cut + 3]));
        pair.peer_sends(framed(FIN | PONG_FRAME, b"unasked"));
        pair.peer_sends(framed(CONTINUE, b""));
        pair.peer_sends(framed(FIN | PING_FRAME, &[7; 125]));
        pair.peer_sends(framed(FIN | CONTINUE, &text[cut + 3..]));
        let got = receiving.wait().ok();
        assert_eq!(
            (got.code, &got.bytes[..]),
            (TEXT, text),
            "{}",
            pair.label("text")
        );
        // Both pings were answered with their payloads, in order, though nothing was delivered.
        let mut pongs = Vec::new();
        pair.ours.send(TEXT, b"after").wait().ok();
        loop {
            match pair.peer.read().expect("the peer reads") {
                Message::Pong(payload) => pongs.push(payload.to_vec()),
                Message::Text(text) if text.as_str() == "after" => break,
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(
            pongs,
            [b"between".to_vec(), vec![7; 125]],
            "{}",
            pair.label("pongs")
        );

        // Our ping is answered by tungstenite, and the pong is not delivered.
        pair.ours.send(PING, b"are you there").wait().ok();
        pair.ours.send(PONG, b"unasked").wait().ok();
        pair.ours.send(TEXT, b"marker").wait().ok();
        let mut controls = Vec::new();
        loop {
            match pair.peer.read().expect("the peer reads") {
                Message::Ping(payload) => controls.push((PING, payload.to_vec())),
                Message::Pong(payload) => controls.push((PONG, payload.to_vec())),
                Message::Text(text) if text.as_str() == "marker" => break,
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(
            controls,
            [
                (PING, b"are you there".to_vec()),
                (PONG, b"unasked".to_vec())
            ],
            "{}",
            pair.label("our controls")
        );
        let receiving = pair.ours.receive();
        pair.peer_sends(Message::Text("reply".into()));
        assert_eq!(
            receiving.wait().ok().bytes,
            b"reply",
            "{}",
            pair.label("reply")
        );
        pair.ours.abort();
        pair.done();
    }
}

#[test]
fn a_control_frame_is_at_most_125_bytes_and_whole() {
    refused("a ping of 126 bytes", 1002, |pair| {
        pair.peer_sends(framed(FIN | PING_FRAME, &[0; 126]));
    });
    refused("a pong of 126 bytes", 1002, |pair| {
        pair.peer_sends(framed(FIN | PONG_FRAME, &[0; 126]));
    });
    refused("a close frame of 126 bytes", 1002, |pair| {
        pair.peer_sends(framed(
            FIN | CLOSE_FRAME,
            &close_payload(1000, &[b'r'; 124]),
        ));
    });
    refused("a fragmented ping", 1002, |pair| {
        pair.peer_sends(framed(PING_FRAME, b"half"));
    });
    refused("a fragmented pong", 1002, |pair| {
        pair.peer_sends(framed(PONG_FRAME, b"half"));
    });
    refused("a fragmented close frame", 1002, |pair| {
        pair.peer_sends(framed(CLOSE_FRAME, &close_payload(1000, b"")));
    });
}

#[test]
fn reserved_bits_and_opcodes_nobody_defined_are_refused() {
    for bit in [0x40, 0x20, 0x10] {
        refused("a reserved bit on a text frame", 1002, |pair| {
            pair.peer_sends(framed(FIN | bit | TEXT_FRAME, b"x"));
        });
        refused("a reserved bit on a ping", 1002, |pair| {
            pair.peer_sends(framed(FIN | bit | PING_FRAME, b"x"));
        });
    }
    for opcode in [3, 4, 5, 6, 7, 11, 12, 13, 14, 15] {
        refused("an opcode nobody defined", 1002, |pair| {
            pair.peer_sends(framed(FIN | opcode, b"x"));
        });
    }
}

#[test]
fn fragments_come_in_order_or_not_at_all() {
    refused("a continuation of nothing", 1002, |pair| {
        pair.peer_sends(framed(FIN | CONTINUE, b"x"));
    });
    refused("a continuation of nothing, not final", 1002, |pair| {
        pair.peer_sends(framed(CONTINUE, b"x"));
    });
    refused_after(
        "a continuation after a fragmented message ended",
        1002,
        |pair| {
            let receiving = pair.ours.receive();
            pair.peer_sends(framed(BINARY_FRAME, b"wh"));
            pair.peer_sends(framed(FIN | CONTINUE, b"ole"));
            assert_eq!(receiving.wait().ok().bytes, b"whole");
        },
        |pair| pair.peer_sends(framed(FIN | CONTINUE, b"x")),
    );
    refused("a text frame inside a fragmented message", 1002, |pair| {
        pair.peer_sends(framed(TEXT_FRAME, b"begun"));
        pair.peer_sends(framed(FIN | TEXT_FRAME, b"another"));
    });
    refused("a binary frame inside a fragmented message", 1002, |pair| {
        pair.peer_sends(framed(BINARY_FRAME, b"begun"));
        pair.peer_sends(framed(FIN | PING_FRAME, b"fine"));
        pair.peer_sends(framed(BINARY_FRAME, b"another"));
    });
}

#[test]
fn text_is_utf8_also_across_fragments() {
    refused("text that is not UTF-8", 1007, |pair| {
        pair.peer_sends(framed(FIN | TEXT_FRAME, &[b'a', 0xff, b'b']));
    });
    refused("text cut short inside a character", 1007, |pair| {
        pair.peer_sends(framed(FIN | TEXT_FRAME, &"é".as_bytes()[..1]));
    });
    refused(
        "text whose fault only shows across two fragments",
        1007,
        |pair| {
            pair.peer_sends(framed(TEXT_FRAME, &[b'a', 0xc3]));
            pair.peer_sends(framed(FIN | CONTINUE, &[0x28, b'b']));
        },
    );
    refused("a surrogate in three fragments", 1007, |pair| {
        pair.peer_sends(framed(TEXT_FRAME, &[0xed]));
        pair.peer_sends(framed(CONTINUE, &[0xa0]));
        pair.peer_sends(framed(FIN | CONTINUE, &[0x80]));
    });
}

#[test]
fn a_frame_masked_the_wrong_way_is_refused() {
    refused("a data frame masked the wrong way", 1002, |pair| {
        let wrong = !pair.peer_masks();
        pair.peer_writes(&bytes_of(FIN | TEXT_FRAME, wrong, 0, 5, b"hello"));
    });
    refused("a ping masked the wrong way", 1002, |pair| {
        let wrong = !pair.peer_masks();
        pair.peer_writes(&bytes_of(FIN | PING_FRAME, wrong, 0, 0, b""));
    });
    refused("a close frame masked the wrong way", 1002, |pair| {
        let wrong = !pair.peer_masks();
        pair.peer_writes(&bytes_of(
            FIN | CLOSE_FRAME,
            wrong,
            0,
            2,
            &close_payload(1000, b""),
        ));
    });
}

#[test]
fn a_length_not_in_its_shortest_form_is_refused() {
    for (extra, length) in [(2, 0u64), (2, 125), (8, 125), (8, 126), (8, 65535)] {
        refused("a length not in its shortest form", 1002, |pair| {
            let masked = pair.peer_masks();
            let payload = vec![b'x'; length as usize];
            pair.peer_writes(&bytes_of(
                FIN | BINARY_FRAME,
                masked,
                extra,
                length,
                &payload,
            ));
        });
    }
    refused("a length with its highest bit set", 1002, |pair| {
        let masked = pair.peer_masks();
        pair.peer_writes(&bytes_of(FIN | BINARY_FRAME, masked, 8, 1 << 63, b""));
    });
    // The shortest forms at the same boundaries, as bytes, are taken.
    for role in ROLES {
        let mut pair = against(role, WebSocketConfig::roomy());
        for (extra, length) in [(0, 0u64), (0, 125), (2, 126), (2, 65535), (8, 65536)] {
            let receiving = pair.ours.receive();
            let masked = pair.peer_masks();
            let payload = vec![b'x'; length as usize];
            pair.peer_writes(&bytes_of(
                FIN | BINARY_FRAME,
                masked,
                extra,
                length,
                &payload,
            ));
            assert!(
                receiving.wait().ok().bytes == payload,
                "{}",
                pair.label("shortest")
            );
        }
        pair.ours.abort();
        pair.done();
    }
}

#[test]
fn a_close_frame_has_no_payload_or_a_code_for_the_wire_and_a_utf8_reason() {
    refused("a close frame with half a code", 1002, |pair| {
        pair.peer_sends(framed(FIN | CLOSE_FRAME, &[3]));
    });
    for code in [0, 1, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000, 65535] {
        refused("a close code that is not for the wire", 1002, |pair| {
            pair.peer_sends(framed(FIN | CLOSE_FRAME, &close_payload(code, b"")));
        });
    }
    refused("a close reason that is not UTF-8", 1007, |pair| {
        pair.peer_sends(framed(FIN | CLOSE_FRAME, &close_payload(1000, &[0xff])));
    });
    refused("a close reason cut inside a character", 1007, |pair| {
        pair.peer_sends(framed(
            FIN | CLOSE_FRAME,
            &close_payload(1000, &[b'a', 0xc3]),
        ));
    });

    // What a close frame may be, from the peer: answered with its code and the transport closed.
    let long = "é".repeat(61);
    let allowed: [(Vec<u8>, u16, &str); 9] = [
        (Vec::new(), 1005, ""),
        (close_payload(1000, b""), 1000, ""),
        (close_payload(1000, b"bye"), 1000, "bye"),
        (close_payload(1001, long.as_bytes()), 1001, &long),
        (close_payload(1003, b""), 1003, ""),
        (close_payload(1007, b""), 1007, ""),
        (close_payload(1013, b""), 1013, ""),
        (close_payload(3000, b""), 3000, ""),
        (close_payload(4999, b"own"), 4999, "own"),
    ];
    for role in ROLES {
        for (payload, code, reason) in &allowed {
            let mut pair = against(role, WebSocketConfig::roomy());
            let receiving = pair.ours.receive();
            pair.peer_sends(framed(FIN | CLOSE_FRAME, payload));
            let ended = receiving.wait().status(END);
            assert_eq!(
                (ended.code, ended.text().as_str()),
                (u32::from(*code), *reason),
                "{}",
                pair.label("the peer's close")
            );
            assert_eq!(
                pair.peer_hears_close(),
                (*code, String::new()),
                "{}",
                pair.label("our answer")
            );
            pair.peer_sees_the_end();
            pair.peer_leaves();
            pair.ours.close(1000, "").wait().ok();
            pair.done();
        }
    }
}

#[test]
fn the_close_handshake_runs_from_either_end() {
    for role in ROLES {
        // Ours begins: tungstenite reads the frame, answers it, and sees a clean end.
        let mut pair = against(role, WebSocketConfig::roomy());
        let closing = pair.ours.close(1001, "going");
        assert_eq!(pair.peer_hears_close(), (1001, "going".to_owned()));
        match pair.peer.read() {
            Err(tungstenite::Error::ConnectionClosed) => {}
            other => panic!("{}", pair.label(&format!("not a clean end: {other:?}"))),
        }
        pair.peer_leaves();
        closing.wait().ok();
        let ended = pair.ours.receive().wait().status(END);
        assert_eq!((ended.code, ended.text().as_str()), (1001, "going"));
        pair.done();

        // tungstenite begins.
        let mut pair = against(role, WebSocketConfig::roomy());
        let receiving = pair.ours.receive();
        pair.peer
            .close(Some(CloseFrame {
                code: CloseCode::Normal,
                reason: "bye".into(),
            }))
            .expect("the peer closes");
        let ended = receiving.wait().status(END);
        assert_eq!((ended.code, ended.text().as_str()), (1000, "bye"));
        assert_eq!(pair.peer_hears_close(), (1000, String::new()));
        match pair.peer.read() {
            Err(tungstenite::Error::ConnectionClosed) => {}
            other => panic!("{}", pair.label(&format!("not a clean end: {other:?}"))),
        }
        pair.peer_leaves();
        pair.ours.close(1000, "").wait().ok();
        pair.done();
    }
}

#[test]
fn a_frame_or_message_too_large_is_answered_with_1009() {
    let limited = [
        WebSocketConfig {
            max_frame_bytes: 1000,
            ..WebSocketConfig::roomy()
        },
        WebSocketConfig {
            max_message_bytes: 1000,
            ..WebSocketConfig::roomy()
        },
    ];
    for role in ROLES {
        for (which, limits) in limited.into_iter().enumerate() {
            let mut pair = against(role, limits);
            let receiving = pair.ours.receive();
            pair.peer_sends(Message::Binary(vec![1; 1000].into()));
            assert!(receiving.wait().ok().bytes == [1; 1000]);
            let receiving = pair.ours.receive();
            if which == 0 {
                pair.peer_sends(Message::Binary(vec![2; 1001].into()));
            } else {
                // Three frames within the frame limit that make a message past its own.
                pair.peer_sends(framed(BINARY_FRAME, &[2; 400]));
                pair.peer_sends(framed(CONTINUE, &[2; 400]));
                pair.peer_sends(framed(FIN | CONTINUE, &[2; 201]));
            }
            // What follows is dropped, and the peer's close frame still heard.
            pair.peer_sends(Message::Text("dropped".into()));
            let refused = receiving.wait().error(E_MESSAGE_TOO_LARGE);
            assert_eq!(refused.value, which as u64, "{}", pair.label("which limit"));
            assert_eq!(pair.peer_hears_close(), (1009, String::new()));
            match pair.peer.read() {
                Err(tungstenite::Error::ConnectionClosed) => {}
                other => panic!("{}", pair.label(&format!("not a clean end: {other:?}"))),
            }
            pair.peer_leaves();
            pair.ours.close(1000, "").wait().ok();
            pair.done();
        }
    }
}

/// Not on Windows, whose sockets take a write whole whatever its size: nothing stalls there.
#[cfg(not(windows))]
#[test]
fn a_peer_that_pings_without_reading_is_owed_one_pong() {
    for role in ROLES {
        let mut pair = against(role, WebSocketConfig::roomy());
        // 32 MiB do not fit into a loopback connection nobody reads: the write stalls.
        let big: Vec<u8> = (0..32usize << 20).map(|n| (n % 251) as u8).collect();
        let sending = pair.ours.send(BINARY, &big);
        assert!(sending.pending());
        let receiving = pair.ours.receive();
        for n in 0..=100 {
            pair.peer_sends(Message::Ping(format!("ping {n}").into()));
        }
        pair.peer_sends(Message::Text("every ping was read".into()));
        assert_eq!(receiving.wait().ok().bytes, b"every ping was read");
        assert!(sending.unanswered(), "{}", pair.label("still stalled"));
        let end = pair.ours.send(TEXT, b"end");
        // Now the peer reads everything.
        match pair.peer.read().expect("the peer reads") {
            Message::Binary(read) => assert!(read == big, "{}", pair.label("the message")),
            other => panic!("{other:?}"),
        }
        let mut pongs = Vec::new();
        loop {
            match pair.peer.read().expect("the peer reads") {
                Message::Pong(payload) => {
                    pongs.push(String::from_utf8_lossy(&payload).into_owned())
                }
                Message::Text(text) if text.as_str() == "end" => break,
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(
            pongs,
            ["ping 100"],
            "{}",
            pair.label("the pongs after the message")
        );
        sending.wait().ok();
        end.wait().ok();
        pair.ours.abort();
        pair.done();
    }
}
