//! The testees of the Autobahn test suite: an echo client for its fuzzing server and an echo
//! server for its fuzzing client, both through the C ABI. Not part of a test run: `autobahn.sh`
//! starts them beside `wstest`.

mod common;

use std::time::Duration;

use common::*;

const PATIENCE: Duration = Duration::from_secs(300);

fn answered(op: Op) -> Option<Got> {
    op.wait_for(PATIENCE)
}

/// Echoes every message until receiving ends, then sees the close through.
fn echo(socket: Socket) {
    while let Some(got) = answered(socket.receive()).filter(|got| got.status == OK) {
        let sent = answered(socket.send(got.code, &got.bytes));
        if sent.is_none_or(|sent| sent.status != OK) {
            break;
        }
    }
    answered(socket.close(1000, ""));
    socket.free();
}

fn setting(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

#[test]
#[ignore = "a testee for wstest -m fuzzingserver, started by autobahn.sh"]
fn autobahn_client() {
    let base = setting("WN_AUTOBAHN_URL", "ws://127.0.0.1:9001");
    let agent = "wuhu_net";
    let counting = Dialing::new(&format!("{base}/getCaseCount"), &[]).connect();
    counting.opened().wait().ok();
    let count: usize = String::from_utf8(counting.message().1)
        .expect("a number")
        .parse()
        .expect("a number");
    answered(counting.close(1000, ""));
    counting.free();
    println!("{count} cases");
    for case in 1..=count {
        let url = format!("{base}/runCase?case={case}&agent={agent}");
        let socket = Dialing::new(&url, &[]).connect();
        match answered(socket.opened()) {
            Some(opened) if opened.status == OK => echo(socket),
            _ => socket.free(),
        }
    }
    let reporting = Dialing::new(&format!("{base}/updateReports?agent={agent}"), &[]).connect();
    reporting.opened().wait().ok();
    answered(reporting.receive());
    answered(reporting.close(1000, ""));
    reporting.free();
}

#[test]
#[ignore = "a testee for wstest -m fuzzingclient, started by autobahn.sh"]
fn autobahn_server() {
    let port = setting("WN_AUTOBAHN_PORT", "9002").parse().expect("a port");
    let stop = setting("WN_AUTOBAHN_STOP", "/nonexistent");
    let server = serve(ServerConfig {
        port,
        ..ServerConfig::local()
    });
    println!("listening on {}", server.address);
    while !std::fs::exists(&stop).unwrap_or(false) {
        if server.no_request() {
            std::thread::sleep(Duration::from_millis(1));
            continue;
        }
        let request = server.request();
        let upgraded = request.try_upgrade(&[], WebSocketConfig::roomy());
        if upgraded.status == OK {
            let socket = Socket(upgraded.handle);
            std::thread::spawn(move || {
                if answered(socket.opened()).is_some_and(|opened| opened.status == OK) {
                    echo(socket)
                } else {
                    socket.free()
                }
            });
        } else {
            request.respond(400, &[], b"");
        }
        request.free();
    }
    server.free();
}
