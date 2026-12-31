use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;

use serde_json::{Value, json};

use super::*;

const CONF: &str = "[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=

# Ana <b>
[Peer]
PublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=
AllowedIPs = 10.8.0.2/32
";
const ANA: &str = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=";

struct Running {
    dir: PathBuf,
    address: SocketAddr,
    key: String,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn start(name: &str) -> Running {
    let dir = std::env::temp_dir().join(format!("oxiwg-panel-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("wg0.conf"), CONF).unwrap();
    let conf_dir = dir.clone();
    let open = move || Admin::file_only(&conf_dir, None);
    let panel = Panel::bind(0, open, Some("10.8.0.2".parse().unwrap())).unwrap();
    let running = Running {
        dir,
        address: panel.address,
        key: panel.shared.key.clone(),
    };
    assert!(panel.url().ends_with(&format!("/#{}", running.key)));
    std::thread::spawn(|| panel.serve());
    running
}

impl Running {
    fn raw(&self, request: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(self.address).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        let status = answer.split(' ').nth(1).unwrap().parse().unwrap();
        (status, answer)
    }

    fn call(&self, method: &str, action: &str, body: &Value) -> (u16, Value) {
        let body = body.to_string();
        let (status, answer) = self.raw(&format!(
            "{method} /api/{action} HTTP/1.1\r\nHost: localhost:9000\r\nAuthorization: Bearer {}\r\n\
             Content-Length: {}\r\n\r\n{body}",
            self.key,
            body.len()
        ));
        let json = answer.split_once("\r\n\r\n").unwrap().1;
        (status, serde_json::from_str(json).unwrap())
    }

    fn ok(&self, action: &str, body: Value) -> Value {
        let (status, value) = self.call("POST", action, &body);
        assert_eq!(status, 200, "{action}: {value}");
        value
    }
}

#[test]
fn only_answers_to_the_key_and_the_local_name() {
    let p = start("auth");
    let get = |path: &str, host: &str, key: &str| {
        p.raw(&format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {key}\r\n\r\n"
        ))
    };
    assert_eq!(get("/api/state", "localhost:8765", &p.key).0, 200);
    assert_eq!(get("/api/state", "127.0.0.1", &p.key).0, 200);
    for key in ["", "x", &p.key[1..], &format!("{}a", p.key)] {
        assert_eq!(get("/api/state", "localhost", key).0, 401);
    }
    for host in [
        "evil.example",
        "localhost.evil.example",
        "evil.example:8765",
        "localhost:x",
    ] {
        assert_eq!(get("/api/state", host, &p.key).0, 403, "{host}");
        assert_eq!(get("/", host, &p.key).0, 403, "{host}");
    }
    assert_eq!(p.raw("GET /api/state HTTP/1.1\r\n\r\n").0, 403);
    // The page itself has nothing secret.
    let (status, page) = p.raw("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(status, 200);
    assert!(page.contains("Content-Security-Policy: default-src 'none'") && !page.contains(&p.key));
    assert_eq!(get("/../../etc/passwd", "localhost", &p.key).0, 404);
    // Reading must not change anything.
    assert_eq!(p.call("GET", "pause", &json!({ "device": ANA })).0, 404);
}

#[test]
fn refuses_odd_requests() {
    let p = start("odd");
    let long = "a".repeat(20_000);
    for (request, status) in [
        ("nonsense\r\n\r\n".to_owned(), 400),
        (format!("GET / HTTP/1.1\r\nX: {long}"), 413),
        (
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9999999\r\n\r\n".to_owned(),
            413,
        ),
        (
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: -1\r\n\r\n".to_owned(),
            400,
        ),
        (
            "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n".to_owned(),
            400,
        ),
        (
            "GET / HTTP/1.1\r\nHost: localhost\r\nHost: localhost\r\n\r\n".to_owned(),
            400,
        ),
    ] {
        assert_eq!(p.raw(&request).0, status, "{}", &request[..40.min(request.len())]);
    }
    assert_eq!(p.call("POST", "add", &json!([1])).0, 400);
    assert_eq!(p.call("POST", "nope", &json!({})).0, 404);
}

#[test]
fn does_the_same_as_the_commands() {
    let p = start("actions");
    let state = p.call("GET", "state", &json!({})).1["state"].clone();
    assert_eq!(state["devices"][0]["name"], "Ana <b>");
    assert_eq!(state["devices"][0]["thisSession"], true);
    assert_eq!(state["devices"][0]["presharedKey"], false);
    assert_eq!(state["settings"]["endpoint"], Value::Null);
    assert!(
        !state.to_string().contains("yAnz5TF"),
        "the server's key stays on the server"
    );

    // Not before knowing the server's address.
    assert_eq!(p.call("POST", "add", &json!({ "name": "celu" })).0, 400);
    p.ok(
        "settings",
        json!({ "settings": [["endpoint", "vpn.example.com"], ["dns", "none"], ["warn-unused", "off"], ["isolate", "people"]] }),
    );
    let (status, e) = p.call("POST", "settings", &json!({ "settings": [["mtu", "x"]] }));
    assert_eq!(status, 400, "{e}");

    p.ok("backup", json!({ "backup": "first" }));
    let added = p.ok("add", json!({ "name": "celu", "ip": "10.8.0.9" }));
    let client = &added["done"]["client"];
    let conf: oxiwg_config::TunnelConfig = client["conf"].as_str().unwrap().parse().unwrap();
    assert_eq!(conf.interface.addresses[0].to_string(), "10.8.0.9/32");
    assert!(conf.peers[0].preshared_key.is_some());
    assert!(client["qr"].as_str().unwrap().starts_with("<svg"));
    let key = added["state"]["devices"][1]["key"].as_str().unwrap().to_owned();

    let edit = json!({ "device": key, "name": "phone", "person": "Caro", "expires": "2999-12-31" });
    let edited = p.ok("edit", edit)["state"]["devices"][1].clone();
    assert_eq!(
        (&edited["name"], &edited["person"]),
        (&json!("phone"), &json!("Caro"))
    );
    assert_eq!(
        (&edited["expires"], &edited["expired"]),
        (&json!("2999-12-31"), &json!(false))
    );
    let paused = p.ok("pause-person", json!({ "person": "caro" }));
    assert_eq!(paused["state"]["devices"][1]["status"], "paused");
    p.ok("resume-person", json!({ "person": "caro" }));
    let paused = p.ok("pause", json!({ "device": key }));
    assert_eq!(paused["state"]["devices"][1]["status"], "paused");
    p.ok("resume", json!({ "device": key }));
    let rotated = p.ok("rotate", json!({ "device": key }));
    assert_ne!(rotated["state"]["devices"][1]["key"], key.as_str());
    let device = rotated["state"]["devices"][1]["key"].clone();
    let kept = p.ok("rotate", json!({ "device": device, "keep_old": true }));
    assert!(kept["done"]["client"]["conf"].is_string());
    assert_eq!(kept["state"]["devices"][1]["key"], device);
    assert!(kept["state"]["devices"][1]["newKeys"].is_string());
    let kept = p.ok("cancel-rotation", json!({ "device": device }));
    assert_eq!(kept["state"]["devices"][1]["newKeys"], Value::Null);
    p.ok("remove", json!({ "device": ANA }));
    let undone = p.ok("undo", json!({}));
    assert_eq!(undone["state"]["devices"].as_array().unwrap().len(), 2);

    // Edited by hand: asks first.
    let file = p.dir.join("wg0.conf");
    fs::write(&file, fs::read_to_string(&file).unwrap() + "# note\n").unwrap();
    assert_eq!(p.call("POST", "undo", &json!({})).0, 409);
    p.ok("undo", json!({ "force": true }));

    p.ok("restore", json!({ "backup": "first" }));
    assert_eq!(fs::read_to_string(&file).unwrap(), CONF);
    let state = p.ok("delete-backup", json!({ "backup": "first" }))["state"].clone();
    assert!(
        state["backups"]
            .as_array()
            .unwrap()
            .iter()
            .all(|b| b["id"] != "first")
    );
}
