//! Lightweight built-in HTTP server to host the Digital Vault simulation frontend.
//! Zero external runtime dependencies: uses Rust standard library `std::net::TcpListener`.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::thread;

const EMBEDDED_HTML: &str = include_str!("../../../frontend/index.html");
const EMBEDDED_CSS: &str = include_str!("../../../frontend/styles.css");
const EMBEDDED_JS: &str = include_str!("../../../frontend/app.js");

pub fn run_server(host: &str, port: u16) -> anyhow::Result<()> {
    let addr = format!("{}:{}", host, port);
    let listener = TcpListener::bind(&addr)?;
    println!("============================================================");
    println!("  DIGITAL VAULT // DEAD MAN'S SWITCH SIMULATOR RUNNING");
    println!("  URL: http://{}:{}", host, port);
    println!("  Open http://localhost:{} in your browser to interact", port);
    println!("============================================================");

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                thread::spawn(move || {
                    if let Err(e) = handle_client(stream) {
                        eprintln!("Error handling connection: {e}");
                    }
                });
            }
            Err(e) => eprintln!("Connection failed: {e}"),
        }
    }

    Ok(())
}

fn handle_client(mut stream: TcpStream) -> anyhow::Result<()> {
    let mut buffer = [0u8; 4096];
    let bytes_read = stream.read(&mut buffer)?;
    if bytes_read == 0 {
        return Ok(());
    }

    let request = String::from_utf8_lossy(&buffer[..bytes_read]);
    let mut lines = request.lines();
    let request_line = lines.next().unwrap_or("");
    let parts: Vec<&str> = request_line.split_whitespace().collect();

    if parts.len() < 2 {
        send_response(&mut stream, 400, "text/plain", b"Bad Request")?;
        return Ok(());
    }

    let method = parts[0];
    let mut path = parts[1];

    if let Some(pos) = path.find('?') {
        path = &path[..pos];
    }

    if method != "GET" && method != "OPTIONS" {
        send_response(&mut stream, 405, "text/plain", b"Method Not Allowed")?;
        return Ok(());
    }

    if method == "OPTIONS" {
        send_response(&mut stream, 204, "text/plain", b"")?;
        return Ok(());
    }

    match path {
        "/" | "/index.html" => {
            let content = load_file("frontend/index.html", EMBEDDED_HTML);
            send_response(&mut stream, 200, "text/html; charset=utf-8", content.as_bytes())?;
        }
        "/styles.css" => {
            let content = load_file("frontend/styles.css", EMBEDDED_CSS);
            send_response(&mut stream, 200, "text/css; charset=utf-8", content.as_bytes())?;
        }
        "/app.js" => {
            let content = load_file("frontend/app.js", EMBEDDED_JS);
            send_response(&mut stream, 200, "application/javascript; charset=utf-8", content.as_bytes())?;
        }
        "/api/health" => {
            let json = r#"{"status":"healthy","simulator":"digital_vault","warnings":2}"#;
            send_response(&mut stream, 200, "application/json", json.as_bytes())?;
        }
        _ => {
            send_response(&mut stream, 404, "text/plain", b"Not Found")?;
        }
    }

    Ok(())
}

fn load_file(relative_path: &str, embedded_fallback: &str) -> String {
    if Path::new(relative_path).exists() {
        fs::read_to_string(relative_path).unwrap_or_else(|_| embedded_fallback.to_string())
    } else {
        embedded_fallback.to_string()
    }
}

fn send_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> anyhow::Result<()> {
    let status_text = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Status",
    };

    let headers = format!(
        "HTTP/1.1 {status} {status_text}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );

    stream.write_all(headers.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    Ok(())
}
