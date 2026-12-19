use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

#[actix_rt::main]
async fn main() -> io::Result<()> {
    if std::env::args_os().nth(1).as_deref() != Some("--healthcheck".as_ref()) {
        return oauth2_server::run().await;
    }
    let port = std::env::var("OAUTH2_SERVER_PORT").unwrap_or_default();
    let port = if port.is_empty() { "8080" } else { &port };
    let port = port.parse::<u16>().map_err(io::Error::other)?;
    let addr = ([127, 0, 0, 1], port).into();
    let timeout = Duration::from_secs(2);
    let mut socket = TcpStream::connect_timeout(&addr, timeout)?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    socket.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n")?;
    const OK: &[u8] = b"HTTP/1.1 200 OK\r\n";
    let mut status = [0; OK.len()];
    socket.read_exact(&mut status)?;
    const REDIRECT: &str = "HTTP 308: HTTPS enforcement requires OAUTH2_SERVER_TRUST_PROXY_HEADERS=true behind a trusted TLS proxy";
    match status.as_slice() {
        OK => Ok(()),
        s if s.starts_with(b"HTTP/1.1 308 ") => Err(io::Error::other(REDIRECT)),
        _ => Err(io::Error::other("unhealthy response")),
    }
}
