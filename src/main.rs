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
    let addr = format!("127.0.0.1:{port}")
        .parse()
        .map_err(io::Error::other)?;
    let timeout = Duration::from_secs(2);
    let mut socket = TcpStream::connect_timeout(&addr, timeout)?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    // Match a TLS-terminating proxy on loopback; ignored unless proxy headers are trusted.
    socket.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n")?;
    const OK: &[u8] = b"HTTP/1.1 200 OK\r\n";
    let mut status = [0; OK.len()];
    socket.read_exact(&mut status)?;
    if status != OK {
        return Err(io::Error::other("unhealthy response"));
    }
    Ok(())
}
