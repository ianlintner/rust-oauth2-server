//! Minimal in-process RESP server for the Redis-cache integration regression.
//! Supports only SET / GET / DEL / PING / CLIENT / HELLO / SELECT, the
//! commands used by TracedRedis and the redis-rs connection handshake.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Default)]
pub struct Store {
    pub values: Arc<Mutex<HashMap<String, String>>>,
}

pub async fn start() -> (String, Store, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let store = Store::default();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let worker_store = store.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let (stream, _) = accepted.unwrap();
                    let s = worker_store.clone();
                    tokio::spawn(async move { serve(stream, s).await });
                }
            }
        }
    });
    (format!("redis://{addr}"), store, shutdown_tx)
}

/// Parse one RESP array from buffered bytes. Returns (args, consumed).
fn parse_command(buf: &[u8]) -> Option<(Vec<String>, usize)> {
    if buf.is_empty() || buf[0] != b'*' {
        return None;
    }
    let mut pos = 1;
    let line_end = find_crlf(buf, pos)?;
    let count: usize = std::str::from_utf8(&buf[pos..line_end])
        .ok()?
        .parse()
        .ok()?;
    pos = line_end + 2;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        if buf.get(pos) != Some(&b'$') {
            return None;
        }
        pos += 1;
        let len_end = find_crlf(buf, pos)?;
        let len: usize = std::str::from_utf8(&buf[pos..len_end]).ok()?.parse().ok()?;
        pos = len_end + 2;
        if buf.len() < pos + len + 2 {
            return None;
        }
        let arg = String::from_utf8_lossy(&buf[pos..pos + len]).to_string();
        args.push(arg);
        pos += len + 2;
    }
    Some((args, pos))
}

fn find_crlf(buf: &[u8], from: usize) -> Option<usize> {
    (from..buf.len().saturating_sub(1)).find(|&i| buf[i] == b'\r' && buf[i + 1] == b'\n')
}

async fn serve(mut stream: TcpStream, store: Store) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some((args, consumed)) = parse_command(&buf) {
            buf.drain(..consumed);
            let command = args[0].to_uppercase();
            let response = match command.as_str() {
                "PING" => "+PONG\r\n".to_string(),
                "CLIENT" | "SELECT" => "+OK\r\n".to_string(),
                "HELLO" => {
                    "%3\r\n$6\r\nserver\r\n$6\r\nredis\r\n$7\r\nversion\r\n$5\r\n7.0.0\r\n$5\r\nproto\r\n:2\r\n".to_string()
                }
                "SET" if args.len() >= 4 && args[2].eq_ignore_ascii_case("EX") => {
                    store
                        .values
                        .lock()
                        .unwrap()
                        .insert(args[1].clone(), args[3].clone());
                    "+OK\r\n".to_string()
                }
                "SET" if args.len() >= 3 => {
                    store
                        .values
                        .lock()
                        .unwrap()
                        .insert(args[1].clone(), args[2].clone());
                    "+OK\r\n".to_string()
                }
                "GET" => match store.values.lock().unwrap().get(&args[1]).cloned() {
                    Some(v) => format!("${}\r\n{}\r\n", v.len(), v),
                    None => "$-1\r\n".to_string(),
                },
                "DEL" => {
                    let mut map = store.values.lock().unwrap();
                    let mut removed = 0;
                    for key in &args[1..] {
                        if map.remove(key).is_some() {
                            removed += 1;
                        }
                    }
                    format!(":{removed}\r\n")
                }
                _ => "-ERR unsupported command\r\n".to_string(),
            };
            if stream.write_all(response.as_bytes()).await.is_err() {
                return;
            }
            continue;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}
