use airlock::ir::WireKind;
use airlock::provider::{HttpTransport, ReqwestTransport, StreamRequest};
use airlock::tools::McpClientDyn;
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::time::Duration;

#[test]
fn provider_and_mcp_reject_plaintext_remote_and_embedded_credentials() {
    let transport = ReqwestTransport::default();
    let auth = ("authorization".to_owned(), "fixture".to_owned());
    for url in [
        "http://example.invalid/model",
        "http://localhost.example.invalid/fixture",
        "http://127.0.0.1@example.invalid/v1",
        "https://user:fixture@localhost/v1",
        "https://example.invalid/v1#fixture",
        "ftp://localhost/fixture",
        "file:///fixture",
    ] {
        let err = transport
            .post_json_with_timeout(
                url,
                &json!({}),
                std::slice::from_ref(&auth),
                Duration::from_secs(1),
            )
            .unwrap_err();
        let mcp = airlock::mcp::HttpClient::new("test", url, Some(auth.clone()));
        for error in [err, mcp.list_tools().err().unwrap()] {
            assert_eq!(error.code, "endpoint");
            assert!(!error.retryable);
            assert!(!error.message.contains("fixture"));
        }
    }
}

#[test]
fn authenticated_posts_never_follow_redirects() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    target.set_nonblocking(true).unwrap();
    let redirect = target.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = server.accept().unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut size = 0;
            for line in reader.by_ref().lines() {
                let line = line.unwrap().to_lowercase();
                if line.is_empty() {
                    break;
                }
                if let Some(n) = line.strip_prefix("content-length: ") {
                    size = n.parse().unwrap();
                }
            }
            reader.read_exact(&mut vec![0; size]).unwrap();
            write!(stream, "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{redirect}/other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        }
    });
    let client = ReqwestTransport::default();
    let headers = [("x-api-key".into(), "fixture".into())];
    let body = json!({"prompt":"private"});
    let timeout = Duration::from_secs(3);
    let err = client
        .post_json_with_timeout(&url, &body, &headers, timeout)
        .unwrap_err();
    assert_eq!(err.code, "provider_redirect");
    let err = client
        .post_stream(StreamRequest {
            url: &url,
            kind: WireKind::Anthropic,
            body: &body,
            headers: &headers,
            timeout,
            on_text: &|_| {},
        })
        .unwrap_err();
    assert_eq!(err.code, "provider_redirect");
    let mcp = airlock::mcp::HttpClient::new("test", &url, Some(headers[0].clone()));
    assert!(mcp
        .list_tools()
        .err()
        .unwrap()
        .message
        .contains("redirects"));
    worker.join().unwrap();
    assert_eq!(
        target.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

fn receive_prompt(server: TcpListener) -> std::net::TcpStream {
    let (mut socket, _) = server.accept().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    let mut reader = BufReader::new(&mut socket);
    let mut size = None;
    for line in reader.by_ref().lines() {
        let line = line.unwrap().to_ascii_lowercase();
        if line.is_empty() {
            break;
        }
        if let Some(n) = line.strip_prefix("content-length: ") {
            size = Some(n.parse::<usize>().unwrap());
        }
    }
    reader.read_exact(&mut vec![0; size.unwrap()]).unwrap();
    socket
}

fn assert_disconnected(mut socket: std::net::TcpStream) {
    let closed = socket.read(&mut [0u8; 1]);
    assert!(
        matches!(closed, Ok(0))
            || matches!(closed,Err(ref e) if matches!(e.kind(),std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted)),
        "provider connection remained open: {closed:?}"
    );
}

#[test]
fn cancellation_before_headers_stops_the_chain_without_fallback() {
    use airlock::{
        provider::{capabilities_for, CompleteOpts, Endpoint, ProviderChain},
        CancellationToken,
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let first = listener.local_addr().unwrap();
    let fallback = TcpListener::bind("127.0.0.1:0").unwrap();
    fallback.set_nonblocking(true).unwrap();
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let worker = std::thread::spawn(move || {
        let socket = receive_prompt(listener);
        stop.cancel();
        assert_disconnected(socket);
    });
    let endpoints = [first, fallback.local_addr().unwrap()].map(|addr| Endpoint {
        provider: "openai".into(),
        kind: WireKind::OpenAiCompat,
        base: format!("http://{addr}"),
        model: "fixture".into(),
        fast_model: None,
        api_key: "fixture".into(),
        caps: capabilities_for("openai", "fixture"),
    });
    let chain = ProviderChain::new(endpoints.into());
    let options = CompleteOpts {
        cancel,
        deadline: Some(std::time::Instant::now() + Duration::from_secs(10)),
        ..Default::default()
    };
    let err = chain
        .complete(&[airlock::ir::Msg::user("fixture")], &[], options)
        .unwrap_err();
    assert_eq!(err.code, "cancelled");
    assert!(!chain.is_cooling(0));
    assert_eq!(
        fallback.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    worker.join().unwrap();
}

#[test]
fn cancellation_interrupts_a_partial_stream_without_waiting_for_another_event() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/stream", server.local_addr().unwrap());
    let cancel = airlock::CancellationToken::new();
    let stop = cancel.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let mut socket = receive_prompt(server);
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"starting\"}}]}\n\n").unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(3)).unwrap(), "starting");
        stop.cancel();
        assert_disconnected(socket);
    });
    let transport = ReqwestTransport::default();
    let err = transport
        .post_turn(
            &url,
            &json!({}),
            &[],
            Duration::from_secs(10),
            Some((WireKind::OpenAiCompat, &|part| {
                tx.send(part.to_owned()).unwrap()
            })),
            &cancel,
        )
        .unwrap_err();
    assert_eq!(err.code, "cancelled");
    assert!(!err.retryable);
    worker.join().unwrap();
}
