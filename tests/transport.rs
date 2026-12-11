use airlock::ir::WireKind;
use airlock::provider::{HttpTransport, ReqwestTransport, StreamRequest};
use airlock::tools::McpClientDyn;
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::time::Duration;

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
