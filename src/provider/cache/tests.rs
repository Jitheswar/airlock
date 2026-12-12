use super::*;
use crate::ir::{compile, CompileOpts, ProviderCapabilities};
use crate::provider::{CompleteOpts, ReqwestTransport};
use crate::TResult;
use std::time::Instant;

fn endpoint() -> Endpoint {
    Endpoint {
        provider: "anthropic".into(),
        base: super::super::ANTHROPIC_BASE.into(),
        kind: WireKind::Anthropic,
        model: "claude-sonnet-5-5".into(),
        fast_model: None,
        api_key: "cache-fixture-key".into(),
        caps: ProviderCapabilities::claude_frontier(),
    }
}

#[derive(Default)]
struct Mock {
    requests: Mutex<Vec<Value>>,
    miss: bool,
}

impl HttpTransport for Mock {
    fn post_json(
        &self,
        url: &str,
        body: &Value,
        _: &[(String, String)],
    ) -> TResult<(u16, Value, String)> {
        assert_eq!(url, endpoint().url());
        self.requests.lock().unwrap().push(body.clone());
        let response = if body["max_tokens"] == 0 {
            let read = if self.miss { 0 } else { MIN_TOKENS };
            json!({"content":[], "usage":{"input_tokens":8,"output_tokens":0,
                "cache_read_input_tokens":read, "cache_creation_input_tokens":MIN_TOKENS - read}})
        } else {
            json!({"content":[{"type":"text","text":"done"}],"usage":{"input_tokens":8,"output_tokens":1,
                "cache_read_input_tokens":20000,"cache_creation_input_tokens":12000}})
        };
        Ok((200, response, String::new()))
    }
}

fn cache(mode: &str) -> Arc<IdleCache> {
    IdleCache::new(mode, &Default::default(), Default::default()).unwrap()
}

fn foreground(cache: &Arc<IdleCache>, mock: &Arc<Mock>) {
    let chain = ProviderChain::with_transport(vec![endpoint()], mock.clone())
        .with_idle_cache(Some(cache.clone()));
    chain
        .complete_observed(
            &[Msg::system("test"), Msg::user("prompt")],
            &[],
            CompleteOpts::default(),
            Some(&|_| {}),
            MIN_TOKENS as usize,
        )
        .unwrap();
}

fn sent(cache: &IdleCache) -> SystemTime {
    match &*cache.state.lock().unwrap() {
        State::Ready(request) => request.sent,
        _ => panic!("missing idle request"),
    }
}

fn settle(cache: &IdleCache) {
    let start = Instant::now();
    while matches!(*cache.state.lock().unwrap(), State::Sending) {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "stalled idle refresh"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn two_zero_output_refreshes_preserve_the_session_and_prefix() {
    use crate::{kv::SessionStore, session::Runner, tools::Broker};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_owned();
    let store = SessionStore::create(&root).unwrap();
    let mock = Arc::new(Mock::default());
    let cache = IdleCache::new("on", &Default::default(), store.steering()).unwrap();
    let chain = ProviderChain::with_transport(vec![endpoint()], mock.clone())
        .with_idle_cache(Some(cache.clone()));
    let runner = Runner {
        broker: Broker::new(root.clone(), Arc::new(|_| false)),
        root,
        chain,
        store: store.clone(),
        steering: store.steering(),
        max_turns: 1,
        deadline_ms: 0,
        limits: Default::default(),
        ablation: Default::default(),
        routing: Default::default(),
        boundary: Default::default(),
        policy: Default::default(),
    };
    assert_eq!(
        runner.run_prompt(&"example ".repeat(14_000)).unwrap(),
        "done"
    );
    drop(runner);
    fn snapshot(dir: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files.extend(snapshot(&path));
            } else {
                files.push((path.clone(), std::fs::read(path).unwrap()));
            }
        }
        files.sort();
        files
    }
    let dir = store.dir().parent().unwrap();
    let before = snapshot(dir);
    let start = sent(&cache);
    assert!(cache.poll_at(start + INTERVAL - Duration::from_secs(1)));
    assert_eq!(mock.requests.lock().unwrap().len(), 1);
    for n in 1..=2 {
        assert!(cache.poll_at(start + INTERVAL * n));
        settle(&cache);
    }
    assert!(!cache.poll_at(start + INTERVAL * 3));
    assert_eq!(before, snapshot(dir));
    let requests = mock.requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    let mut expected = requests[0].clone();
    assert_eq!(
        expected["messages"][0]["content"][0]["cache_control"],
        json!({"type":"ephemeral"})
    );
    assert!(expected["max_tokens"].as_u64().unwrap() > 0);
    expected["max_tokens"] = 0.into();
    assert_eq!(requests[1], expected);
    assert_eq!(requests[2], expected);
}

#[test]
fn only_explicit_large_direct_anthropic_requests_are_eligible() {
    for mode in ["off", "", "yes", "true", "1"] {
        assert!(IdleCache::new(mode, &Default::default(), Default::default()).is_none());
    }
    let cache = cache("on");
    let messages = [Msg::system("test"), Msg::user("prompt")];
    let original = compile(WireKind::Anthropic, &messages, &CompileOpts::default());
    let large = MIN_TOKENS as usize;
    let mut unchanged = original.clone();
    let skip = |chain: &ProviderChain, body: &mut Value, size| {
        assert!(cache.prepare(chain, body, size).is_none());
        assert_eq!(*body, original);
    };
    let mut chain = ProviderChain::new(vec![endpoint()]);
    skip(&chain, &mut unchanged, large - 1);
    chain.endpoints.push(endpoint());
    skip(&chain, &mut unchanged, large);
    for ep in [
        Endpoint {
            provider: "openai".into(),
            ..endpoint()
        },
        Endpoint {
            kind: WireKind::Gemini,
            ..endpoint()
        },
        Endpoint {
            model: "unknown".into(),
            ..endpoint()
        },
        Endpoint {
            base: "https://api.anthropic.com.invalid/v1".into(),
            ..endpoint()
        },
        Endpoint {
            base: "http://127.0.0.1/v1".into(),
            ..endpoint()
        },
    ] {
        skip(&ProviderChain::new(vec![ep]), &mut unchanged, large);
    }
    for &vendor in crate::bridge::VENDORS {
        skip(
            &ProviderChain::subscription(crate::bridge::Subscription::new(vendor, None)),
            &mut unchanged,
            large,
        );
    }
    assert!(matches!(*cache.state.lock().unwrap(), State::Empty));
}

#[test]
fn one_hour_ttl_marks_the_entire_prefix_and_makes_no_pings() {
    let mock = Arc::new(Mock::default());
    let cache = cache("1h");
    foreground(&cache, &mock);
    assert!(!cache.poll());
    let requests = mock.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let body = &requests[0];
    assert_eq!(
        body["messages"][0]["content"][0]["cache_control"]["ttl"],
        "1h"
    );
    assert!(body["system"]
        .as_array()
        .unwrap()
        .iter()
        .all(|block| block["cache_control"]["ttl"] == "1h"));
}

#[test]
fn no_refresh_on_unconfirmed_cache_tool_call_or_incompatible_generation() {
    let cache = cache("on");
    let chain = ProviderChain::with_transport(vec![endpoint()], Arc::new(Mock::default()));
    let answer = Msg::assistant_text("ok");
    let tool = crate::ir::parse_response(
        WireKind::Anthropic,
        &json!({
            "content":[{"type":"tool_use","id":"id","name":"exec","input":{"code":"text(1)"}}]
        }),
    )
    .unwrap();
    let full = json!({"usage":{"input_tokens":8,"cache_read_input_tokens":MIN_TOKENS}});
    for (body, usage, msg) in [
        (
            json!({}),
            json!({"usage":{"input_tokens":8,"cache_read_input_tokens":MIN_TOKENS-1}}),
            &answer,
        ),
        (
            json!({}),
            json!({"usage":{"input_tokens":MIN_TOKENS,"cache_read_input_tokens":MIN_TOKENS}}),
            &answer,
        ),
        (json!({}), Value::Null, &answer),
        (json!({}), full.clone(), &tool),
        (json!({"stream":true}), full.clone(), &answer),
        (
            json!({"thinking":{"type":"enabled"}}),
            full.clone(),
            &answer,
        ),
        (json!({"tool_choice":{"type":"any"}}), full.clone(), &answer),
        (json!({"output_config":{"format":{}}}), full, &answer),
    ] {
        cache.remember(SystemTime::now(), &chain, body, &usage, msg);
        assert!(!cache.poll());
    }
}

#[test]
fn skip_stale_prefixes_and_stop_after_a_miss() {
    for elapsed in [MAX_AGE, Duration::from_secs(3600), INTERVAL] {
        let cache = cache("on");
        let mock = Arc::new(Mock {
            miss: true,
            ..Default::default()
        });
        foreground(&cache, &mock);
        let start = sent(&cache);
        assert_eq!(cache.poll_at(start + elapsed), elapsed == INTERVAL);
        settle(&cache);
        assert!(!cache.poll_at(start + INTERVAL * 2));
        assert!(matches!(*cache.state.lock().unwrap(), State::Empty));
        assert_eq!(
            mock.requests.lock().unwrap().len(),
            1 + usize::from(elapsed == INTERVAL)
        );
    }
    let cache = cache("on");
    let mock = Arc::new(Mock::default());
    foreground(&cache, &mock);
    cache.cancel();
    assert!(matches!(*cache.state.lock().unwrap(), State::Empty));
}

#[test]
fn omitted_cache_creation_field_still_counts_as_a_pure_hit() {
    struct PureHit(Mutex<usize>);
    impl HttpTransport for PureHit {
        fn post_json(&self, _: &str, body: &Value, _: &[(String, String)]) -> TResult<(u16, Value, String)> {
            *self.0.lock().unwrap() += 1;
            let reply = if body["max_tokens"] == 0 {
                json!({"content":[],"usage":{"input_tokens":8,"output_tokens":0,"cache_read_input_tokens":MIN_TOKENS}})
            } else {
                json!({"content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":8,"output_tokens":1,"cache_read_input_tokens":MIN_TOKENS}})
            };
            Ok((200, reply, String::new()))
        }
    }
    let transport = Arc::new(PureHit(Mutex::new(0)));
    let cache = cache("on");
    let chain = ProviderChain::with_transport(vec![endpoint()], transport.clone())
        .with_idle_cache(Some(cache.clone()));
    chain
        .complete_observed(
            &[Msg::system("test"), Msg::user("prompt")],
            &[],
            CompleteOpts::default(),
            None,
            MIN_TOKENS as usize,
        )
        .unwrap();
    let start = sent(&cache);
    for n in 1..=2 {
        assert!(cache.poll_at(start + INTERVAL * n));
        settle(&cache);
    }
    assert!(!cache.poll_at(start + INTERVAL * 3));
    assert_eq!(*transport.0.lock().unwrap(), 3);
}

#[test]
fn external_steering_prevents_send_and_is_never_drained() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("inbox");
    let inbox = SteeringQueue::file_backed(path.clone());
    assert!(!inbox.has_pending());
    assert!(!path.exists());
    let cache = IdleCache::new("on", &Default::default(), inbox.clone()).unwrap();
    let mock = Arc::new(Mock::default());
    foreground(&cache, &mock);
    let due = sent(&cache) + INTERVAL;
    SteeringQueue::file_backed(path)
        .submit_text("new instruction")
        .unwrap();
    assert!(!cache.poll_at(due));
    assert_eq!(inbox.pending().unwrap(), 1);
    assert_eq!(mock.requests.lock().unwrap().len(), 1);
}

#[test]
fn activity_interrupts_an_inflight_refresh_without_cancelling_the_turn() {
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;
    for activity in ["typing", "steering", "exit"] {
        let parent = CancellationToken::new();
        let steering = SteeringQueue::in_memory();
        let cache = IdleCache::new("on", &parent, steering.clone()).unwrap();
        let mock = Arc::new(Mock::default());
        foreground(&cache, &mock);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        // Route only this unit test's eligible request to a stalled local
        // server. No environment switch can relax the endpoint check.
        if let State::Ready(request) = &mut *cache.state.lock().unwrap() {
            request.endpoint.base = format!("http://{}", listener.local_addr().unwrap());
            request.transport = Arc::new(ReqwestTransport::default());
        }
        let due = sent(&cache) + INTERVAL;
        assert!(cache.poll_at(due));
        let start = Instant::now();
        let mut socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && start.elapsed() < Duration::from_secs(5) =>
                {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(e) => panic!("missing loopback request: {e}"),
            }
        };
        socket.set_nonblocking(false).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut input = BufReader::new(&mut socket);
        let mut size = None;
        for line in input.by_ref().lines() {
            let line = line.unwrap().to_ascii_lowercase();
            if line.is_empty() {
                break;
            }
            if let Some(n) = line.strip_prefix("content-length: ") {
                size = Some(n.parse::<usize>().unwrap());
            }
        }
        let mut data = vec![0; size.unwrap()];
        input.read_exact(&mut data).unwrap();
        let body: Value = serde_json::from_slice(&data).unwrap();
        assert_eq!(body["max_tokens"], 0);
        assert!(body.get("stream").is_none());
        assert!(cache.poll_at(due + Duration::from_secs(1)));
        match activity {
            "typing" => cache.cancel(),
            "steering" => steering.submit_text("pause").unwrap(),
            _ => parent.cancel(),
        }
        assert!(!cache.poll_at(due + Duration::from_secs(2)));
        let closed = input.read(&mut [0u8]);
        assert!(
            matches!(closed, Ok(0))
                || matches!(closed,Err(ref e) if matches!(e.kind(),
            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted)),
            "request remained open after {activity}: {closed:?}"
        );
        settle(&cache);
        assert_eq!(parent.is_cancelled(), activity == "exit");
        assert_eq!(mock.requests.lock().unwrap().len(), 1);
        assert!(!cache.poll_at(due + INTERVAL));
    }
}
