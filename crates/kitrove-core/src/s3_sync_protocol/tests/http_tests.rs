//! Loopback qualification with a runtime-generated disposable synthetic TLS
//! key. The local listener implements the same memory protocol fixture. It never
//! listens or resolves beyond loopback and no provider credentials are loaded.
use super::*;
use crate::{
    SyncBackendApply,
    s3_sync_protocol::http_transport::{HttpTransport, SessionCredentials, TransportPolicy},
};
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use url::Url;
use zeroize::Zeroizing;

const HOST: &str = "example-bucket.s3.us-east-1.amazonaws.com";
const OWNER: &str = "123456789012";
const FAKE_TOKEN: &str = "synthetic-control/session+token=fixture";

type Certificate = rustls::pki_types::CertificateDer<'static>;

#[derive(Clone, Copy)]
enum GetFault {
    MissingChecksum,
    WrongChecksum,
    DuplicateEtag,
    Generic404,
    WrongResource,
    Redirect,
    TrickleBody,
    Truncated,
}
#[derive(Default)]
struct WireState {
    transport: MemoryTransport,
    next_get: Option<GetFault>,
    connections: usize,
    requests: usize,
    trickle_closed: bool,
    checksum_mode_requests: usize,
    denied_unexpected: usize,
}

struct Loopback {
    address: SocketAddr,
    certificate: Certificate,
    shared: Arc<Mutex<WireState>>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl Loopback {
    fn new() -> Self {
        Self::with_certificate_host(HOST)
    }

    fn with_certificate_host(certificate_host: &str) -> Self {
        let (certificate, key) = synthetic_tls_for_host(certificate_host);
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key.into())
            .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let shared = Arc::new(Mutex::new(WireState::default()));
        let state = Arc::clone(&shared);
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let join = thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((socket, remote)) => {
                        assert!(remote.ip().is_loopback());
                        state.lock().unwrap().connections += 1;
                        socket.set_nonblocking(false).unwrap();
                        socket
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        socket
                            .set_write_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        let connection =
                            rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
                        let mut stream = rustls::StreamOwned::new(connection, socket);
                        if let Some(request) = read_request(&mut stream) {
                            let (reply, trickle) = {
                                let mut state = state.lock().unwrap();
                                let trickle = matches!(state.next_get, Some(GetFault::TrickleBody))
                                    && request.method == "GET"
                                    && request.target.starts_with("/team/");
                                (respond(&mut state, request), trickle)
                            };
                            if let Some(reply) = reply {
                                if trickle {
                                    let header_end = reply
                                        .windows(4)
                                        .position(|bytes| bytes == b"\r\n\r\n")
                                        .unwrap()
                                        + 4;
                                    let mut closed = stream
                                        .write_all(&reply[..header_end])
                                        .and_then(|()| stream.flush())
                                        .is_err();
                                    for byte in &reply[header_end..] {
                                        if closed || stopping.load(Ordering::Relaxed) {
                                            break;
                                        }
                                        thread::sleep(Duration::from_millis(80));
                                        closed = stream
                                            .write_all(&[*byte])
                                            .and_then(|()| stream.flush())
                                            .is_err();
                                    }
                                    state.lock().unwrap().trickle_closed = closed;
                                } else {
                                    let _ = stream.write_all(&reply).and_then(|()| stream.flush());
                                }
                            }
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2))
                    }
                    Err(_) => panic!("owned fixture listener failed"),
                }
            }
        });
        Self {
            address,
            certificate,
            shared,
            stop,
            join: Some(join),
        }
    }

    fn backend(&self, policy: TransportPolicy) -> ProtocolBackend<HttpTransport> {
        self.backend_with_root(policy, self.certificate.clone())
    }

    fn backend_with_root(
        &self,
        policy: TransportPolicy,
        trust_root: Certificate,
    ) -> ProtocolBackend<HttpTransport> {
        let address = self.address;
        self.resolving(policy, trust_root, move |host| {
            assert_eq!(host, HOST);
            Box::pin(async move { Ok(address) })
        })
    }

    fn resolving(
        &self,
        policy: TransportPolicy,
        trust_root: Certificate,
        resolve: impl Fn(&str) -> futures::future::LocalBoxFuture<'static, std::io::Result<SocketAddr>>
        + 'static,
    ) -> ProtocolBackend<HttpTransport> {
        let namespace = ns();
        let credentials = || {
            SessionCredentials::from_explicit_source(|name| {
                let value = match name {
                    "KITROVE_S3_ACCESS_KEY_ID" => "synthetic-control-access",
                    "KITROVE_S3_SECRET_ACCESS_KEY" => "synthetic-control-secret",
                    "KITROVE_S3_SESSION_TOKEN" => FAKE_TOKEN,
                    "KITROVE_S3_SESSION_EXPIRES_AT" => "2026-01-01T01:00:00Z",
                    _ => return None,
                };
                Some(Zeroizing::new(value.to_owned()))
            })
        };
        let transport = HttpTransport::new_loopback(
            &namespace,
            credentials,
            policy,
            Box::new(resolve),
            trust_root,
            || "2026-01-01T00:00:00Z".parse::<Timestamp>().unwrap(),
        )
        .unwrap();
        ProtocolBackend::new(namespace, transport)
    }
}

impl Drop for Loopback {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let stopped = join.join();
            if !thread::panicking() {
                assert!(stopped.is_ok(), "owned fixture listener did not finish");
            }
        }
    }
}

struct WireRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}
fn read_request(stream: &mut impl Read) -> Option<WireRequest> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while head.len() < 32 * 1024 {
        stream.read_exact(&mut byte).ok()?;
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    assert!(head.ends_with(b"\r\n\r\n"));
    let mut lines = std::str::from_utf8(&head).ok()?.lines();
    let mut request = lines.next()?.split(' ');
    let method = request.next()?.to_owned();
    let target = request.next()?.to_owned();
    assert!(request.next() == Some("HTTP/1.1") && request.next().is_none());
    let mut headers = BTreeMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':')?;
        assert!(
            headers
                .insert(name.to_ascii_lowercase(), value.trim().to_owned())
                .is_none()
        );
    }
    let length = headers
        .get("content-length")
        .map(|value| value.parse::<usize>().unwrap())
        .unwrap_or(0);
    assert!(length <= 1024 * 1024);
    let mut body = vec![0; length];
    stream.read_exact(&mut body).ok()?;
    Some(WireRequest {
        method,
        target,
        headers,
        body,
    })
}

fn checksum(body: &[u8]) -> String {
    data_encoding::BASE64.encode(&Sha256::digest(body))
}
fn reply(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}
fn missing(key: &str) -> Vec<u8> {
    let xml = format!(
        "<Error><Code>NoSuchKey</Code><Resource>/example-bucket/{key}</Resource><RequestId>synthetic</RequestId></Error>"
    );
    reply("404 Not Found", "", xml.as_bytes())
}
fn object_headers(object: &RemoteObject) -> String {
    format!(
        "ETag: {}\r\nx-amz-checksum-sha256: {}\r\nx-amz-checksum-type: FULL_OBJECT\r\n",
        object.token,
        checksum(&object.body)
    )
}

fn respond(state: &mut WireState, request: WireRequest) -> Option<Vec<u8>> {
    state.requests += 1;
    // The URL host is derived from the canonical namespace; no resolver or
    // provider receives the signed query. The local fixture checks exact request
    // headers and body rather than printing any fake signing authority.
    let url = Url::parse(&format!("https://{HOST}{}", request.target)).ok()?;
    let query: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    assert!(
        request
            .headers
            .get("host")
            .is_some_and(|value| value == HOST)
    );
    assert!(
        request
            .headers
            .get("x-amz-expected-bucket-owner")
            .is_some_and(|value| value == OWNER)
    );
    assert!(
        query
            .get("X-Amz-Security-Token")
            .is_some_and(|value| value == FAKE_TOKEN)
    );
    assert!(
        query
            .get("X-Amz-Signature")
            .is_some_and(|value| value.len() == 64)
    );
    let signed = query.get("X-Amz-SignedHeaders")?;
    assert!(signed.split(';').any(|name| name == "host"));
    assert!(
        signed
            .split(';')
            .any(|name| name == "x-amz-expected-bucket-owner")
    );
    assert!(!request.headers.contains_key("transfer-encoding"));
    if url.path() == "/" && request.method == "GET" {
        // Independent fixed SHA-256/HMAC oracle for the exact root LIST query,
        // not the removed convenience XML parser action.
        assert!(query.get("X-Amz-Signature").is_some_and(
            |value| value == "6c92b12fc0de93a61f63d900f9040299df2da1dae2b5a4e8038bc9642adece79"
        ));
        assert!(signed == "host;x-amz-expected-bucket-owner");
        assert!(query.get("list-type").is_some_and(|value| value == "2"));
        assert!(query.get("max-keys").is_some_and(|value| value == "1"));
        assert!(
            query
                .get("encoding-type")
                .is_some_and(|value| value == "url")
        );
        let prefix = query.get("prefix")?;
        assert!(prefix == &ns().reserved_prefix());
        let empty = state.transport.prefix_empty(prefix).unwrap();
        let encoded = prefix.replace('/', "%2F");
        let count = if empty { 0 } else { 1 };
        let xml = format!(
            "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>example-bucket</Name><Prefix>{encoded}</Prefix><EncodingType>url</EncodingType><KeyCount>{count}</KeyCount><MaxKeys>1</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>"
        );
        return Some(reply("200 OK", "", xml.as_bytes()));
    }
    let key = url.path().strip_prefix('/')?;
    if request.method == "GET" {
        assert!(
            request
                .headers
                .get("x-amz-checksum-mode")
                .is_some_and(|value| value == "ENABLED")
        );
        assert!(signed.split(';').any(|name| name == "x-amz-checksum-mode"));
        if key == ns().current() {
            assert!(
                query.get("X-Amz-Signature").is_some_and(|value| value
                    == "18acb6f50cf290555af4b988876bc0fbcbf74a6e9517c189bf67b2b44c49daa2")
            );
            assert!(signed == "host;x-amz-checksum-mode;x-amz-expected-bucket-owner");
        }
        state.checksum_mode_requests += 1;
        let fault = state.next_get.take();
        if matches!(fault, Some(GetFault::Redirect)) {
            return Some(reply(
                "307 Temporary Redirect",
                "Location: https://other.invalid/synthetic-redirect\r\n",
                b"opaque",
            ));
        }
        if matches!(fault, Some(GetFault::TrickleBody)) {
            let object = RemoteObject {
                body: vec![b'x'; 64],
                token: "\"synthetic-trickle-etag\"".to_owned(),
            };
            return Some(reply("200 OK", &object_headers(&object), &object.body));
        }
        if matches!(fault, Some(GetFault::Generic404)) {
            return Some(reply("404 Not Found", "", b"not authority"));
        }
        if matches!(fault, Some(GetFault::WrongResource)) {
            return Some(missing("different/key"));
        }
        return match state.transport.get(key, 1024 * 1024) {
            Ok(None) => Some(missing(key)),
            Ok(Some(object)) => {
                let headers = match fault {
                    Some(GetFault::MissingChecksum) => format!("ETag: {}\r\n", object.token),
                    Some(GetFault::WrongChecksum) => format!(
                        "ETag: {}\r\nx-amz-checksum-sha256: {}\r\n",
                        object.token,
                        checksum(b"different")
                    ),
                    Some(GetFault::DuplicateEtag) => {
                        format!("{}ETag: {}\r\n", object_headers(&object), object.token)
                    }
                    _ => object_headers(&object),
                };
                let mut response = reply("200 OK", &headers, &object.body);
                if matches!(fault, Some(GetFault::Truncated)) {
                    response.pop();
                }
                Some(response)
            }
            Err(Refusal::Deleted) => {
                Some(reply("404 Not Found", "x-amz-delete-marker: true\r\n", b""))
            }
            Err(Refusal::Denied) => Some(reply("403 Forbidden", "", b"opaque")),
            Err(_) => Some(reply("500 Internal Server Error", "", b"opaque")),
        };
    }
    if request.method == "PUT" {
        assert!(
            request
                .headers
                .get("x-amz-checksum-sha256")
                .is_some_and(|value| value == &checksum(&request.body))
        );
        assert!(
            request
                .headers
                .get("content-type")
                .is_some_and(|value| value == "application/octet-stream")
        );
        for name in ["x-amz-checksum-sha256", "content-length", "content-type"] {
            assert!(signed.split(';').any(|field| field == name));
        }
        let predicate = match (
            request.headers.get("if-none-match"),
            request.headers.get("if-match"),
        ) {
            (Some(value), None) if value == "*" => {
                assert!(signed.split(';').any(|name| name == "if-none-match"));
                ConditionalWriteObservation::absent()
            }
            (None, Some(value)) => {
                assert!(signed.split(';').any(|name| name == "if-match"));
                ConditionalWriteObservation::present(value.clone()).unwrap()
            }
            _ => panic!("missing exact conditional write header"),
        };
        return match state.transport.put(key, &request.body, &predicate) {
            WriteResult::Written => {
                let saved = state.transport.get(key, 1024 * 1024).unwrap().unwrap();
                Some(reply("200 OK", &object_headers(&saved), b""))
            }
            WriteResult::PredicateFailed => Some(reply("412 Precondition Failed", "", b"opaque")),
            WriteResult::Conflict => Some(reply("409 Conflict", "", b"opaque")),
            WriteResult::Denied => Some(reply("403 Forbidden", "", b"opaque")),
            WriteResult::Ambiguous => None,
        };
    }
    state.denied_unexpected += 1;
    Some(reply("400 Bad Request", "", b"opaque"))
}

fn policy() -> TransportPolicy {
    TransportPolicy::new(
        Duration::from_secs(30),
        Duration::from_secs(5),
        128,
        1024 * 1024,
        16 * 1024 * 1024,
    )
    .unwrap()
}

#[test]
fn real_http_transport_uses_shared_transaction_and_recovers_lost_pointer_response() {
    let server = Loopback::new();
    let source_backend = server.backend(policy());
    let destination_backend = server.backend(policy());
    let limits = SyncLimits::default();
    let first_read = source_backend.begin_read(limits).unwrap();
    assert!(
        source_backend
            .begin_read(limits)
            .is_err_and(|e| e.code() == "sync_backend.s3_session_busy")
    );
    drop(first_read);
    let selected = source_backend.inspect(limits).unwrap();
    assert!(selected.snapshot().is_none());
    let (source, objects) = capability_snapshot();
    let empty = empty_snapshot();
    let temporary = test_authority::trusted_tempdir(".kitrove-cloud-http-backend-");
    let root = temporary.path().canonicalize().unwrap();
    let source_root = root.join("source");
    let source_state = root.join("source-state");
    let destination_root = root.join("destination");
    let destination_state = root.join("destination-state");
    initialize(&source_root, &source_state, &empty);
    initialize(&destination_root, &destination_state, &empty);
    commit_sync_portable_snapshot(
        &source_root,
        &empty,
        &source,
        &objects,
        &ContentHash::digest(b"synthetic-http-seed"),
        limits,
    )
    .unwrap();
    let publish = plan(source.clone(), None, selected, &objects);
    server.shared.lock().unwrap().transport.pointer_fault = Some(PointerFault::LostAfter);
    assert_eq!(
        commit_sync_transaction(
            &source_root,
            &source_state,
            &source_backend,
            source_backend.remote_key(),
            &publish,
            &objects,
            Some(id('a')),
            limits
        )
        .unwrap(),
        SyncCommitOutcome::Committed
    );
    let selected = destination_backend.inspect(limits).unwrap();
    assert!(selected.snapshot() == Some(&source));
    for object in &objects {
        assert!(
            destination_backend
                .fetch_object(object.descriptor(), limits)
                .unwrap()
                == *object
        );
    }
    let receive = plan(empty, None, selected, &objects);
    assert_eq!(
        commit_sync_transaction(
            &destination_root,
            &destination_state,
            &destination_backend,
            destination_backend.remote_key(),
            &receive,
            &objects,
            None,
            limits
        )
        .unwrap(),
        SyncCommitOutcome::Committed
    );
    assert!(
        std::fs::read_to_string(destination_root.join("kitrove.toml")).unwrap()
            == source.manifest_toml()
    );
    let history = destination_backend
        .begin_read(limits)
        .unwrap()
        .inspect_history(limits)
        .unwrap();
    assert_eq!(history.snapshots().len(), 1);
    let state = server.shared.lock().unwrap();
    assert_eq!(state.transport.pointer_attempts, 1);
    assert!(state.checksum_mode_requests > 0);
    assert_eq!(state.denied_unexpected, 0);
}

#[test]
fn actual_http_missing_checksum_bad_token_and_false_absence_fail_closed() {
    let server = Loopback::new();
    let backend = server.backend(policy());
    let limits = SyncLimits::default();
    for fault in [GetFault::Generic404, GetFault::WrongResource] {
        server.shared.lock().unwrap().next_get = Some(fault);
        assert!(backend.inspect(limits).is_err());
    }
    // No generic missing response is able to make the backend propose creation.
    assert!(backend.inspect(limits).unwrap().snapshot().is_none());
    let source = snapshot("workspace");
    let expected = backend.inspect(limits).unwrap();
    let mut session = backend.begin_apply(limits).unwrap();
    let intent = session
        .prepare_publication(expected.revision(), &id('b'), &source, &[], limits)
        .unwrap();
    assert!(matches!(
        session.publish(&intent, &source, &[], limits).unwrap(),
        PublicationStatus::Published(_)
    ));
    drop(session);
    for fault in [
        GetFault::MissingChecksum,
        GetFault::WrongChecksum,
        GetFault::DuplicateEtag,
        GetFault::Truncated,
    ] {
        server.shared.lock().unwrap().next_get = Some(fault);
        assert!(backend.inspect(limits).is_err());
    }
    server
        .shared
        .lock()
        .unwrap()
        .transport
        .objects
        .insert(ns().current(), Slot::Deleted);
    assert!(backend.inspect(limits).is_err());
}

#[test]
fn actual_adapter_refuses_wrong_tls_hostname_and_untrusted_certificate_before_http() {
    let limits = SyncLimits::default();
    let wrong_name = Loopback::with_certificate_host("other.invalid");
    assert!(wrong_name.backend(policy()).inspect(limits).is_err());
    {
        let state = wrong_name.shared.lock().unwrap();
        assert_eq!(state.connections, 1);
        assert_eq!(state.requests, 0);
    }
    let server = Loopback::new();
    let (unrelated_certificate, synthetic_key) = synthetic_tls_for_host(HOST);
    drop(synthetic_key);
    let untrusted = server.backend_with_root(policy(), unrelated_certificate);
    assert!(untrusted.inspect(limits).is_err());
    let state = server.shared.lock().unwrap();
    assert_eq!(state.connections, 1);
    assert_eq!(state.requests, 0);
}

#[test]
fn actual_adapter_refuses_redirect_and_cancels_trickle_body_without_second_request() {
    let server = Loopback::new();
    let limits = SyncLimits::default();
    let backend = server.backend(policy());
    server.shared.lock().unwrap().next_get = Some(GetFault::Redirect);
    assert!(backend.inspect(limits).is_err());
    thread::sleep(Duration::from_millis(150));
    {
        let state = server.shared.lock().unwrap();
        assert_eq!(state.requests, 1);
        assert_eq!(state.connections, 1);
    }
    let short = TransportPolicy::new(
        Duration::from_millis(700),
        Duration::from_millis(400),
        8,
        8192,
        32768,
    )
    .unwrap();
    let timed = server.backend(short);
    server.shared.lock().unwrap().next_get = Some(GetFault::TrickleBody);
    let start = Instant::now();
    let outcome = timed.inspect(limits);
    let elapsed = start.elapsed();
    assert!(outcome.is_err_and(|error| error.code() == "sync_backend.s3_limit"));
    assert!(elapsed >= Duration::from_millis(300) && elapsed < Duration::from_millis(1500));
    let until = Instant::now() + Duration::from_secs(2);
    while !server.shared.lock().unwrap().trickle_closed && Instant::now() < until {
        thread::sleep(Duration::from_millis(10));
    }
    let state = server.shared.lock().unwrap();
    assert!(
        state.trickle_closed,
        "owned TLS socket did not close after the deadline"
    );
    assert_eq!(state.requests, 2);
    assert_eq!(state.connections, 2);
}

#[test]
fn lookup_failures_never_open_a_socket_or_echo_provider_details() {
    let server = Loopback::new();
    let limits = SyncLimits::default();
    let failure = server.resolving(policy(), server.certificate.clone(), |host| {
        assert_eq!(host, HOST);
        Box::pin(async { Err(std::io::Error::other(FAKE_TOKEN)) })
    });
    let error = failure.inspect(limits).unwrap_err();
    assert_eq!(error.code(), "sync_backend.s3_unverified");
    assert!(!format!("{error:?}").contains(FAKE_TOKEN));
    let outside = server.resolving(policy(), server.certificate.clone(), |_| {
        Box::pin(async { Ok("192.0.2.1:443".parse().unwrap()) })
    });
    assert!(
        outside
            .inspect(limits)
            .is_err_and(|e| e.code() == "sync_backend.s3_invalid")
    );

    let short = TransportPolicy::new(
        Duration::from_secs(1),
        Duration::from_millis(100),
        1,
        8192,
        8192,
    )
    .unwrap();
    let cancelled = Rc::new(std::cell::Cell::new(false));
    let signal = Rc::clone(&cancelled);
    let pending = server.resolving(short, server.certificate.clone(), move |_| {
        struct Cancel(Rc<std::cell::Cell<bool>>);
        impl Drop for Cancel {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }
        let guard = Cancel(Rc::clone(&signal));
        Box::pin(async move {
            let _guard = guard;
            std::future::pending().await
        })
    });
    assert!(
        pending
            .inspect(limits)
            .is_err_and(|e| e.code() == "sync_backend.s3_limit")
    );
    assert!(cancelled.get());

    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let backend = server.backend(policy());
    runtime.block_on(async {
        assert!(
            backend
                .inspect(limits)
                .is_err_and(|e| e.code() == "sync_backend.s3_session_busy")
        );
    });
    assert_eq!(server.shared.lock().unwrap().connections, 0);
}

#[test]
fn http_if_match_honors_the_approved_etag_even_after_a_last_moment_race() {
    let server = Loopback::new();
    let backend = server.backend(policy());
    let limits = SyncLimits::default();
    let original = snapshot("first");
    let target = snapshot("second");
    advance(
        &ns(),
        &mut server.shared.lock().unwrap().transport,
        'a',
        &original,
    );
    let approved = backend.inspect(limits).unwrap();
    let mut session = backend.begin_apply(limits).unwrap();
    let intent = session
        .prepare_publication(approved.revision(), &id('b'), &target, &[], limits)
        .unwrap();
    server.shared.lock().unwrap().transport.pointer_fault = Some(PointerFault::ChangeTokenBefore);
    assert_eq!(
        session.publish(&intent, &target, &[], limits).unwrap(),
        PublicationStatus::Uncertain
    );
    assert_eq!(
        session.reconcile(&intent, limits).unwrap(),
        PublicationStatus::Uncertain
    );
    drop(session);
    assert_eq!(server.shared.lock().unwrap().transport.pointer_attempts, 2);
    let refreshed = backend.inspect(limits).unwrap();
    assert_eq!(refreshed.snapshot(), Some(&original));
    let mut session = backend.begin_apply(limits).unwrap();
    let fresh = session
        .prepare_publication(refreshed.revision(), &id('c'), &target, &[], limits)
        .unwrap();
    assert_eq!(
        session.publish(&fresh, &target, &[], limits).unwrap(),
        PublicationStatus::Published(fresh.proposed_revision().clone())
    );
    drop(session);
    assert_eq!(backend.inspect(limits).unwrap().snapshot(), Some(&target));
    assert_eq!(server.shared.lock().unwrap().transport.pointer_attempts, 3);
}

#[test]
fn exhausted_session_cannot_replay_a_pointer_after_a_lost_acknowledgement() {
    let server = Loopback::new();
    let limits = SyncLimits::default();
    let target = snapshot("first");
    let intent = {
        let mut state = server.shared.lock().unwrap();
        state.transport.pointer_fault = Some(PointerFault::LostAfter);
        prepare_current(&ns(), &state.transport, 'a', &target)
    };
    // One current GET, two immutable GET/PUT/GET sequences, then the pointer
    // PUT. No request remains to learn whether the pointer actually advanced.
    let limited = server.backend(
        TransportPolicy::new(
            Duration::from_secs(30),
            Duration::from_secs(5),
            8,
            1024 * 1024,
            16 * 1024 * 1024,
        )
        .unwrap(),
    );
    let mut session = limited.begin_apply(limits).unwrap();
    assert!(
        session
            .publish(&intent, &target, &[], limits)
            .is_err_and(|error| error.code() == "sync_backend.s3_limit")
    );
    assert!(
        session
            .reconcile(&intent, limits)
            .is_err_and(|error| error.code() == "sync_backend.s3_limit")
    );
    drop(session);
    assert_eq!(server.shared.lock().unwrap().requests, 8);

    let fresh = server.backend(policy());
    let mut recovery = fresh.begin_apply(limits).unwrap();
    assert_eq!(
        recovery.reconcile(&intent, limits).unwrap(),
        PublicationStatus::Published(intent.proposed_revision().clone())
    );
    assert_eq!(server.shared.lock().unwrap().transport.pointer_attempts, 1);
}
