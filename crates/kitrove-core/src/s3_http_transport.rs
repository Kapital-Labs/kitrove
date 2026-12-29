//! Test-gated direct HTTP/1 implementation of the S3 control protocol.
//! The only route constructor requires an injected loopback resolver and an
//! explicit synthetic trust root. Production DNS and provider acceptance are pending.
use std::{
    cell::RefCell,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    Request, StatusCode,
    body::{Body, Incoming},
    header::{HeaderMap, HeaderName, HeaderValue},
};
use hyper_util::rt::TokioIo;
use jiff::Timestamp;
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use sha2::{Digest, Sha256};
use tokio_rustls::TlsConnector;
use url::Url;
use zeroize::Zeroizing;

use super::{
    ConditionalWriteObservation, ControlTransport, Namespace, Refusal, RemoteObject, Result,
    SyncLimits, WriteResult,
    provider_xml::{MAX_XML_BYTES, verify_empty_list, verify_missing_key},
};

const HEADER_BYTES: usize = 32 * 1024;
const MAX_URI_BYTES: usize = 64 * 1024;
const REQUEST_SIGNATURE_SECONDS: i64 = 60;
const ACCESS: &str = "KITROVE_S3_ACCESS_KEY_ID";
const SECRET: &str = "KITROVE_S3_SECRET_ACCESS_KEY";
const TOKEN: &str = "KITROVE_S3_SESSION_TOKEN";
const EXPIRATION: &str = "KITROVE_S3_SESSION_EXPIRES_AT";

// Explicit caller-supplied source only; no ambient environment read, SDK/default
// chain, fallback to static credentials, persistence or Debug implementation.
pub(super) struct SessionCredentials {
    access: Zeroizing<String>,
    secret: Zeroizing<String>,
    token: Zeroizing<String>,
    expires: Timestamp,
}

impl SessionCredentials {
    pub(super) fn from_explicit_source(
        mut read: impl FnMut(&'static str) -> Option<Zeroizing<String>>,
    ) -> Result<Self> {
        fn value(
            read: &mut impl FnMut(&'static str) -> Option<Zeroizing<String>>,
            name: &'static str,
            maximum: usize,
        ) -> Result<Zeroizing<String>> {
            let value = read(name).ok_or(Refusal::Denied)?;
            if value.is_empty()
                || value.len() > maximum
                || !value.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(Refusal::Denied);
            }
            Ok(value)
        }
        let access = value(&mut read, ACCESS, 128)?;
        let secret = value(&mut read, SECRET, 512)?;
        let token = value(&mut read, TOKEN, 16 * 1024)?;
        let expiration = value(&mut read, EXPIRATION, 64)?;
        // Require explicit UTC, unlike default credential discovery or a local-time guess.
        if !expiration.ends_with('Z') {
            return Err(Refusal::Denied);
        }
        let expires = expiration
            .parse::<Timestamp>()
            .map_err(|_| Refusal::Denied)?;
        Ok(Self {
            access,
            secret,
            token,
            expires,
        })
    }

    fn signing_age(&self, now: Timestamp) -> Result<Duration> {
        // Reserve one whole second against sub-second truncation. Never generate
        // a signed URL whose declared validity extends past the supplied expiry.
        let seconds = self
            .expires
            .as_second()
            .checked_sub(now.as_second())
            .and_then(|remaining| remaining.checked_sub(1))
            .filter(|remaining| *remaining > 0)
            .ok_or(Refusal::Denied)?;
        Ok(Duration::from_secs(
            seconds.min(REQUEST_SIGNATURE_SECONDS) as u64
        ))
    }

    fn signer(&self) -> Credentials {
        // The library owns short-lived copies for each signing call. Its secret
        // is zeroized by the library; its session token is not. No signed URL
        // or credential Debug is emitted or persisted.
        Credentials::new_with_token(
            self.access.as_str(),
            self.secret.as_str(),
            self.token.as_str(),
        )
    }
}

#[derive(Clone, Copy)]
pub(super) struct TransportPolicy {
    operation_duration: Duration,
    exchange_duration: Duration,
    max_requests: usize,
    max_exchange_bytes: u64,
    max_transfer_bytes: u64,
}

impl TransportPolicy {
    pub(super) fn new(
        operation_duration: Duration,
        exchange_duration: Duration,
        max_requests: usize,
        max_exchange_bytes: u64,
        max_transfer_bytes: u64,
    ) -> Result<Self> {
        if exchange_duration.is_zero()
            || exchange_duration > operation_duration
            || max_requests == 0
            || max_exchange_bytes == 0
            || max_exchange_bytes > max_transfer_bytes
        {
            return Err(Refusal::Limit);
        }
        Ok(Self {
            operation_duration,
            exchange_duration,
            max_requests,
            max_exchange_bytes,
            max_transfer_bytes,
        })
    }
}

struct OperationBudget {
    deadline: Instant,
    remaining_requests: usize,
    remaining_bytes: u64,
}

impl OperationBudget {
    fn new(policy: TransportPolicy) -> Result<Self> {
        Ok(Self {
            deadline: Instant::now()
                .checked_add(policy.operation_duration)
                .ok_or(Refusal::Limit)?,
            remaining_requests: policy.max_requests,
            remaining_bytes: policy.max_transfer_bytes,
        })
    }

    fn charge(&mut self, bytes: u64) -> Result<()> {
        match self.remaining_bytes.checked_sub(bytes) {
            Some(remaining) => {
                self.remaining_bytes = remaining;
                Ok(())
            }
            None => {
                self.remaining_bytes = 0;
                Err(Refusal::Limit)
            }
        }
    }

    fn reserve_exchange(&mut self, policy: TransportPolicy, upload_bytes: u64) -> Result<Instant> {
        let now = Instant::now();
        if now >= self.deadline
            || self.remaining_bytes == 0
            || upload_bytes > policy.max_exchange_bytes
        {
            return Err(Refusal::Limit);
        }
        self.remaining_requests = self
            .remaining_requests
            .checked_sub(1)
            .ok_or(Refusal::Limit)?;
        self.charge(upload_bytes)?;
        Ok(self.deadline.min(
            now.checked_add(policy.exchange_duration)
                .ok_or(Refusal::Limit)?,
        ))
    }
}

struct Operation {
    credentials: SessionCredentials,
    budget: OperationBudget,
}

// Only synthetic answers in this qualification harness. The resolver receives
// the canonical hostname alone. Its owned future shares the exchange deadline.
type Resolver =
    Box<dyn Fn(&str) -> futures::future::LocalBoxFuture<'static, std::io::Result<SocketAddr>>>;

pub(super) struct HttpTransport {
    bucket: Bucket,
    host: String,
    owner: String,
    reserved_prefix: String,
    load_credentials: fn() -> Result<SessionCredentials>,
    resolve: Resolver,
    tls: Arc<rustls::ClientConfig>,
    policy: TransportPolicy,
    operation: RefCell<Option<Operation>>,
    now: fn() -> Timestamp,
}

struct PreparedRequest {
    request: Request<Full<Bytes>>,
    upload_bytes: u64,
}

struct HttpResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

#[derive(Clone, Copy)]
enum ReadPolicy {
    Object(u64),
    List,
    Write,
}

impl ReadPolicy {
    fn maximum(self, status: StatusCode) -> Option<u64> {
        match (self, status) {
            (Self::Object(maximum), StatusCode::OK) => Some(maximum),
            (Self::Object(_), StatusCode::NOT_FOUND) | (Self::List, StatusCode::OK) => {
                Some(MAX_XML_BYTES)
            }
            (Self::Write, StatusCode::OK) => Some(0),
            _ => None,
        }
    }
}

impl HttpTransport {
    pub(super) fn new_loopback(
        namespace: &Namespace,
        load_credentials: fn() -> Result<SessionCredentials>,
        policy: TransportPolicy,
        resolve: Resolver,
        fixture_root: rustls::pki_types::CertificateDer<'static>,
        now: fn() -> Timestamp,
    ) -> Result<Self> {
        let endpoint = format!("https://s3.{}.amazonaws.com", namespace.region)
            .parse()
            .map_err(|_| Refusal::Invalid)?;
        let bucket = Bucket::new(
            endpoint,
            UrlStyle::VirtualHost,
            namespace.bucket.clone(),
            namespace.region.clone(),
        )
        .map_err(|_| Refusal::Invalid)?;
        let host = format!("{}.s3.{}.amazonaws.com", namespace.bucket, namespace.region);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(fixture_root).map_err(|_| Refusal::Invalid)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| Refusal::Invalid)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.enable_early_data = false;
        tls.resumption = rustls::client::Resumption::disabled();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            bucket,
            host,
            owner: namespace.owner.clone(),
            reserved_prefix: namespace.reserved_prefix(),
            load_credentials,
            resolve,
            tls: Arc::new(tls),
            policy,
            operation: RefCell::new(None),
            now,
        })
    }

    fn key_path(&self, key: &str) -> Result<String> {
        if key.len() > super::MAX_KEY_BYTES {
            return Err(Refusal::Limit);
        }
        let suffix = key
            .strip_prefix(&self.reserved_prefix)
            .ok_or(Refusal::Invalid)?;
        let valid = suffix.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        });
        if !valid {
            return Err(Refusal::Invalid);
        }
        Ok(format!("/{key}"))
    }

    fn prepare(
        &self,
        method: &str,
        path: &str,
        url: Url,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<PreparedRequest> {
        if url.scheme() != "https"
            || url.host_str() != Some(self.host.as_str())
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.path() != path
            || url.as_str().len() > MAX_URI_BYTES
        {
            return Err(Refusal::Invalid);
        }
        let target = format!("{}?{}", url.path(), url.query().ok_or(Refusal::Invalid)?);
        let mut builder = Request::builder()
            .method(method)
            .uri(target)
            .header("host", self.host.as_str())
            .header("connection", "close");
        for (name, value) in headers {
            let mut header = HeaderValue::from_str(value).map_err(|_| Refusal::Invalid)?;
            header.set_sensitive(true);
            builder = builder.header(*name, header);
        }
        let request = builder
            .body(Full::new(Bytes::copy_from_slice(body)))
            .map_err(|_| Refusal::Invalid)?;
        Ok(PreparedRequest {
            request,
            upload_bytes: body.len() as u64,
        })
    }

    fn signer(&self, now: Timestamp) -> Result<(Duration, Credentials)> {
        let active = self.operation.try_borrow().map_err(|_| Refusal::Busy)?;
        let session = &active.as_ref().ok_or(Refusal::Denied)?.credentials;
        Ok((session.signing_age(now)?, session.signer()))
    }

    fn get_request(&self, key: &str) -> Result<PreparedRequest> {
        let path = self.key_path(key)?;
        let headers = [
            ("x-amz-expected-bucket-owner", self.owner.as_str()),
            ("x-amz-checksum-mode", "ENABLED"),
        ];
        let now = (self.now)();
        let (ttl, credentials) = self.signer(now)?;
        let mut action = self.bucket.get_object(Some(&credentials), key);
        for (name, value) in headers {
            action.headers_mut().insert(name, value);
        }
        self.prepare(
            "GET",
            &path,
            action.sign_with_time(ttl, &now),
            &headers,
            &[],
        )
    }

    fn list_request(&self, prefix: &str) -> Result<PreparedRequest> {
        if prefix != self.reserved_prefix {
            return Err(Refusal::Invalid);
        }
        let headers = [("x-amz-expected-bucket-owner", self.owner.as_str())];
        let now = (self.now)();
        let (ttl, credentials) = self.signer(now)?;
        // Use the reviewed query signer without its unused convenience XML parser.
        // An empty object key preserves the canonical virtual-host bucket root.
        let mut action = self.bucket.get_object(Some(&credentials), "");
        for (name, value) in [
            ("list-type", "2"),
            ("encoding-type", "url"),
            ("max-keys", "1"),
            ("prefix", prefix),
        ] {
            action.query_mut().insert(name, value);
        }
        for (name, value) in headers {
            action.headers_mut().insert(name, value);
        }
        self.prepare("GET", "/", action.sign_with_time(ttl, &now), &headers, &[])
    }

    fn put_request(
        &self,
        key: &str,
        body: &[u8],
        predicate: &ConditionalWriteObservation,
        checksum: &str,
    ) -> Result<PreparedRequest> {
        let path = self.key_path(key)?;
        let length = body.len().to_string();
        let conditional = match predicate.token() {
            Some(token) if valid_etag(token) => ("if-match", token),
            Some(_) => return Err(Refusal::Invalid),
            None => ("if-none-match", "*"),
        };
        let headers = [
            ("x-amz-expected-bucket-owner", self.owner.as_str()),
            ("content-length", length.as_str()),
            ("content-type", "application/octet-stream"),
            ("x-amz-checksum-sha256", checksum),
            conditional,
        ];
        let now = (self.now)();
        let (ttl, credentials) = self.signer(now)?;
        let mut action = self.bucket.put_object(Some(&credentials), key);
        for (name, value) in headers {
            action.headers_mut().insert(name, value);
        }
        self.prepare(
            "PUT",
            &path,
            action.sign_with_time(ttl, &now),
            &headers,
            body,
        )
    }

    fn exchange(&self, prepared: PreparedRequest, read: ReadPolicy) -> Result<HttpResponse> {
        let mut operation = self
            .operation
            .try_borrow_mut()
            .map_err(|_| Refusal::Invalid)?;
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(Refusal::Busy);
        }
        let budget = &mut operation.as_mut().ok_or(Refusal::Invalid)?.budget;
        let deadline = budget.reserve_exchange(self.policy, prepared.upload_bytes)?;
        let server_name = rustls::pki_types::ServerName::try_from(self.host.clone())
            .map_err(|_| Refusal::Invalid)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Refusal::Unverified)?;
        let outcome = runtime.block_on(async {
            tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), async {
                let address = (self.resolve)(&self.host)
                    .await
                    .map_err(|_| Refusal::Unverified)?;
                if !address.ip().is_loopback() || address.port() == 0 {
                    return Err(Refusal::Invalid);
                }
                let socket = tokio::net::TcpStream::connect(address)
                    .await
                    .map_err(|_| Refusal::Unverified)?;
                let tls = TlsConnector::from(Arc::clone(&self.tls))
                    .connect(server_name, socket)
                    .await
                    .map_err(|_| Refusal::Unverified)?;
                let mut builder = hyper::client::conn::http1::Builder::new();
                builder
                    .max_headers(64)
                    .max_header_size(HEADER_BYTES)
                    .max_buf_size(HEADER_BYTES);
                let (mut send, connection) = builder
                    .handshake(TokioIo::new(tls))
                    .await
                    .map_err(|_| Refusal::Unverified)?;
                let exchange = async {
                    let response = send
                        .send_request(prepared.request)
                        .await
                        .map_err(|_| Refusal::Unverified)?;
                    read_response(response, read, self.policy.max_exchange_bytes, budget).await
                };
                tokio::pin!(exchange, connection);
                let mut connection_done = false;
                loop {
                    tokio::select! {
                        biased;
                        result = &mut exchange => break result,
                        _ = &mut connection, if !connection_done => connection_done = true,
                    }
                }
                // Neither caller nor connection is spawned. The deadline or result
                // drops both owned futures, including the TLS socket.
            })
            .await
            .map_err(|_| Refusal::Limit)?
        });
        if Instant::now() >= deadline {
            return Err(Refusal::Limit);
        }
        outcome
    }
}

async fn read_response(
    response: hyper::Response<Incoming>,
    policy: ReadPolicy,
    max_exchange_bytes: u64,
    budget: &mut OperationBudget,
) -> Result<HttpResponse> {
    let (parts, mut body) = response.into_parts();
    let mut bytes = Vec::new();
    if let Some(maximum) = policy
        .maximum(parts.status)
        .map(|maximum| maximum.min(max_exchange_bytes))
    {
        if parts.headers.contains_key("content-encoding")
            || parts.headers.contains_key("content-range")
        {
            return Err(Refusal::Invalid);
        }
        if body
            .size_hint()
            .upper()
            .is_some_and(|length| length > maximum || length > budget.remaining_bytes)
        {
            return Err(Refusal::Limit);
        }
        while let Some(frame) = body.frame().await {
            let data = frame
                .map_err(|_| Refusal::Unverified)?
                .into_data()
                .map_err(|_| Refusal::Invalid)?;
            budget.charge(data.len() as u64)?;
            let length = bytes.len().checked_add(data.len()).ok_or(Refusal::Limit)?;
            if length as u64 > maximum {
                return Err(Refusal::Limit);
            }
            bytes.extend_from_slice(&data);
        }
    }
    Ok(HttpResponse {
        status: parts.status,
        headers: parts.headers,
        body: bytes,
    })
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>> {
    let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| Refusal::Invalid)?;
    let all = headers.get_all(name);
    let mut values = all.iter();
    let value = values
        .next()
        .map(|value| value.to_str().map_err(|_| Refusal::Invalid))
        .transpose()?;
    if values.next().is_some() {
        return Err(Refusal::Invalid);
    }
    Ok(value)
}

fn no_delete_marker(headers: &HeaderMap) -> Result<()> {
    match header(headers, "x-amz-delete-marker")? {
        None => Ok(()),
        Some("true") => Err(Refusal::Deleted),
        Some(_) => Err(Refusal::Invalid),
    }
}

fn sha256(body: &[u8]) -> String {
    data_encoding::BASE64.encode(&Sha256::digest(body))
}

fn verify_checksum(headers: &HeaderMap, expected: &str) -> Result<()> {
    if header(headers, "x-amz-checksum-sha256")? != Some(expected)
        || header(headers, "x-amz-checksum-type")?.is_some_and(|kind| kind != "FULL_OBJECT")
    {
        return Err(Refusal::Invalid);
    }
    Ok(())
}

fn valid_etag(token: &str) -> bool {
    let value = token.as_bytes();
    (3..=256).contains(&value.len())
        && value.first() == Some(&b'"')
        && value.last() == Some(&b'"')
        && value[1..value.len() - 1]
            .iter()
            .all(|byte| matches!(*byte, 0x21 | 0x23..=0x7e))
}

fn etag(headers: &HeaderMap) -> Result<String> {
    let token = header(headers, "etag")?
        .filter(|value| valid_etag(value))
        .ok_or(Refusal::Invalid)?;
    Ok(token.to_owned())
}

fn read_status(status: StatusCode) -> Result<()> {
    match status {
        StatusCode::OK => Ok(()),
        StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => Err(Refusal::Denied),
        _ => Err(Refusal::Unverified),
    }
}

impl ControlTransport for HttpTransport {
    fn begin_operation(&self, _limits: SyncLimits) -> Result<()> {
        let mut operation = self
            .operation
            .try_borrow_mut()
            .map_err(|_| Refusal::Invalid)?;
        if operation.is_some() {
            return Err(Refusal::Busy);
        }
        let budget = OperationBudget::new(self.policy)?;
        let credentials = (self.load_credentials)()?;
        credentials.signing_age((self.now)())?;
        *operation = Some(Operation {
            credentials,
            budget,
        });
        Ok(())
    }

    fn end_operation(&self) {
        self.operation.borrow_mut().take();
    }

    fn get(&self, key: &str, maximum: u64) -> Result<Option<RemoteObject>> {
        let response = self.exchange(self.get_request(key)?, ReadPolicy::Object(maximum))?;
        no_delete_marker(&response.headers)?;
        if response.status == StatusCode::NOT_FOUND {
            verify_missing_key(&response.body, self.bucket.name(), key)?;
            return Ok(None);
        }
        read_status(response.status)?;
        let checksum = sha256(&response.body);
        verify_checksum(&response.headers, &checksum)?;
        Ok(Some(RemoteObject {
            body: response.body,
            token: etag(&response.headers)?,
        }))
    }

    fn prefix_empty(&self, prefix: &str) -> Result<bool> {
        let response = self.exchange(self.list_request(prefix)?, ReadPolicy::List)?;
        no_delete_marker(&response.headers)?;
        read_status(response.status)?;
        verify_empty_list(&response.body, self.bucket.name(), prefix)?;
        Ok(true)
    }

    fn put(
        &mut self,
        key: &str,
        body: &[u8],
        predicate: &ConditionalWriteObservation,
    ) -> WriteResult {
        // A request must fit the remaining operation budget before cloning bytes or signing.
        let fits = self.operation.try_borrow().ok().is_some_and(|operation| {
            operation
                .as_ref()
                .is_some_and(|active| body.len() as u64 <= active.budget.remaining_bytes)
        });
        if !fits || body.len() as u64 > self.policy.max_exchange_bytes {
            return WriteResult::Ambiguous;
        }
        let checksum = sha256(body);
        let result = self
            .put_request(key, body, predicate, &checksum)
            .and_then(|request| self.exchange(request, ReadPolicy::Write));
        let response = match result {
            Ok(response) => response,
            Err(Refusal::Denied) => return WriteResult::Denied,
            Err(_) => return WriteResult::Ambiguous,
        };
        if no_delete_marker(&response.headers).is_err() {
            return WriteResult::Ambiguous;
        }
        match response.status {
            StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => WriteResult::Denied,
            StatusCode::PRECONDITION_FAILED => WriteResult::PredicateFailed,
            StatusCode::CONFLICT => WriteResult::Conflict,
            StatusCode::OK
                if response.body.is_empty()
                    && verify_checksum(&response.headers, &checksum).is_ok()
                    && etag(&response.headers).is_ok() =>
            {
                WriteResult::Written
            }
            _ => WriteResult::Ambiguous,
        }
    }
}

#[cfg(test)]
#[path = "s3_http_transport_tests.rs"]
mod tests;
