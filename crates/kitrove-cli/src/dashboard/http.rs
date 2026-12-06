use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

const READ_LIMIT: usize = 8192;
const TIMEOUT: Duration = Duration::from_secs(3);

// The sole socket boundary. Neither the command line nor a request can choose
// the local address or cause an outbound connection.
pub(super) fn serve(
    ready: impl FnOnce(&str) -> io::Result<()>,
    mut handle: impl FnMut(&Request<'_>, &str) -> Response,
) -> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let host = listener.local_addr()?.to_string();
    let origin = format!("http://{host}");
    ready(&origin)?;
    for connection in listener.incoming() {
        let mut stream = connection?;
        let response = match read(&mut stream) {
            Ok(data) => match parse(&data, &host) {
                Some(request) => handle(&request, &origin),
                None => Response::error("400 Bad Request", "Invalid local dashboard request."),
            },
            Err(_) => Response::error("400 Bad Request", "Incomplete local dashboard request."),
        };
        let _ = response.send(&mut stream);
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
pub(super) enum Method {
    Get,
    Post,
}

pub(super) struct Request<'a> {
    pub method: Method,
    pub path: &'a str,
    session: Option<&'a str>,
    origin: Option<&'a str>,
}

impl Request<'_> {
    pub fn authorized(&self, session: &str, origin: &str) -> bool {
        self.session.is_some_and(|value| {
            value.len() == session.len()
                && value
                    .bytes()
                    .zip(session.bytes())
                    .fold(0, |difference, (a, b)| difference | (a ^ b))
                    == 0
        }) && match self.method {
            Method::Get => self.origin.is_none_or(|value| value == origin),
            Method::Post => self.origin == Some(origin),
        }
    }
}

pub(super) struct Response {
    pub status: &'static str,
    pub content_type: &'static str,
    pub body: String,
}

impl Response {
    pub fn error(status: &'static str, body: &str) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            body: body.to_owned(),
        }
    }

    fn send(self, stream: &mut TcpStream) -> io::Result<()> {
        stream.set_write_timeout(Some(TIMEOUT))?;
        write!(
            stream,
            concat!(
                "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
                "Connection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n",
                "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n",
                "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; ",
                "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n\r\n"
            ),
            self.status,
            self.content_type,
            self.body.len()
        )?;
        stream.write_all(self.body.as_bytes())
    }
}

fn read(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let start = Instant::now();
    let mut data = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        let remaining = TIMEOUT.saturating_sub(start.elapsed());
        if remaining.is_zero() || data.len() >= READ_LIMIT {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        stream.set_read_timeout(Some(remaining))?;
        let capacity = chunk.len().min(READ_LIMIT - data.len());
        let count = stream.read(&mut chunk[..capacity])?;
        if count == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        data.extend_from_slice(&chunk[..count]);
        if data.windows(4).any(|window| window == b"\r\n\r\n") {
            return Ok(data);
        }
    }
}

fn parse<'a>(data: &'a [u8], expected_host: &str) -> Option<Request<'a>> {
    let (headers, body) = std::str::from_utf8(data).ok()?.split_once("\r\n\r\n")?;
    if !body.is_empty() {
        return None;
    }
    let mut lines = headers.split("\r\n");
    let mut words = lines.next()?.split(' ');
    let method = match words.next()? {
        "GET" => Method::Get,
        "POST" => Method::Post,
        _ => return None,
    };
    let path = words.next()?;
    if words.next() != Some("HTTP/1.1")
        || words.next().is_some()
        || !path.starts_with('/')
        || !path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/:._-".contains(&byte))
    {
        return None;
    }
    let mut host = None;
    let mut origin = None;
    let mut session = None;
    let mut length = None;
    for header in lines {
        let (key, value) = header.split_once(':')?;
        let value = value.trim();
        let field = match key.to_ascii_lowercase().as_str() {
            "host" => &mut host,
            "origin" => &mut origin,
            "x-kitrove-session" => &mut session,
            "content-length" => &mut length,
            "transfer-encoding" => return None,
            _ if !key.is_empty()
                && key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-') =>
            {
                continue;
            }
            _ => return None,
        };
        if field.replace(value).is_some() {
            return None;
        }
    }
    if host != Some(expected_host) || length.is_some_and(|value| value != "0") {
        return None;
    }
    Some(Request {
        method,
        path,
        session,
        origin,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const HOST: &str = "127.0.0.1:40000";
    const ORIGIN: &str = "http://127.0.0.1:40000";

    #[test]
    fn authorization_requires_session_and_a_same_origin_for_writes() {
        let valid = b"POST /api/confirm HTTP/1.1\r\nHost: 127.0.0.1:40000\r\nOrigin: http://127.0.0.1:40000\r\nX-Kitrove-Session: token\r\nContent-Length: 0\r\n\r\n";
        assert!(parse(valid, HOST).unwrap().authorized("token", ORIGIN));
        assert!(!parse(valid, HOST).unwrap().authorized("other", ORIGIN));
        assert!(
            !parse(valid, HOST)
                .unwrap()
                .authorized("token", "http://localhost:40000")
        );
        let missing = b"POST /api/confirm HTTP/1.1\r\nHost: 127.0.0.1:40000\r\nX-Kitrove-Session: token\r\n\r\n";
        assert!(!parse(missing, HOST).unwrap().authorized("token", ORIGIN));
    }

    #[test]
    fn rejects_mismatched_host_and_requests_with_bodies_or_ambiguous_headers() {
        for data in [
            &b"GET / HTTP/1.1\r\nHost: localhost:40000\r\n\r\n"[..],
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1:40000\r\nHost: localhost\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1:40000\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1:40000\r\nContent-Length: 1\r\n\r\n",
        ] {
            assert!(parse(data, HOST).is_none());
        }
    }
}
