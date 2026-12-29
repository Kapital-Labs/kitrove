use super::*;

fn fake_credentials(expiry: &str) -> Result<SessionCredentials> {
    SessionCredentials::from_explicit_source(|name| {
        let value = match name {
            ACCESS => "synthetic-access",
            SECRET => "synthetic-secret",
            TOKEN => "synthetic-session-token",
            EXPIRATION => expiry,
            _ => return None,
        };
        Some(Zeroizing::new(value.to_owned()))
    })
}

#[test]
fn explicit_session_source_requires_token_expiry_and_never_extends_signature() {
    let now = "2026-01-01T00:00:00Z".parse().unwrap();
    let near = fake_credentials("2026-01-01T00:00:03Z").unwrap();
    assert_eq!(near.signing_age(now).unwrap(), Duration::from_secs(2));
    let longer = fake_credentials("2026-01-01T01:00:00Z").unwrap();
    assert_eq!(longer.signing_age(now).unwrap(), Duration::from_secs(60));
    assert!(
        fake_credentials("2026-01-01T00:00:01Z")
            .unwrap()
            .signing_age(now)
            .is_err()
    );
    assert!(
        fake_credentials("2026-01-01T00:00:00Z")
            .unwrap()
            .signing_age(now)
            .is_err()
    );
    assert!(fake_credentials("2026-01-01T01:00:00+00:00").is_err());
    assert!(
        SessionCredentials::from_explicit_source(|name| {
            (name != TOKEN).then(|| Zeroizing::new("synthetic".to_owned()))
        })
        .is_err()
    );
}

#[test]
fn operation_budgets_charge_exact_body_and_refuse_exhaustion() {
    let policy =
        TransportPolicy::new(Duration::from_secs(3), Duration::from_secs(1), 2, 8, 10).unwrap();
    let mut budget = OperationBudget::new(policy).unwrap();
    assert!(budget.reserve_exchange(policy, 4).is_ok());
    assert_eq!(budget.remaining_requests, 1);
    assert_eq!(budget.remaining_bytes, 6);
    assert!(budget.charge(5).is_ok());
    assert_eq!(budget.remaining_bytes, 1);
    assert!(budget.charge(2).is_err());
    assert_eq!(budget.remaining_bytes, 0);
    assert!(budget.reserve_exchange(policy, 0).is_err());
    let mut count = OperationBudget::new(policy).unwrap();
    assert!(count.reserve_exchange(policy, 0).is_ok());
    assert!(count.reserve_exchange(policy, 0).is_ok());
    assert!(count.reserve_exchange(policy, 0).is_err());
    let mut exchange = OperationBudget::new(policy).unwrap();
    assert!(exchange.reserve_exchange(policy, 9).is_err());
}

#[test]
fn provider_etags_and_checksums_are_exact_single_authority() {
    assert!(valid_etag("\"opaque-case-sensitive-Tagged\""));
    for invalid in [
        "*",
        "W/\"weak\"",
        "\"\"",
        "\"a\" , \"b\"",
        "\"a b\"",
        "hash",
    ] {
        assert!(!valid_etag(invalid));
    }
    let expected = sha256(b"verified body");
    let mut headers = HeaderMap::new();
    assert!(verify_checksum(&headers, &expected).is_err());
    headers.insert(
        "x-amz-checksum-sha256",
        HeaderValue::from_str(&expected).unwrap(),
    );
    assert!(verify_checksum(&headers, &expected).is_ok());
    headers.insert("x-amz-checksum-type", HeaderValue::from_static("COMPOSITE"));
    assert!(verify_checksum(&headers, &expected).is_err());
    headers.insert(
        "x-amz-checksum-type",
        HeaderValue::from_static("FULL_OBJECT"),
    );
    assert!(verify_checksum(&headers, &expected).is_ok());
    headers.append(
        "x-amz-checksum-sha256",
        HeaderValue::from_str(&expected).unwrap(),
    );
    assert!(verify_checksum(&headers, &expected).is_err());
    headers.insert("etag", HeaderValue::from_static("\"Exact-Tag\""));
    assert!(etag(&headers).is_ok_and(|token| token == "\"Exact-Tag\""));
    headers.append("etag", HeaderValue::from_static("\"Exact-Tag\""));
    assert!(etag(&headers).is_err());
    headers.insert("x-amz-delete-marker", HeaderValue::from_static("true"));
    assert_eq!(no_delete_marker(&headers), Err(Refusal::Deleted));
}

#[test]
fn integrated_minimal_signer_matches_independent_get_and_conditional_put_vectors() {
    use std::collections::BTreeMap;

    let namespace = Namespace::new(
        "us-east-1",
        "123456789012",
        "example-bucket",
        "team/Collection",
    )
    .unwrap();
    let (certificate, synthetic_key) =
        super::super::tests::synthetic_tls_for_host("example-bucket.s3.us-east-1.amazonaws.com");
    // The key is intentionally unused. The actual request builders are exercised
    // through their normal constructor, with no connection or provider operation.
    drop(synthetic_key);
    let credentials = || {
        SessionCredentials::from_explicit_source(|name| {
            let value = match name {
                ACCESS => "synthetic-control-access",
                SECRET => "synthetic-control-secret",
                TOKEN => "synthetic-control/session+token=fixture",
                EXPIRATION => "2026-01-01T01:00:00Z",
                _ => return None,
            };
            Some(Zeroizing::new(value.to_owned()))
        })
    };
    let policy = TransportPolicy::new(
        Duration::from_secs(3),
        Duration::from_secs(1),
        4,
        8192,
        32768,
    )
    .unwrap();
    let transport = HttpTransport::new_loopback(
        &namespace,
        credentials,
        policy,
        Box::new(|_| panic!("unexpected lookup while checking request vectors")),
        certificate,
        || "2026-01-01T00:00:00Z".parse().unwrap(),
    )
    .unwrap();
    let key = namespace.current();
    assert!(matches!(transport.get_request(&key), Err(Refusal::Denied)));
    transport.begin_operation(SyncLimits::default()).unwrap();
    let body = b"kitrove\x00fixture\xff";
    let checksum = sha256(body);
    assert!(checksum == "QUcp8Hw80b9JIyk5qUaIfjkj44HKBFwDuM22enm1o6c=");
    let cases = [
        (
            transport
                .list_request(&namespace.reserved_prefix())
                .unwrap(),
            "GET",
            "/",
            "6c92b12fc0de93a61f63d900f9040299df2da1dae2b5a4e8038bc9642adece79",
            "host;x-amz-expected-bucket-owner",
            None,
        ),
        (
            transport.get_request(&key).unwrap(),
            "GET",
            "/team/Collection/kitrove-sync-v1/current.json",
            "18acb6f50cf290555af4b988876bc0fbcbf74a6e9517c189bf67b2b44c49daa2",
            "host;x-amz-checksum-mode;x-amz-expected-bucket-owner",
            Some(("x-amz-checksum-mode", "ENABLED")),
        ),
        (
            transport
                .put_request(
                    &key,
                    body,
                    &ConditionalWriteObservation::absent(),
                    &checksum,
                )
                .unwrap(),
            "PUT",
            "/team/Collection/kitrove-sync-v1/current.json",
            "95a72bbe3f7d2a2cd5472843a59f3622ce3f516d6b44e5d4079041e2936c3220",
            "content-length;content-type;host;if-none-match;x-amz-checksum-sha256;x-amz-expected-bucket-owner",
            Some(("if-none-match", "*")),
        ),
        (
            transport
                .put_request(
                    &key,
                    body,
                    &ConditionalWriteObservation::present("\"opaque-exact-fixture-etag\"").unwrap(),
                    &checksum,
                )
                .unwrap(),
            "PUT",
            "/team/Collection/kitrove-sync-v1/current.json",
            "f9f8322f65c3e2adb74c22118386f5d966112aebb52da27568f070dcdd557d97",
            "content-length;content-type;host;if-match;x-amz-checksum-sha256;x-amz-expected-bucket-owner",
            Some(("if-match", "\"opaque-exact-fixture-etag\"")),
        ),
    ];
    for (prepared, method, path, signature, names, specific) in cases {
        let request = prepared.request;
        assert!(request.method().as_str() == method);
        assert!(request.uri().path() == path);
        assert!(request.uri().scheme().is_none() && request.uri().authority().is_none());
        // Parse only fake query input in memory. Never render URI/headers on an assertion failure.
        let query: BTreeMap<_, _> =
            url::form_urlencoded::parse(request.uri().query().unwrap().as_bytes())
                .into_owned()
                .collect();
        assert!(
            query
                .get("X-Amz-Signature")
                .is_some_and(|value| value == signature)
        );
        assert!(
            query
                .get("X-Amz-SignedHeaders")
                .is_some_and(|value| value == names)
        );
        assert!(query.get("X-Amz-Credential").is_some_and(
            |value| value == "synthetic-control-access/20260101/us-east-1/s3/aws4_request"
        ));
        assert!(
            query
                .get("X-Amz-Security-Token")
                .is_some_and(|value| value == "synthetic-control/session+token=fixture")
        );
        assert!(
            query
                .get("X-Amz-Expires")
                .is_some_and(|value| value == "60")
        );
        assert!(
            header(request.headers(), "host").unwrap()
                == Some("example-bucket.s3.us-east-1.amazonaws.com")
        );
        assert!(
            header(request.headers(), "x-amz-expected-bucket-owner").unwrap()
                == Some("123456789012")
        );
        if let Some((name, value)) = specific {
            assert!(header(request.headers(), name).unwrap() == Some(value));
        }
        let expected_body: &[u8] = if method == "PUT" {
            assert!(header(request.headers(), "content-length").unwrap() == Some("16"));
            assert!(
                header(request.headers(), "content-type").unwrap()
                    == Some("application/octet-stream")
            );
            assert!(
                header(request.headers(), "x-amz-checksum-sha256").unwrap()
                    == Some(checksum.as_str())
            );
            body
        } else {
            b""
        };
        assert_eq!(prepared.upload_bytes, expected_body.len() as u64);
        assert!(
            futures::executor::block_on(request.into_body().collect())
                .unwrap()
                .to_bytes()
                .as_ref()
                == expected_body
        );
    }
    transport.end_operation();
    assert!(matches!(transport.get_request(&key), Err(Refusal::Denied)));
    assert!(transport.operation.borrow().is_none());
}
