//! Conservative bounded S3 control response parsing. Actual provider lexical
//! response compatibility remains a separate acceptance gate.
use std::collections::BTreeMap;

use xmlparser::{ElementEnd, StrSpan, Token, Tokenizer};

use super::{Refusal, Result};

pub(super) const MAX_XML_BYTES: u64 = 8192;
const LIST_NAMESPACE: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

fn next_token<'a>(tokens: &mut Tokenizer<'a>) -> Result<Option<Token<'a>>> {
    tokens.next().transpose().map_err(|_| Refusal::Invalid)
}

fn structural_token<'a>(tokens: &mut Tokenizer<'a>) -> Result<Option<Token<'a>>> {
    loop {
        let token = next_token(tokens)?;
        match token {
            Some(Token::Text { text, .. })
                if text
                    .as_str()
                    .bytes()
                    .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n')) => {}
            _ => return Ok(token),
        }
    }
}

fn require_open(tokens: &mut Tokenizer<'_>) -> Result<()> {
    if matches!(
        next_token(tokens)?,
        Some(Token::ElementEnd {
            end: ElementEnd::Open,
            ..
        })
    ) {
        Ok(())
    } else {
        Err(Refusal::Invalid)
    }
}

// The tokenizer can expose an empty prefix for a malformed leading colon.
// Check exact source offsets in addition to the structured prefix.
fn unqualified(
    prefix: StrSpan<'_>,
    local: StrSpan<'_>,
    span: StrSpan<'_>,
    leading_bytes: usize,
) -> bool {
    prefix.as_str().is_empty() && local.start() == span.start() + leading_bytes
}

fn require_close(tokens: &mut Tokenizer<'_>, name: &str) -> Result<()> {
    if matches!(next_token(tokens)?, Some(Token::ElementEnd { end: ElementEnd::Close(prefix, local), span }) if unqualified(prefix, local, span, 2) && local.as_str() == name)
    {
        Ok(())
    } else {
        Err(Refusal::Invalid)
    }
}

fn fields<'a>(
    body: &'a [u8],
    root_name: &str,
    namespace: Option<&str>,
    allowed: &[&str],
) -> Result<BTreeMap<&'a str, &'a str>> {
    if body.len() as u64 > MAX_XML_BYTES {
        return Err(Refusal::Limit);
    }
    let xml = std::str::from_utf8(body).map_err(|_| Refusal::Invalid)?;
    if xml.starts_with('\u{feff}') {
        return Err(Refusal::Invalid);
    }
    let mut tokens = Tokenizer::from(xml);
    let mut root = structural_token(&mut tokens)?;
    if let Some(Token::Declaration {
        version,
        encoding,
        standalone,
        ..
    }) = root
    {
        if version.as_str() != "1.0"
            || encoding.is_some_and(|value| value.as_str() != "UTF-8")
            || standalone.is_some()
        {
            return Err(Refusal::Invalid);
        }
        root = structural_token(&mut tokens)?;
    }
    if !matches!(root, Some(Token::ElementStart { prefix, local, span }) if unqualified(prefix, local, span, 1) && local.as_str() == root_name)
    {
        return Err(Refusal::Invalid);
    }
    if let Some(namespace) = namespace {
        let Some(Token::Attribute {
            prefix,
            local,
            value,
            span,
        }) = next_token(&mut tokens)?
        else {
            return Err(Refusal::Invalid);
        };
        if !unqualified(prefix, local, span, 0)
            || local.as_str() != "xmlns"
            || value.as_str() != namespace
        {
            return Err(Refusal::Invalid);
        }
    }
    require_open(&mut tokens)?;
    let mut found = BTreeMap::new();
    loop {
        match structural_token(&mut tokens)? {
            Some(Token::ElementStart {
                prefix,
                local,
                span,
            }) if unqualified(prefix, local, span, 1) => {
                let name = local.as_str();
                if !allowed.contains(&name) || found.contains_key(name) {
                    return Err(Refusal::Invalid);
                }
                require_open(&mut tokens)?;
                let value = match next_token(&mut tokens)? {
                    Some(Token::Text { text, .. }) if !text.as_str().contains('&') => text.as_str(),
                    _ => return Err(Refusal::Invalid),
                };
                require_close(&mut tokens, name)?;
                found.insert(name, value);
            }
            Some(Token::ElementEnd {
                end: ElementEnd::Close(prefix, local),
                span,
            }) if unqualified(prefix, local, span, 2) && local.as_str() == root_name => {
                if structural_token(&mut tokens)?.is_some() {
                    return Err(Refusal::Invalid);
                }
                return Ok(found);
            }
            _ => return Err(Refusal::Invalid),
        }
    }
}

pub(super) fn verify_empty_list(body: &[u8], bucket: &str, prefix: &str) -> Result<()> {
    // The canonical namespace uses only unreserved ASCII and slashes. The
    // uppercase percent-encoded slash echo is provisional until provider
    // conformance is confirmed; other encodings fail closed in this prototype.
    let encoded_prefix = prefix.replace('/', "%2F");
    let expected = BTreeMap::from([
        ("Name", bucket),
        ("Prefix", encoded_prefix.as_str()),
        ("EncodingType", "url"),
        ("MaxKeys", "1"),
        ("KeyCount", "0"),
        ("IsTruncated", "false"),
    ]);
    let found = fields(
        body,
        "ListBucketResult",
        Some(LIST_NAMESPACE),
        &[
            "Name",
            "Prefix",
            "EncodingType",
            "MaxKeys",
            "KeyCount",
            "IsTruncated",
        ],
    )?;
    if found == expected {
        Ok(())
    } else {
        Err(Refusal::Invalid)
    }
}

pub(super) fn verify_missing_key(body: &[u8], bucket: &str, key: &str) -> Result<()> {
    let found = fields(
        body,
        "Error",
        None,
        &["Code", "Key", "Resource", "Message", "RequestId", "HostId"],
    )?;
    let resource = format!("/{bucket}/{key}");
    if found.get("Code") != Some(&"NoSuchKey")
        || (!found.contains_key("Key") && !found.contains_key("Resource"))
        || found.get("Key").is_some_and(|value| *value != key)
        || found
            .get("Resource")
            .is_some_and(|value| *value != resource.as_str())
    {
        return Err(Refusal::Unverified);
    }
    // Opaque error details are never rendered or retained as diagnostic text.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_such_key_requires_exact_single_identity_and_closed_code() {
        let key = "team/kitrove-sync-v1/current.json";
        let bucket = "fixture-bucket";
        for identity in [
            format!("<Key>{key}</Key>"),
            format!("<Resource>/{bucket}/{key}</Resource>"),
            format!("<Key>{key}</Key><Resource>/{bucket}/{key}</Resource>"),
        ] {
            let xml = format!(
                "<Error><Code>NoSuchKey</Code>{identity}<Message>opaque</Message><RequestId>opaque</RequestId></Error>"
            );
            assert!(verify_missing_key(xml.as_bytes(), bucket, key).is_ok());
        }
        for unsafe_xml in [
            "<Code>NoSuchBucket</Code><Key>team/kitrove-sync-v1/current.json</Key>",
            "<Code>NoSuchKey</Code>",
            "<Code>NoSuchKey</Code><Key>wrong</Key>",
            "<Code>NoSuchKey</Code><Key>team/kitrove-sync-v1/current.json</Key><Resource>/wrong/key</Resource>",
            "<Code>NoSuchKey</Code><Code>NoSuchKey</Code><Key>team/kitrove-sync-v1/current.json</Key>",
            "<:Code>NoSuchKey</:Code><Key>team/kitrove-sync-v1/current.json</Key>",
            "<Code>NoSuchKey</Code><Key>team/kitrove-sync-v1/current&#46;json</Key>",
        ] {
            let xml = format!("<Error>{unsafe_xml}</Error>");
            assert!(verify_missing_key(xml.as_bytes(), bucket, key).is_err());
        }
    }

    #[test]
    fn empty_list_retains_strict_wire_authority() {
        let prefix = "team/Collection/kitrove-sync-v1/";
        let good = format!(
            "<ListBucketResult xmlns=\"{LIST_NAMESPACE}\"><Name>fixture-bucket</Name><Prefix>team%2FCollection%2Fkitrove-sync-v1%2F</Prefix><EncodingType>url</EncodingType><MaxKeys>1</MaxKeys><KeyCount>0</KeyCount><IsTruncated>false</IsTruncated></ListBucketResult>"
        );
        assert!(verify_empty_list(good.as_bytes(), "fixture-bucket", prefix).is_ok());
        for (original, replacement) in [
            ("<KeyCount>0</KeyCount>", "<KeyCount>1</KeyCount>"),
            ("<IsTruncated>false</IsTruncated>", ""),
            (
                "<IsTruncated>false</IsTruncated>",
                "<IsTruncated>false</IsTruncated><NextContinuationToken>more</NextContinuationToken>",
            ),
            ("<Name>", "<:Name>"),
            ("team%2F", "team%2f"),
            (
                "<MaxKeys>1</MaxKeys>",
                "<MaxKeys>1</MaxKeys><MaxKeys>1</MaxKeys>",
            ),
            ("fixture-bucket", "wrong-bucket"),
        ] {
            let mutated = good.replace(original, replacement);
            assert!(verify_empty_list(mutated.as_bytes(), "fixture-bucket", prefix).is_err());
        }
    }
}
