//! Runner 通道的 canonical authority（RIV1-P2-02 / IR-05 整改）。
//!
//! 服务端**不信任**请求的 Host 头：签名 transcript 里的 `authority` 永远取自
//! 运维显式配置的 canonical authority（`SEM_RUNNER_PUBLIC_AUTHORITY`），
//! 请求 Host 必须与它**逐字节相同**，否则拒绝（`AUTHORITY_MISMATCH`）。
//!
//! 服务端不做任何大小写、端口、尾点或 IDNA 归一化——归一化是客户端与配置的
//! 责任，canonical form 的语法在这里唯一定义、可测试、无歧义：
//!
//! ```text
//! canonical_authority = host [ ":" port ]
//! host                = dns_name | ipv4_literal | "[" ipv6_literal "]"
//! dns_name            = label *( "." label )        ; 小写 A-label，无尾点
//! label               = ( [a-z0-9] / [a-z0-9-]*[a-z0-9] )  ; 1..=63 字符
//! ipv4_literal        = 点分十进制，无前导零
//! ipv6_literal        = RFC 5952 canonical form（小写、压缩）
//! port                = 1..=65535 的十进制，无前导零；**不得**是 scheme 默认端口 80/443
//! ```
//!
//! 为什么不做归一化：任何"宽松匹配 + 改写"规则（大小写不敏感、自动去默认
//! 端口、去尾点、IDNA 转换）都会让服务端签出一个与客户端实际发送字节不同
//! 的 authority，或在边界上产生实现差异。标准客户端（Rust `url`、.NET `Uri`）
//! 发出的 Host 本来就是这里定义的 canonical form；非 canonical 的 Host 一律
//! 拒绝，配置错误在启动期或第一个请求上立即暴露。

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// 最大长度：与 HTTP `Host` / `authority` 的常见上限一致。
const MAX_AUTHORITY_LEN: usize = 255;
/// RFC 1035：DNS 名字的文本表示上限 253 字符。
const MAX_DNS_NAME_LEN: usize = 253;
const MAX_DNS_LABEL_LEN: usize = 63;
/// http / https 的 scheme 默认端口。标准 URL 客户端会省略它们，
/// 配置里写了就永远匹配不上真实 Host，因此直接拒绝。
const SCHEME_DEFAULT_PORTS: [u16; 2] = [80, 443];

/// 已处于 canonical form 的 Runner 通道公网 authority。
///
/// 只能通过 [`CanonicalAuthority::parse`] 构造——任何非 canonical 的值都会被
/// 拒绝，因此持有该类型即保证字符串满足模块文档中的语法。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalAuthority(String);

/// 配置值不是 canonical form。`reason` 是稳定的、面向运维的说明，
/// 不回显敏感内容（authority 不是秘密，可以回显）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityError {
    pub value: String,
    pub reason: &'static str,
}

impl fmt::Display for AuthorityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid canonical authority {:?}: {}",
            self.value, self.reason
        )
    }
}

impl std::error::Error for AuthorityError {}

impl FromStr for CanonicalAuthority {
    type Err = AuthorityError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        CanonicalAuthority::parse(value)
    }
}

impl CanonicalAuthority {
    /// 校验配置值已是 canonical form；不做任何改写。
    pub fn parse(value: &str) -> Result<Self, AuthorityError> {
        let reject = |reason: &'static str| {
            Err(AuthorityError {
                value: value.to_string(),
                reason,
            })
        };

        if value.is_empty() {
            return reject("must not be empty");
        }
        if value.len() > MAX_AUTHORITY_LEN {
            return reject("must be at most 255 characters");
        }
        if !value.is_ascii() {
            return reject("must be ASCII (use IDNA A-labels / punycode for IDN)");
        }
        if value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        {
            return reject("must not contain whitespace or control characters");
        }
        // scheme / path / query / fragment / userinfo 一律不允许出现在 authority 里。
        if value
            .bytes()
            .any(|byte| matches!(byte, b'/' | b'?' | b'#' | b'@' | b'\\'))
        {
            return reject(
                "must be a bare host[:port] — no scheme, path, query, fragment or userinfo",
            );
        }

        let (host, port) = split_host_port(value)?;
        validate_host(host, value)?;
        if let Some(port) = port {
            validate_port(port, value)?;
        }
        Ok(Self(value.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// 请求 Host 值必须与配置**逐字节相同**。没有大小写、端口或尾点的宽容。
    pub fn matches_host(&self, host_header_value: &str) -> bool {
        self.0 == host_header_value
    }
}

impl fmt::Display for CanonicalAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn split_host_port(value: &str) -> Result<(&str, Option<&str>), AuthorityError> {
    let reject = |reason: &'static str| {
        Err(AuthorityError {
            value: value.to_string(),
            reason,
        })
    };

    if let Some(after_open) = value.strip_prefix('[') {
        // "[" ipv6 "]" [ ":" port ]
        let Some(close) = after_open.find(']') else {
            return reject("IPv6 literal must be bracketed: [address] or [address]:port");
        };
        let after = &after_open[close + 1..];
        let port = match after.strip_prefix(':') {
            None if after.is_empty() => None,
            Some(port) => Some(port),
            None => {
                return reject("only an optional :port may follow a bracketed IPv6 literal");
            }
        };
        return Ok((&value[..close + 2], port));
    }
    if value.contains(':') {
        // 未加方括号却出现多个冒号 = 裸 IPv6。
        let Some((host, port)) = value.rsplit_once(':') else {
            unreachable!("value contains ':'");
        };
        if host.contains(':') {
            return reject("IPv6 literal must be bracketed: [address] or [address]:port");
        }
        return Ok((host, Some(port)));
    }
    Ok((value, None))
}

fn validate_host(host: &str, full_value: &str) -> Result<(), AuthorityError> {
    let reject = |reason: &'static str| {
        Err(AuthorityError {
            value: full_value.to_string(),
            reason,
        })
    };

    if let Some(inner) = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        let address = Ipv6Addr::from_str(inner).map_err(|_| AuthorityError {
            value: full_value.to_string(),
            reason: "IPv6 literal must be a valid address without a zone id",
        })?;
        if address.to_string() != inner {
            return reject(
                "IPv6 literal must be in RFC 5952 canonical form (lowercase hex, zeros compressed)",
            );
        }
        // IPv4-embedded 形式（::a.b.c.d / ::ffff:a.b.c.d）的规范文本在不同
        // 实现间不一致（混合记法 vs 纯十六进制），直接排除以保持无歧义。
        // `::` 与 `::1` 是 unspecified/loopback，不属于 IPv4-compatible。
        let segments = address.segments();
        let ipv4_mapped =
            segments[..5].iter().all(|segment| *segment == 0) && segments[5] == 0xffff;
        let ipv4_compatible = segments[..6].iter().all(|segment| *segment == 0)
            && !(address.is_unspecified() || address.is_loopback());
        if ipv4_mapped || ipv4_compatible {
            return reject(
                "IPv4-embedded IPv6 literals are not allowed; use the IPv4 literal itself",
            );
        }
        return Ok(());
    }
    if let Ok(address) = Ipv4Addr::from_str(host) {
        if address.to_string() != host {
            return reject("IPv4 literal must be dotted decimal without leading zeros");
        }
        return Ok(());
    }
    // DNS 名字：小写 A-label。
    // 纯数字标签组合（如 127.0.0.001 / 123）会被浏览器与多数 URL 解析器当作
    // IPv4 寻址，绝不能作为 DNS 名字放行——只接受 canonical 点分十进制 IPv4。
    let all_numeric_labels = host
        .split('.')
        .all(|label| !label.is_empty() && label.bytes().all(|byte| byte.is_ascii_digit()));
    if all_numeric_labels {
        return reject("numeric hosts must be canonical dotted-decimal IPv4 without leading zeros");
    }
    if host.len() > MAX_DNS_NAME_LEN {
        return reject("DNS name must not exceed 253 characters");
    }
    for label in host.split('.') {
        if label.is_empty() {
            return reject("DNS name must not contain empty labels or a trailing dot");
        }
        if label.len() > MAX_DNS_LABEL_LEN {
            return reject("DNS label must be 1..=63 characters");
        }
        let canonical_label = label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-');
        if !canonical_label {
            return reject(
                "DNS labels must be lowercase A-labels of [a-z0-9-] and must not start or end with '-'",
            );
        }
    }
    Ok(())
}

fn validate_port(port: &str, full_value: &str) -> Result<(), AuthorityError> {
    let reject = |reason: &'static str| {
        Err(AuthorityError {
            value: full_value.to_string(),
            reason,
        })
    };

    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return reject("port must be decimal digits");
    }
    if port == "0" {
        return reject("port must be 1..=65535");
    }
    if port.len() > 5 || port.starts_with('0') {
        return reject("port must not have leading zeros");
    }
    let Ok(number) = port.parse::<u16>() else {
        return reject("port must be 1..=65535");
    };
    if SCHEME_DEFAULT_PORTS.contains(&number) {
        return reject("scheme default ports 80/443 must be omitted (standard clients elide them)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(value: &str) {
        let parsed =
            CanonicalAuthority::parse(value).unwrap_or_else(|err| panic!("{value:?}: {err}"));
        assert_eq!(parsed.as_str(), value, "parse must never rewrite the value");
    }

    fn err(value: &str, reason_fragment: &str) {
        let error = CanonicalAuthority::parse(value).expect_err(&format!("{value:?}"));
        assert!(
            error.reason.contains(reason_fragment),
            "{value:?}: expected reason containing {reason_fragment:?}, got {:?}",
            error.reason
        );
        assert_eq!(error.value, value);
    }

    #[test]
    fn accepts_canonical_dns_ipv4_ipv6_with_and_without_port() {
        ok("sem.example.net");
        ok("sem.example.net:8443");
        ok("sem-internal");
        ok("sem.internal:8080");
        ok("localhost:8080");
        ok("127.0.0.1:8080");
        ok("[::1]:8080");
        ok("[2001:db8::1]");
        ok("xn--bcher-kva.example");
        ok("a-b1.c2-d3.example");
    }

    #[test]
    fn rejects_non_canonical_forms() {
        err("", "empty");
        err("SEM.Example.NET", "lowercase A-labels");
        err("sem.example.net.", "trailing dot");
        err("https://sem.example.net", "no scheme");
        err("sem.example.net:8443/", "no scheme");
        err("sem.example.net?x=1", "no scheme");
        err("sem.example.net#f", "no scheme");
        err("user@sem.example.net", "no scheme");
        err(" sem.example.net", "whitespace");
        err("sem.example.net ", "whitespace");
        err("sem example.net", "whitespace");
        err("sem.example.net\u{1}", "control");
        err("sem.example.net:443", "default ports");
        err("sem.example.net:80", "default ports");
        err("sem.example.net:0", "1..=65535");
        err("sem.example.net:65536", "1..=65535");
        err("sem.example.net:08080", "leading zeros");
        err("sem.example.net:", "decimal digits");
        err("sem.example.net:abc", "decimal digits");
        err("sem.example.net:8443:1", "bracketed");
        err("-bad.example.net", "lowercase A-labels");
        err("bad-.example.net", "lowercase A-labels");
        err("sem..example.net", "empty labels");
        err("sem_example.net", "lowercase A-labels");
        err("bücher.example", "ASCII");
        err("::1", "bracketed");
        err("[::1", "bracketed");
        err("[::1]x", "bracketed IPv6 literal");
        err("[0:0:0:0:0:0:0:1]", "RFC 5952");
        err("[FE80::1]", "RFC 5952");
        err("[fe80::1%eth0]", "zone id");
        err("127.0.0.001:8080", "without leading zeros");
    }

    #[test]
    fn rejects_oversized_values() {
        let long_label = "a".repeat(64);
        err(&long_label, "1..=63");
        // 51 个 4 字符 label + 50 个点 = 254 字符 > 253。
        let long_name = std::iter::repeat_n("aaaa", 51)
            .collect::<Vec<_>>()
            .join(".");
        assert_eq!(long_name.len(), 254);
        err(&long_name, "253");
        let oversized = "a".repeat(300);
        err(&oversized, "255");
    }

    #[test]
    fn host_match_is_byte_exact() {
        let authority = CanonicalAuthority::parse("sem.example.net:8443").unwrap();
        assert!(authority.matches_host("sem.example.net:8443"));
        // 大小写、显式/省略端口、尾点、空白都不宽容。
        assert!(!authority.matches_host("SEM.example.net:8443"));
        assert!(!authority.matches_host("sem.example.net"));
        assert!(!authority.matches_host("sem.example.net:8443."));
        assert!(!authority.matches_host("sem.example.net:8443 "));
        let bare = CanonicalAuthority::parse("sem.example.net").unwrap();
        assert!(bare.matches_host("sem.example.net"));
        assert!(
            !bare.matches_host("sem.example.net:443"),
            "显式默认端口不算 canonical"
        );
    }

    #[test]
    fn error_display_is_operator_facing_and_from_str_round_trips() {
        let error = CanonicalAuthority::parse("Bad Authority").unwrap_err();
        let shown = error.to_string();
        assert!(shown.contains("Bad Authority"), "{shown}");
        assert!(shown.contains("whitespace"), "{shown}");
        let parsed: CanonicalAuthority = "sem.example.net:8443".parse().unwrap();
        assert_eq!(parsed.to_string(), "sem.example.net:8443");
    }

    /// 共享 fixture 的 canonical-authority 向量：与
    /// `scripts/validate_sem_runner_authority.py` 的独立实现使用同一份数据，
    /// 两侧必须对每个向量给出相同的裁决。
    #[test]
    fn shared_fixture_authority_vectors_agree_with_this_implementation() {
        let fixtures: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/protocol/fixtures/runner-identity-v1-fixtures.json"
        ))
        .unwrap();
        let authority = &fixtures["authority"];
        assert_eq!(
            authority["match_rule"], "byte-identical",
            "match 规则变更必须同步修改本测试与协议文档"
        );
        let valid = authority["valid"].as_array().expect("authority.valid");
        assert!(valid.len() >= 10, "authority.valid 向量过少");
        for value in valid {
            let value = value.as_str().unwrap();
            ok(value);
        }
        let invalid = authority["invalid"].as_array().expect("authority.invalid");
        assert!(invalid.len() >= 30, "authority.invalid 向量过少");
        for vector in invalid {
            let value = vector["value"].as_str().unwrap();
            let reason = vector["reason"].as_str().unwrap();
            assert!(!reason.is_empty());
            let error = CanonicalAuthority::parse(value)
                .expect_err(&format!("fixture marks {value:?} invalid ({reason})"));
            assert_eq!(error.value, value);
            assert!(!error.reason.is_empty(), "{value:?}: {error}");
        }
    }
}
