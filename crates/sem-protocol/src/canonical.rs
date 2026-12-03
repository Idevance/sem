//! 限定值域的 RFC 8785（JCS）canonical JSON 序列化。
//!
//! Runner 通道签名 transcript 只使用 ASCII 字符串与 ≤ 2^53 的无符号整数
//! （UUID、base64、unix 秒），在该值域内：
//! - 对象键排序：serde_json 默认 `BTreeMap` = code-point 序 = ASCII 的
//!   UTF-16 码元序（RFC 8785 §3.2.3），本模块拒绝非 ASCII 键以保住该等价；
//! - 分隔符：`,` / `:` 无空白（§3.2.1）；
//! - 字符串转义：serde_json 仅转义 `"`、`\`、控制字符（`\b \t \n \f \r` 或
//!   `\u00xx` 小写十六进制），非 ASCII 原样输出 UTF-8（§3.2.2）；
//! - 数字：整数按十进制输出（§3.2.2.3），本模块拒绝浮点与 > 2^53 的整数
//!   （ES6 double 序列化歧义域）。
//!
//! 因此「限定值域内」输出即 RFC 8785 输出；值域外的输入 fail-closed。

use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalJsonError(pub String);

const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991; // 2^53 - 1

/// 校验值域并输出 canonical 字节。`serde_json` 的 `Value` 对象即
/// `BTreeMap`（键已排序），本模块只需做值域守卫。
pub fn canonical_json(value: &Value) -> Result<Vec<u8>, CanonicalJsonError> {
    validate(value)?;
    serde_json::to_vec(value).map_err(|e| CanonicalJsonError(e.to_string()))
}

fn validate(value: &Value) -> Result<(), CanonicalJsonError> {
    match value {
        Value::Object(map) => {
            for (key, nested) in map {
                if !key.is_ascii() {
                    return Err(CanonicalJsonError(format!(
                        "object key is not ASCII: {key:?}"
                    )));
                }
                validate(nested)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate(item)?;
            }
            Ok(())
        }
        Value::Number(number) => {
            if let Some(u) = number.as_u64() {
                if u > MAX_SAFE_INTEGER {
                    return Err(CanonicalJsonError(format!("integer exceeds 2^53-1: {u}")));
                }
                Ok(())
            } else if number.as_i64().is_some() {
                Err(CanonicalJsonError(
                    "negative integers are outside the transcript domain".into(),
                ))
            } else {
                Err(CanonicalJsonError(
                    "floats are outside the transcript domain".into(),
                ))
            }
        }
        Value::String(_) | Value::Bool(_) | Value::Null => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn restricted_domain_serialization_is_canonical() {
        let value = json!({
            "zebra": 1,
            "alpha": "b",
            "nested": { "b": [1, 2], "a": null },
            "num": 1795608000u64,
        });
        let canonical = String::from_utf8(canonical_json(&value).unwrap()).unwrap();
        assert_eq!(
            canonical,
            r#"{"alpha":"b","nested":{"a":null,"b":[1,2]},"num":1795608000,"zebra":1}"#
        );
    }

    #[test]
    fn key_order_matches_jcs_byte_sort() {
        let value = json!({ "b": 1, "a": 2, "A": 3, "Z": 4, "aa": 5, "a_b": 6 });
        let canonical = String::from_utf8(canonical_json(&value).unwrap()).unwrap();
        // ASCII 字节序："A"(0x41) < "Z"(0x5A) < "a"(0x61) < "a_b"('_'=0x5F) < "aa" < "b"
        assert_eq!(canonical, r#"{"A":3,"Z":4,"a":2,"a_b":6,"aa":5,"b":1}"#);
    }

    #[test]
    fn string_escaping_matches_jcs() {
        let value =
            json!({ "quote": "\"back\\slash", "ctrl": "\u{0001}\u{001f}\t\n", "utf8": "é中" });
        let canonical = String::from_utf8(canonical_json(&value).unwrap()).unwrap();
        assert_eq!(
            canonical,
            "{\"ctrl\":\"\\u0001\\u001f\\t\\n\",\"quote\":\"\\\"back\\\\slash\",\"utf8\":\"é中\"}"
        );
    }

    #[test]
    fn domain_violations_fail_closed() {
        assert!(
            canonical_json(&json!({ "k": 1.5 })).is_err(),
            "float rejected"
        );
        assert!(
            canonical_json(&json!({ "k": -1 })).is_err(),
            "negative rejected"
        );
        assert!(
            canonical_json(&json!({ "k": 9_007_199_254_740_992u64 })).is_err(),
            "integer > 2^53-1 rejected"
        );
        assert!(
            canonical_json(&json!({ "ké": 1 })).is_err(),
            "non-ASCII key rejected"
        );
    }

    #[test]
    fn max_safe_integer_is_allowed() {
        let value = json!({ "n": 9_007_199_254_740_991u64 });
        assert_eq!(
            String::from_utf8(canonical_json(&value).unwrap()).unwrap(),
            r#"{"n":9007199254740991}"#
        );
    }
}
