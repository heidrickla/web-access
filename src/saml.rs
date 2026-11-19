//! SAML 2.0 sign-in: the proxy as a service provider for the site's identity provider (ADFS, Entra
//! ID). Service-provider-initiated Web SSO only: the AuthnRequest leaves by the HTTP-Redirect
//! binding and the Response returns by the HTTP-POST binding.
//!
//! | Accepted | Refused |
//! |---|---|
//! | a Response to a request this proxy issued to the same browser, used once | IdP-initiated responses, replays |
//! | one Assertion, signed by a certificate in the IdP metadata | EncryptedAssertion, an unsigned Assertion |
//! | exclusive c14n, RSA-SHA256/384/512, SHA-256/384/512 digests | other algorithms and transforms, comments, DTDs |
//! | RSA signing keys of `MIN_RSA_BITS` to `MAX_RSA_BITS` (2048 to 8192) bits | smaller RSA keys and other key types, at start |
//! | one signature each on the Response and the Assertion, of one exact shape | anything else in or beside a signature |
//! | responses up to `MAX_RESPONSE_BYTES` (256 KiB), `MAX_ATTRIBUTES` (64) attributes an element, `MAX_NAMESPACES_IN_SCOPE` (64) namespaces in scope | larger, before a signature is read |
//!
//! The account is the directory account whose objectSid the assertion's SID attribute names, read
//! with the service account. A name is never matched: the site's domains share short names.

use crate::config::SamlConfig;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bergshamra_dsig::verify::verify_all_document;
use bergshamra_dsig::{C14nBudget, DsigContext, VerifyResult};
use bergshamra_keys::KeysManager;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::HashMap;
use std::io::Write;
use std::sync::Mutex;
use uppsala::{Document, NodeId, NodeKind};

const NS_ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const NS_METADATA: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const NS_DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const BINDING_REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const BINDING_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const SIGNATURE_METHODS: &[&str] = &[
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
];
const DIGEST_METHODS: &[&str] = &[
    "http://www.w3.org/2001/04/xmlenc#sha256",
    "http://www.w3.org/2001/04/xmldsig-more#sha384",
    "http://www.w3.org/2001/04/xmlenc#sha512",
];

/// The cookie that ties a response to the browser that started the sign-in.
pub const FLOW_COOKIE: &str = "wa_saml";
/// How long a started sign-in may take at the identity provider.
pub const FLOW_SECS: i64 = 300;
/// Spent request and assertion IDs held at once; past it sign-ins are refused until some expire.
const MAX_SPENT: usize = 100_000;
/// The largest decoded response read. Identity providers send a few KB to tens of KB: one
/// assertion, a certificate or two, the claims of one relying party. Entra ID sends at most 150
/// groups in a SAML token, and a thousand group SIDs from AD FS are about 100 KB.
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
/// Element nesting a response or metadata document may have.
const MAX_DEPTH: u32 = 64;
/// Attributes, namespace declarations included, on one element. uppsala checks each attribute
/// against the element's earlier ones by a scan; SAML elements carry fewer than twenty.
const MAX_ATTRIBUTES: usize = 64;
/// Namespace declarations in scope at once. uppsala resolves each prefixed name by a scan of
/// them; responses and metadata have about ten.
const MAX_NAMESPACES_IN_SCOPE: usize = 64;
/// Prefixes in an InclusiveNamespaces PrefixList, and the longest one. Exclusive c14n takes each
/// listed prefix at every element it renders; identity providers list xs or xsd, or nothing.
const MAX_INCLUSIVE_PREFIXES: usize = 8;
const MAX_PREFIX_BYTES: usize = 64;
/// The longest namespace URI a declaration may bind. SAML's and XML-DSig's are 34 to 41 bytes, the
/// longest in the fixtures (AD FS, Entra ID and Keycloak included) is 41, and the WS-Federation
/// ones in Entra's metadata are 53. uppsala copies a URI written with a character reference onto
/// every element and attribute in its scope, and exclusive c14n writes a URI again on each element
/// that uses its prefix, so this bounds each copy.
const MAX_NAMESPACE_URI_BYTES: usize = 256;
/// Canonical bytes the signatures of a response may produce: `C14N_BYTES_PER_BYTE` per byte of the
/// response plus `C14N_BASE_BYTES` (see `c14n_budget`). Derived, not fitted to the fixtures:
/// - A response is canonicalized at most twice, under the Response's signature and again under the
///   Assertion's; each SignedInfo is a few hundred bytes, inside the base.
/// - In one canonicalization an element comes out at most as long as it went in, plus the end tag
///   of a self-closed element, plus a declaration of each namespace it uses that no rendered
///   ancestor declared. Escaping adds at most 4 per byte, a `>` in text becoming `&gt;`, in any
///   form identity providers write; the most, 6, is a `"` in a single-quoted attribute value
///   becoming `&quot;` (`C14N_MAX_GROWTH` in the tests), and a response made of that is refused
///   at the budget.
/// - The shortest element identity providers write that needs a declaration again is a null value
///   in SimpleSAMLphp's form, xsi declared on the Assertion: `<AttributeValue xsi:nil="true"/>`,
///   32 bytes unprefixed, comes out as 102 with xsi's 54-byte declaration and its end tag. That is
///   3.2 per byte, 6.4 under two signatures, and a response of nothing but `>` text is 8.
///
/// 10 is over all of these. Measured: a both-signed response of nothing but such null values,
/// 6.2 (`the_worst_form_identity_providers_write_fits_the_budget`); the SimpleSAMLphp fixture,
/// 2,500 typed and 1,500 null values in 249 KB with xs in the PrefixList, 4.0; every other
/// fixture, Keycloak's capture included, at most 1.3
/// (`identity_providers_responses_canonicalize_well_inside_the_budget`). At `MAX_RESPONSE_BYTES`
/// the budget is 2,637,824 bytes.
const C14N_BYTES_PER_BYTE: usize = 10;
const C14N_BASE_BYTES: usize = 16 * 1024;
/// Bytes of response for each node the parse admits: a response of `len` bytes may have at most
/// `len / BYTES_PER_NODE + 1` elements, text runs and other nodes. uppsala keeps a node in 216
/// bytes, and its densest form, `<a/>x`, is two nodes in five bytes, 86.4 bytes per byte of input;
/// below 256 KiB it reserves room for one node per 40 bytes and doubles, so the arena could reach
/// 172.8 per byte. With the cap it reserves the cap once and never grows: 216 / 6, 36 per byte.
/// The densest form identity providers write is an empty value on a line of its own,
/// `<AttributeValue/>` and a line break, two nodes in 18 bytes, one per 9; SimpleSAMLphp's null
/// value, `<AttributeValue xsi:nil="true"/>`, is one per 16.5, and the fixtures are at most one per
/// 38, SimpleSAMLphp's (`identity_providers_write_far_fewer_nodes_than_the_cap`).
const BYTES_PER_NODE: usize = 6;
/// Responses checked at once, each on a blocking thread, so senders cannot hold the runtime.
pub const CHECKS_AT_ONCE: usize = 2;
/// Responses that may wait for a check; more are turned away at once, so the bound holds whatever
/// a check takes. Sign-ins come at the pace of people. In a release build on buildbox (4 vCPU,
/// 2026-11-18) the slowest of 20 checks took 12.3 to 14.6 ms for the SimpleSAMLphp fixture and
/// 22.8 to 23.75 ms for the c14n amplification form over two runs (`how_long_a_check_takes`), so a
/// full queue clears in about 190 ms.
pub const CHECKS_WAITING: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum SamlError {
    #[error("identity provider metadata: {0}")]
    Metadata(String),
    /// What the user and the activity log are told.
    #[error("{0}")]
    Refused(String),
    /// Refused for now, with nothing spent: the same response can pass when it comes again.
    #[error("{0}")]
    Busy(String),
}

/// Why a response that passed was not spent: its request's deadline had passed first.
pub const LATE: &str = "the sign-in took too long to check; try again";

/// Characters of untrusted text `quoted` keeps.
const QUOTED_CHARS: usize = 100;
/// The longest `quoted` returns, 1,034 bytes: its opening and closing quotes, `QUOTED_CHARS`
/// characters each escaped to at most 10 bytes (`\u{10ffff}`), and the note of the length cut
/// off, `... (` and ` bytes)` around at most 20 digits. The tests hold it to that.
pub const QUOTED_MAX_BYTES: usize = 2 + QUOTED_CHARS * 10 + 5 + 20 + 7;

/// The longest refusal `accept` gives, 3,614 bytes: its own words, at most 256 bytes, at most
/// three pieces of quoted input, and at most one setting it names (the assertion consumer's
/// address, this proxy's entity ID or the SID attribute), each held to
/// `config::SETTING_MAX_BYTES` at load. The tests hold every refusal that quotes input to it, at
/// the longest settings.
pub const REFUSAL_MAX_BYTES: usize = 3 * QUOTED_MAX_BYTES + 256 + crate::config::SETTING_MAX_BYTES;

/// The most signing certificates the identity provider's metadata may pin, 4: each response is
/// checked against every one, so the check's time grows with them. A key rollover pins two.
pub const MAX_SIGNING_CERTS: usize = 4;

/// Whether `quoted` writes `c` as it is: printable ASCII, less the quote and the backslash that
/// would end or confuse the quote. Everything else, control, format, separator, bidirectional and
/// tag characters and every letter outside ASCII, is written as `\u{..}`: a list of what passes
/// cannot miss a character the way a list of what is escaped can.
fn kept_as_is(c: char) -> bool {
    matches!(c, ' '..='~') && c != '"' && c != '\\'
}

/// Text from outside, for an error or a log line: in quotes, its first `QUOTED_CHARS` characters,
/// each written as it is or as `\u{..}` (see `kept_as_is`), then its length when longer. Refusals
/// are kept in the audit log for `audit_days`, so text a sender wrote never goes there whole.
pub fn quoted(text: &str) -> String {
    let mut out = String::from("\"");
    for (i, c) in text.chars().enumerate() {
        if i == QUOTED_CHARS {
            out.push_str(&format!("\"... ({} bytes)", text.len()));
            return out;
        }
        if kept_as_is(c) {
            out.push(c);
        } else {
            out.extend(c.escape_unicode());
        }
    }
    out.push('"');
    out
}

fn refuse<T>(why: impl Into<String>) -> Result<T, SamlError> {
    Err(SamlError::Refused(why.into()))
}

/// What the identity provider's metadata says, as far as sign-in needs it.
#[derive(Debug, Clone)]
pub struct Idp {
    pub entity_id: String,
    /// The single sign-on endpoint for the Redirect binding.
    pub sso_url: String,
    /// DER certificates it signs with: two during a certificate rollover.
    pub certs: Vec<Vec<u8>>,
}

/// A response that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// In the form `directory::canonical_sid` gives.
    pub sid: String,
    pub name_id: Option<String>,
}

impl Verified {
    /// Who the activity log says signed in: the identity provider's name for the user, quoted.
    pub fn who(&self) -> String {
        quoted(self.name_id.as_deref().unwrap_or(&self.sid))
    }
}

pub struct ServiceProvider {
    pub idp: Idp,
    pub entity_id: String,
    pub acs_url: String,
    sid_attribute: String,
    skew: i64,
    /// Signs the flow cookie. New at every start, so a restart ends sign-ins in progress.
    flow_key: hmac::Key,
    /// Request IDs answered and assertion IDs consumed, until they could no longer be accepted.
    spent: Mutex<HashMap<String, i64>>,
    /// A fixed clock, so a route test can present the fixtures within their validity.
    #[cfg(test)]
    pub test_now: Option<i64>,
}

/// The canonical bytes the signatures of a response of `len` bytes may produce.
fn c14n_budget(len: usize) -> usize {
    len.saturating_mul(C14N_BYTES_PER_BYTE)
        .saturating_add(C14N_BASE_BYTES)
}

/// The XML parser for anything from outside: no DTD, bounded depth, and bounded attributes per
/// element and namespaces in scope, so its scans cost at most a constant per byte. It keeps at most
/// the input's length in strings it decoded or copied: a decoded value is never longer than what it
/// was decoded from, so only copies of a namespace URI written with a reference can pass it. It has
/// at most one node per `BYTES_PER_NODE` bytes, so its arena is reserved once, in proportion to the
/// input, whatever the input's shape.
fn parse(xml: &str) -> Result<Document<'_>, String> {
    uppsala::Parser::new()
        .with_max_nodes(xml.len() / BYTES_PER_NODE + 1)
        .with_forbid_dtd(true)
        .with_max_depth(MAX_DEPTH)
        .with_max_attributes(MAX_ATTRIBUTES)
        .with_max_namespace_bindings(MAX_NAMESPACES_IN_SCOPE)
        .with_max_namespace_uri_bytes(MAX_NAMESPACE_URI_BYTES)
        .with_max_retained_bytes(xml.len())
        .parse(xml)
        .map_err(|e| e.to_string())
}

fn is(doc: &Document<'_>, id: NodeId, ns: &str, local: &str) -> bool {
    doc.element(id)
        .is_some_and(|e| e.matches_name_ns(ns, local))
}

fn child_elements(doc: &Document<'_>, id: NodeId) -> Vec<NodeId> {
    doc.children(id)
        .into_iter()
        .filter(|c| doc.element(*c).is_some())
        .collect()
}

fn children_named(doc: &Document<'_>, id: NodeId, ns: &str, local: &str) -> Vec<NodeId> {
    child_elements(doc, id)
        .into_iter()
        .filter(|c| is(doc, *c, ns, local))
        .collect()
}

/// The child with this name; refused when there are several.
fn one_child(
    doc: &Document<'_>,
    id: NodeId,
    ns: &str,
    local: &str,
) -> Result<Option<NodeId>, SamlError> {
    let found = children_named(doc, id, ns, local);
    if found.len() > 1 {
        return refuse(format!("more than one {local} where one is allowed"));
    }
    Ok(found.first().copied())
}

fn required_child(
    doc: &Document<'_>,
    id: NodeId,
    ns: &str,
    local: &str,
) -> Result<NodeId, SamlError> {
    match one_child(doc, id, ns, local)? {
        Some(c) => Ok(c),
        None => refuse(format!("no {local} element")),
    }
}

/// An attribute without a namespace prefix. A prefixed one of the same local name is not it.
fn attr<'d>(doc: &'d Document<'_>, id: NodeId, name: &str) -> Option<&'d str> {
    doc.element(id)?
        .attributes
        .iter()
        .find(|a| a.name.namespace_uri.is_none() && *a.name.local_name == *name)
        .map(|a| &*a.value)
}

/// An element's text, which must be text alone: an element or comment inside it would let the
/// text the signature covers differ from the text read.
fn text(doc: &Document<'_>, id: NodeId) -> Result<String, SamlError> {
    let mut out = String::new();
    for c in doc.children(id) {
        match doc.node_kind(c) {
            Some(NodeKind::Text(t)) | Some(NodeKind::CData(t)) => out.push_str(t),
            _ => return refuse("an element holds more than text where text is expected"),
        }
    }
    Ok(out.trim().to_owned())
}

/// No comments and no processing instructions anywhere: no identity provider sends them, and a
/// comment is dropped by exclusive canonicalization, so it can change what is read without
/// changing what is signed.
fn plain(doc: &Document<'_>) -> Result<(), SamlError> {
    for n in doc.descendants(doc.root()) {
        if matches!(
            doc.node_kind(n),
            Some(NodeKind::Comment(_)) | Some(NodeKind::ProcessingInstruction(_))
        ) {
            return refuse("the response carries comments or processing instructions");
        }
    }
    Ok(())
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

// ---- time -----------------------------------------------------------------------------------

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = (i64::from(m) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = yoe + era * 400;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `YYYY-MM-DDThh:mm:ss[.fraction]Z` to Unix seconds. SAML times are UTC and carry no offset.
pub fn parse_instant(s: &str) -> Option<i64> {
    let (date, time) = s.strip_suffix('Z')?.split_once('T')?;
    let time = match time.split_once('.') {
        Some((t, frac)) if !frac.is_empty() && frac.bytes().all(|b| b.is_ascii_digit()) => t,
        Some(_) => return None,
        None => time,
    };
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    let d: Vec<&str> = date.split('-').collect();
    let t: Vec<&str> = time.split(':').collect();
    if d.len() != 3 || !digits(d[0], 4) || !digits(d[1], 2) || !digits(d[2], 2) {
        return None;
    }
    if t.len() != 3 || !t.iter().all(|p| digits(p, 2)) {
        return None;
    }
    let (y, m, day): (i64, u32, u32) = (d[0].parse().ok()?, d[1].parse().ok()?, d[2].parse().ok()?);
    let (h, mi, sec): (i64, i64, i64) =
        (t[0].parse().ok()?, t[1].parse().ok()?, t[2].parse().ok()?);
    if !(1..=12).contains(&m) || h > 23 || mi > 59 || sec > 59 {
        return None;
    }
    let days = days_from_civil(y, m, day);
    if civil_from_days(days) != (y, m, day) {
        return None;
    }
    Some(days * 86_400 + h * 3600 + mi * 60 + sec)
}

/// Unix seconds as a SAML time.
pub fn instant(unix: i64) -> String {
    let (y, m, d) = civil_from_days(unix.div_euclid(86_400));
    let s = unix.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s % 3600 / 60,
        s % 60
    )
}

fn time_attr(doc: &Document<'_>, id: NodeId, name: &str) -> Result<Option<i64>, SamlError> {
    match attr(doc, id, name) {
        None => Ok(None),
        Some(v) => match parse_instant(v) {
            Some(t) => Ok(Some(t)),
            None => refuse(format!("{name} {} is not a SAML time", quoted(v))),
        },
    }
}

// ---- metadata -------------------------------------------------------------------------------

/// The identity provider in an EntityDescriptor, or in the one EntityDescriptor of an
/// EntitiesDescriptor that describes an identity provider.
pub fn parse_metadata(xml: &str) -> Result<Idp, SamlError> {
    let bad = |m: String| SamlError::Metadata(m);
    let doc = parse(xml.trim_start_matches('\u{feff}')).map_err(bad)?;
    let root = doc
        .document_element()
        .ok_or_else(|| bad("empty document".into()))?;
    let entities = if is(&doc, root, NS_METADATA, "EntityDescriptor") {
        vec![root]
    } else if is(&doc, root, NS_METADATA, "EntitiesDescriptor") {
        children_named(&doc, root, NS_METADATA, "EntityDescriptor")
    } else {
        return Err(bad("not SAML metadata".into()));
    };
    let mut idps: Vec<(NodeId, NodeId)> = Vec::new();
    for e in entities {
        for d in children_named(&doc, e, NS_METADATA, "IDPSSODescriptor") {
            idps.push((e, d));
        }
    }
    let [(entity, descriptor)] = idps[..] else {
        return Err(bad(format!(
            "{} identity provider descriptors; exactly one is needed",
            idps.len()
        )));
    };
    let entity_id = attr(&doc, entity, "entityID")
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| bad("the identity provider has no entityID".into()))?
        .to_owned();
    if !attr(&doc, descriptor, "protocolSupportEnumeration")
        .unwrap_or("")
        .split_whitespace()
        .any(|p| p == NS_PROTOCOL)
    {
        return Err(bad("the identity provider does not declare SAML 2.0".into()));
    }
    let sso_url = children_named(&doc, descriptor, NS_METADATA, "SingleSignOnService")
        .into_iter()
        .filter(|s| attr(&doc, *s, "Binding") == Some(BINDING_REDIRECT))
        .find_map(|s| attr(&doc, s, "Location"))
        .filter(|l| l.starts_with("https://") || l.starts_with("http://"))
        .ok_or_else(|| bad("no SingleSignOnService for the HTTP-Redirect binding".into()))?
        .to_owned();
    let mut certs: Vec<Vec<u8>> = Vec::new();
    for kd in children_named(&doc, descriptor, NS_METADATA, "KeyDescriptor") {
        if !matches!(attr(&doc, kd, "use"), None | Some("signing")) {
            continue;
        }
        for ki in children_named(&doc, kd, NS_DSIG, "KeyInfo") {
            for xd in children_named(&doc, ki, NS_DSIG, "X509Data") {
                // The first certificate is the signing one; any after it are its chain, which
                // signs no response and is neither checked nor pinned.
                let Some(&c) = children_named(&doc, xd, NS_DSIG, "X509Certificate").first() else {
                    continue;
                };
                let b64: String = text(&doc, c)
                    .map_err(|e| bad(e.to_string()))?
                    .chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                let der = STANDARD
                    .decode(b64)
                    .map_err(|e| bad(format!("a signing certificate is not base64: {e}")))?;
                signing_key_bits(&der).map_err(bad)?;
                if !certs.contains(&der) {
                    if certs.len() == MAX_SIGNING_CERTS {
                        return Err(bad(format!(
                            "more than {MAX_SIGNING_CERTS} signing certificates; each response \
                             would be checked against every one"
                        )));
                    }
                    certs.push(der);
                }
            }
        }
    }
    if certs.is_empty() {
        return Err(bad("no signing certificate".into()));
    }
    Ok(Idp {
        entity_id,
        sso_url,
        certs,
    })
}

/// The smallest RSA key bergshamra verifies with (kryptering's `MIN_RSA_BITS`). A smaller key
/// would load here and then fail every sign-in, so it is refused when the metadata is read.
const MIN_RSA_BITS: usize = 2048;
/// The largest RSA key bergshamra reads (rsa 0.10's `RsaPublicKey::MAX_SIZE`).
const MAX_RSA_BITS: usize = 8192;

/// The size of an identity provider signing certificate's key: RSA of `MIN_RSA_BITS` to
/// `MAX_RSA_BITS` that bergshamra loads, or a message saying what is wrong. The key is read from
/// the certificate first, so the message names the key whatever bergshamra would say of it.
fn signing_key_bits(der: &[u8]) -> Result<usize, String> {
    use x509_parser::prelude::FromDer;
    use x509_parser::public_key::PublicKey;
    let unreadable = |e: String| format!("a signing certificate cannot be read: {e}");
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(der)
        .map_err(|e| unreadable(e.to_string()))?;
    let spki = cert.public_key();
    let kind = match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => Ok(modulus_bits(rsa.modulus)),
        Ok(PublicKey::EC(_)) => Err("EC".to_owned()),
        Ok(PublicKey::DSA(_)) => Err("DSA".to_owned()),
        Ok(PublicKey::GostR3410(_) | PublicKey::GostR3410_2012(_)) => Err("GOST".to_owned()),
        Ok(PublicKey::Unknown(_)) => Err(spki.algorithm.algorithm.to_id_string()),
        Err(e) => return Err(unreadable(e.to_string())),
    };
    let bits = kind.map_err(|kind| {
        format!(
            "the signing certificate's key is {kind}, not RSA; this proxy verifies RSA \
             signatures only"
        )
    })?;
    if bits < MIN_RSA_BITS {
        return Err(format!(
            "the signing certificate's key is {bits}-bit RSA; at least {MIN_RSA_BITS} bits are \
             needed, so ask IT for a new token-signing certificate"
        ));
    }
    if bits > MAX_RSA_BITS {
        return Err(format!(
            "the signing certificate's key is {bits}-bit RSA, too large: this proxy reads RSA \
             keys of at most {MAX_RSA_BITS} bits, so ask IT for a token-signing certificate of \
             {MIN_RSA_BITS} to {MAX_RSA_BITS} bits"
        ));
    }
    bergshamra_keys::loader::load_x509_cert_der(der).map_err(|e| unreadable(e.to_string()))?;
    Ok(bits)
}

/// The bit length of an RSA modulus, counted to the highest set bit.
fn modulus_bits(modulus: &[u8]) -> usize {
    match modulus.iter().position(|b| *b != 0) {
        Some(i) => (modulus.len() - i) * 8 - modulus[i].leading_zeros() as usize,
        None => 0,
    }
}

// ---- the service provider -------------------------------------------------------------------

impl ServiceProvider {
    pub fn load(cfg: &SamlConfig) -> Result<Self, SamlError> {
        let xml = std::fs::read_to_string(&cfg.idp_metadata)
            .map_err(|e| SamlError::Metadata(format!("{}: {e}", cfg.idp_metadata)))?;
        Ok(Self::new(cfg, parse_metadata(&xml)?))
    }

    pub fn new(cfg: &SamlConfig, idp: Idp) -> Self {
        let mut key = [0u8; 32];
        SystemRandom::new()
            .fill(&mut key)
            .expect("the OS random source failed");
        Self {
            idp,
            entity_id: cfg.entity_id(),
            acs_url: cfg.acs_url(),
            sid_attribute: cfg.sid_attribute.clone(),
            skew: cfg.clock_skew_secs as i64,
            flow_key: hmac::Key::new(hmac::HMAC_SHA256, &key),
            spent: Mutex::new(HashMap::new()),
            #[cfg(test)]
            test_now: None,
        }
    }

    /// The time requests are made and responses checked at.
    pub fn now(&self) -> i64 {
        #[cfg(test)]
        if let Some(t) = self.test_now {
            return t;
        }
        crate::store::now()
    }

    /// This proxy's metadata, for IT to import as a relying party.
    pub fn metadata(&self) -> String {
        format!(
            concat!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
                "<md:EntityDescriptor xmlns:md=\"{md}\" entityID=\"{id}\">\n",
                "  <md:SPSSODescriptor AuthnRequestsSigned=\"false\" WantAssertionsSigned=\"true\" ",
                "protocolSupportEnumeration=\"{proto}\">\n",
                "    <md:AssertionConsumerService Binding=\"{post}\" Location=\"{acs}\" index=\"0\" ",
                "isDefault=\"true\"/>\n",
                "  </md:SPSSODescriptor>\n",
                "</md:EntityDescriptor>\n"
            ),
            md = NS_METADATA,
            id = xml_escape(&self.entity_id),
            proto = NS_PROTOCOL,
            post = BINDING_POST,
            acs = xml_escape(&self.acs_url),
        )
    }

    fn flow_mac(&self, id: &str, expires: i64) -> String {
        hmac::sign(&self.flow_key, format!("{id}.{expires}").as_bytes())
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// A new sign-in: the identity provider URL to send the browser to, and the flow cookie value
    /// that the response must come back with. Nothing is stored until a response is accepted.
    pub fn start(&self, now: i64) -> (String, String) {
        let id = format!("_{}", &crate::auth::random_token()[..40]);
        let expires = now + FLOW_SECS;
        let flow = format!("{id}.{expires}.{}", self.flow_mac(&id, expires));
        let request = format!(
            concat!(
                "<samlp:AuthnRequest xmlns:samlp=\"{proto}\" xmlns:saml=\"{assertion}\" ",
                "ID=\"{id}\" Version=\"2.0\" IssueInstant=\"{at}\" Destination=\"{dest}\" ",
                "AssertionConsumerServiceURL=\"{acs}\" ProtocolBinding=\"{post}\">",
                "<saml:Issuer>{issuer}</saml:Issuer></samlp:AuthnRequest>"
            ),
            proto = NS_PROTOCOL,
            assertion = NS_ASSERTION,
            id = id,
            at = instant(now),
            dest = xml_escape(&self.idp.sso_url),
            acs = xml_escape(&self.acs_url),
            post = BINDING_POST,
            issuer = xml_escape(&self.entity_id),
        );
        let mut deflate =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        deflate
            .write_all(request.as_bytes())
            .expect("deflating to memory");
        let encoded = STANDARD.encode(deflate.finish().expect("deflating to memory"));
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLRequest", &encoded)
            .finish();
        let sep = if self.idp.sso_url.contains('?') {
            '&'
        } else {
            '?'
        };
        (format!("{}{sep}{query}", self.idp.sso_url), flow)
    }

    /// The request ID a flow cookie was issued for, while it is current.
    fn flow_request(&self, flow: Option<&str>, now: i64) -> Result<String, SamlError> {
        const LOST: &str = "this browser did not start the sign-in, or took longer than five \
                            minutes; start it again from this proxy's page";
        let Some(flow) = flow else {
            return refuse(LOST);
        };
        let mut parts = flow.rsplitn(3, '.');
        let (Some(mac), Some(expires), Some(id)) = (parts.next(), parts.next(), parts.next())
        else {
            return refuse(LOST);
        };
        let (Ok(expires), Some(tag)) = (expires.parse::<i64>(), hex_bytes(mac)) else {
            return refuse(LOST);
        };
        let signed = format!("{id}.{expires}");
        if hmac::verify(&self.flow_key, signed.as_bytes(), &tag).is_err() || expires <= now {
            return refuse(LOST);
        }
        Ok(id.to_owned())
    }

    /// Checks a SAMLResponse from the POST binding against the flow cookie it arrived with.
    #[cfg(test)]
    pub fn accept(
        &self,
        saml_response: &str,
        flow: Option<&str>,
        now: i64,
    ) -> Result<Verified, SamlError> {
        self.accept_if(saml_response, flow, now, &|| true)
    }

    /// As `accept`, with `spend` asked, as the last step and under the spent table's lock, whether
    /// the response may still be spent. When it says no, as once the request's deadline has passed,
    /// nothing is spent and the response is `Busy`: the answer already given said to try again.
    pub fn accept_if(
        &self,
        saml_response: &str,
        flow: Option<&str>,
        now: i64,
        spend: &dyn Fn() -> bool,
    ) -> Result<Verified, SamlError> {
        let request_id = self.flow_request(flow, now)?;
        const TOO_LARGE: &str = "the identity provider's response is too large";
        // The base64 of the largest response read, its line breaks left out. The length is
        // checked as it is collected, so no more than this is ever copied.
        let limit = MAX_RESPONSE_BYTES.div_ceil(3) * 4;
        let mut compact = Vec::with_capacity(saml_response.len().min(limit));
        for b in saml_response.bytes().filter(|b| !b.is_ascii_whitespace()) {
            if compact.len() == limit {
                return refuse(TOO_LARGE);
            }
            compact.push(b);
        }
        let Ok(bytes) = STANDARD.decode(compact) else {
            return refuse("the identity provider's response is not base64");
        };
        if bytes.len() > MAX_RESPONSE_BYTES {
            return refuse(TOO_LARGE);
        }
        let Ok(xml) = String::from_utf8(bytes) else {
            return refuse("the identity provider's response is not UTF-8");
        };
        let doc = match parse(&xml) {
            Ok(d) => d,
            Err(e) => {
                return refuse(format!(
                    "the identity provider's response is refused: {}",
                    quoted(&e)
                ))
            }
        };
        plain(&doc)?;
        let Some(root) = doc.document_element() else {
            return refuse("the identity provider's response is empty");
        };
        if !is(&doc, root, NS_PROTOCOL, "Response") || attr(&doc, root, "Version") != Some("2.0") {
            return refuse("the identity provider did not send a SAML 2.0 Response");
        }
        match attr(&doc, root, "InResponseTo") {
            None => {
                return refuse(
                    "the identity provider sent a sign-in this proxy did not ask for; start the \
                     sign-in from this proxy's page",
                )
            }
            Some(irt) if irt != request_id => {
                return refuse(
                    "the response answers a different sign-in than this browser started; start \
                     again",
                )
            }
            Some(_) => {}
        }
        if let Some(dest) = attr(&doc, root, "Destination") {
            if dest != self.acs_url {
                return refuse(format!(
                    "the response is addressed to {}, not {}",
                    quoted(dest),
                    self.acs_url
                ));
            }
        }
        if let Some(issuer) = one_child(&doc, root, NS_ASSERTION, "Issuer")? {
            if text(&doc, issuer)? != self.idp.entity_id {
                return refuse("the response is from a different identity provider");
            }
        }
        self.check_status(&doc, root)?;
        if !children_named(&doc, root, NS_ASSERTION, "EncryptedAssertion").is_empty() {
            return refuse(
                "the identity provider encrypted the assertion; ask IT to send it signed and \
                 unencrypted to this relying party",
            );
        }
        let all: Vec<NodeId> = doc
            .descendants(root)
            .into_iter()
            .filter(|n| is(&doc, *n, NS_ASSERTION, "Assertion"))
            .collect();
        let direct = children_named(&doc, root, NS_ASSERTION, "Assertion");
        if direct.len() != 1 || all.len() != 1 {
            return refuse("the response must carry exactly one assertion");
        }
        let assertion = direct[0];
        self.check_signatures(&doc, xml.len(), root, assertion)?;
        let (verified, assertion_id, expires) =
            self.check_assertion(&doc, assertion, &request_id, now)?;
        // Both IDs are spent only by a response that passed every check, so a forged response
        // cannot fill the table.
        let mut spent = lock(&self.spent);
        spent.retain(|_, until| *until > now);
        let (request_key, assertion_key) = (format!("r:{request_id}"), format!("a:{assertion_id}"));
        if spent.contains_key(&request_key) || spent.contains_key(&assertion_key) {
            return refuse("this sign-in was already used; start again");
        }
        if spent.len() + 2 > MAX_SPENT {
            return Err(SamlError::Busy(
                "too many sign-ins in the last few minutes; try again shortly".into(),
            ));
        }
        if !spend() {
            return Err(SamlError::Busy(LATE.into()));
        }
        spent.insert(request_key, now + FLOW_SECS + self.skew);
        spent.insert(assertion_key, expires.max(now + FLOW_SECS) + self.skew);
        Ok(verified)
    }

    fn check_status(&self, doc: &Document<'_>, root: NodeId) -> Result<(), SamlError> {
        let status = required_child(doc, root, NS_PROTOCOL, "Status")?;
        let code = required_child(doc, status, NS_PROTOCOL, "StatusCode")?;
        let value = attr(doc, code, "Value").unwrap_or("");
        if value == STATUS_SUCCESS {
            return Ok(());
        }
        let short = |v: &str| quoted(v.rsplit(':').next().unwrap_or(v));
        let mut why = short(value);
        if let Some(sub) = one_child(doc, code, NS_PROTOCOL, "StatusCode")? {
            why = format!("{why}/{}", short(attr(doc, sub, "Value").unwrap_or("")));
        }
        if let Some(m) = one_child(doc, status, NS_PROTOCOL, "StatusMessage")? {
            why = format!("{why}: {}", quoted(&text(doc, m)?));
        }
        refuse(format!("the identity provider refused the sign-in ({why})"))
    }

    /// Every signature in the document verifies against a pinned certificate, each has the one
    /// shape this proxy accepts, and one of them is enveloped in the Assertion and covers it.
    fn check_signatures(
        &self,
        doc: &Document<'_>,
        len: usize,
        root: NodeId,
        assertion: NodeId,
    ) -> Result<(), SamlError> {
        let sigs: Vec<NodeId> = doc
            .descendants(root)
            .into_iter()
            .filter(|n| is(doc, *n, NS_DSIG, "Signature"))
            .collect();
        if sigs.is_empty() {
            return refuse("the assertion is not signed");
        }
        // bergshamra canonicalizes and digests each signed element before any signature value is
        // checked, so at most one signature per element is read.
        let mut parents = Vec::with_capacity(sigs.len());
        for s in &sigs {
            let parent = doc.parent(*s);
            if parent != Some(root) && parent != Some(assertion) {
                return refuse("a signature is somewhere other than the Response or the Assertion");
            }
            if parents.contains(&parent) {
                return refuse("more than one signature on one element");
            }
            parents.push(parent);
        }
        for s in &sigs {
            check_signature_shape(doc, *s)?;
        }
        let results = self.verify_signatures(doc, c14n_budget(len)).0?;
        if results.len() != sigs.len() {
            return refuse("the signatures found differ from the signatures checked");
        }
        let mut valid = vec![false; sigs.len()];
        let mut covers_assertion = false;
        for (i, r) in results.iter().enumerate() {
            let VerifyResult::Valid {
                signature_node,
                references,
                ..
            } = r
            else {
                continue;
            };
            if *signature_node != sigs[i] || !r.all_reference_digests_verified() {
                continue;
            }
            let [reference] = &references[..] else {
                continue;
            };
            let signed = doc.parent(sigs[i]);
            if reference.resolved_node != signed {
                continue;
            }
            valid[i] = true;
            covers_assertion |= signed == Some(assertion);
        }
        if !valid.iter().all(|v| *v) {
            return refuse(
                "a signature did not verify against the identity provider's certificates",
            );
        }
        if !covers_assertion {
            return refuse("the assertion is not signed");
        }
        Ok(())
    }

    /// bergshamra's verdict on each signature in `doc`, and the canonical bytes it took. One key
    /// manager holds every pinned certificate, and bergshamra tries each on the one canonical form
    /// and digest of a signature. Every canonical byte, each signed element and each SignedInfo,
    /// comes out of one budget of `budget` bytes, and the check stops once it is spent, before
    /// more is hashed.
    fn verify_signatures(
        &self,
        doc: &Document<'_>,
        budget: usize,
    ) -> (Result<Vec<VerifyResult>, SamlError>, usize) {
        let mut keys = KeysManager::new();
        for cert in &self.idp.certs {
            match bergshamra_keys::loader::load_x509_cert_der(cert) {
                Ok(key) => keys.add_key(key),
                Err(e) => return (refuse(format!("a pinned certificate: {e}")), 0),
            }
        }
        let mut ctx = DsigContext::new(keys);
        ctx.c14n_budget = Some(C14nBudget::new(budget));
        let mut results = verify_all_document(&ctx, doc).map_err(|e| {
            SamlError::Refused(format!(
                "the signature cannot be checked: {}",
                quoted(&e.to_string())
            ))
        });
        let (used, ran_out) = ctx
            .c14n_budget
            .as_ref()
            .map_or((0, false), |b| (b.used(), b.ran_out()));
        // bergshamra reports it per signature, among the reasons a signature is invalid.
        if ran_out {
            results = refuse(format!(
                "the response's signed elements are longer than {budget} bytes canonicalized"
            ));
        }
        (results, used)
    }

    /// The checks of the Web SSO profile on the signed assertion. Returns what was verified, the
    /// assertion ID and the last moment the assertion could be accepted.
    fn check_assertion(
        &self,
        doc: &Document<'_>,
        a: NodeId,
        request_id: &str,
        now: i64,
    ) -> Result<(Verified, String, i64), SamlError> {
        let skew = self.skew;
        if attr(doc, a, "Version") != Some("2.0") {
            return refuse("the assertion is not SAML 2.0");
        }
        let Some(id) = attr(doc, a, "ID").filter(|v| !v.is_empty()) else {
            return refuse("the assertion has no ID");
        };
        let issuer = required_child(doc, a, NS_ASSERTION, "Issuer")?;
        if text(doc, issuer)? != self.idp.entity_id {
            return refuse("the assertion is from a different identity provider");
        }
        match time_attr(doc, a, "IssueInstant")? {
            Some(t) if t <= now + skew => {}
            Some(_) => {
                return refuse(
                    "the assertion was issued in the future; check the clocks of this proxy and \
                     the identity provider",
                )
            }
            None => return refuse("the assertion has no IssueInstant"),
        }

        let subject = required_child(doc, a, NS_ASSERTION, "Subject")?;
        let name_id = match one_child(doc, subject, NS_ASSERTION, "NameID")? {
            Some(n) => Some(text(doc, n)?),
            None => None,
        };
        let mut confirmed_until: Option<i64> = None;
        for sc in children_named(doc, subject, NS_ASSERTION, "SubjectConfirmation") {
            if attr(doc, sc, "Method") != Some(BEARER) {
                continue;
            }
            let Some(data) = one_child(doc, sc, NS_ASSERTION, "SubjectConfirmationData")? else {
                continue;
            };
            let until = time_attr(doc, data, "NotOnOrAfter")?;
            if attr(doc, data, "Recipient") == Some(self.acs_url.as_str())
                && attr(doc, data, "InResponseTo") == Some(request_id)
                && attr(doc, data, "NotBefore").is_none()
                && until.is_some_and(|u| now < u + skew)
            {
                confirmed_until = confirmed_until.max(until);
            }
        }
        let Some(confirmed_until) = confirmed_until else {
            return refuse(
                "the assertion is not addressed to this proxy's sign-in, or it has expired",
            );
        };

        let conditions = required_child(doc, a, NS_ASSERTION, "Conditions")?;
        if time_attr(doc, conditions, "NotBefore")?.is_some_and(|t| now + skew < t) {
            return refuse("the assertion is not valid yet; check the clocks");
        }
        let conditions_until = time_attr(doc, conditions, "NotOnOrAfter")?;
        if conditions_until.is_some_and(|t| now >= t + skew) {
            return refuse("the assertion has expired");
        }
        let mut audiences = 0;
        for c in child_elements(doc, conditions) {
            if is(doc, c, NS_ASSERTION, "AudienceRestriction") {
                let mut ours = false;
                for au in children_named(doc, c, NS_ASSERTION, "Audience") {
                    ours |= text(doc, au)? == self.entity_id;
                }
                if !ours {
                    return refuse(format!(
                        "the assertion is for another relying party, not {}",
                        self.entity_id
                    ));
                }
                audiences += 1;
            } else if !is(doc, c, NS_ASSERTION, "OneTimeUse")
                && !is(doc, c, NS_ASSERTION, "ProxyRestriction")
            {
                return refuse("the assertion carries a condition this proxy does not understand");
            }
        }
        if audiences == 0 {
            return refuse("the assertion names no audience");
        }

        let statements = children_named(doc, a, NS_ASSERTION, "AuthnStatement");
        if statements.is_empty() {
            return refuse("the assertion has no AuthnStatement");
        }
        for s in statements {
            if time_attr(doc, s, "SessionNotOnOrAfter")?.is_some_and(|t| t <= now) {
                return refuse("the identity provider's session has ended; sign in again");
            }
        }

        let mut found: Vec<NodeId> = Vec::new();
        for st in children_named(doc, a, NS_ASSERTION, "AttributeStatement") {
            for at in children_named(doc, st, NS_ASSERTION, "Attribute") {
                if attr(doc, at, "Name") == Some(self.sid_attribute.as_str()) {
                    found.push(at);
                }
            }
        }
        let [sid_attr] = found[..] else {
            return refuse(format!(
                "the assertion must carry the {} attribute once",
                self.sid_attribute
            ));
        };
        let values = children_named(doc, sid_attr, NS_ASSERTION, "AttributeValue");
        let [value] = values[..] else {
            return refuse(format!(
                "the {} attribute must hold one value",
                self.sid_attribute
            ));
        };
        let raw = text(doc, value)?;
        let Some(sid) = crate::directory::canonical_sid(&raw) else {
            return refuse(format!(
                "the {} attribute holds {}, which is not a SID",
                self.sid_attribute,
                quoted(&raw)
            ));
        };
        let expires = conditions_until.map_or(confirmed_until, |c| c.max(confirmed_until));
        Ok((Verified { sid, name_id }, id.to_owned(), expires))
    }
}

const SHAPE: &str = "a signature has a form this proxy does not accept";

/// The one signature shape this proxy accepts, element by element, before bergshamra reads any of
/// it. Each element holds exactly the children listed for it, in order, with whitespace between
/// them and nothing else, and exactly the attributes listed for it:
///
/// | Element | Attributes | Holds |
/// |---|---|---|
/// | Signature | Id? | SignedInfo, SignatureValue, KeyInfo? |
/// | SignedInfo | Id? | CanonicalizationMethod, SignatureMethod, Reference |
/// | CanonicalizationMethod | Algorithm = exclusive c14n | ec:InclusiveNamespaces? |
/// | SignatureMethod | Algorithm = RSA SHA-2 | nothing |
/// | Reference | URI = `#id`, Id? | Transforms, DigestMethod, DigestValue |
/// | Transforms | none | Transform enveloped-signature, Transform exclusive c14n |
/// | Transform (exclusive) | Algorithm | ec:InclusiveNamespaces? |
/// | ec:InclusiveNamespaces | PrefixList? of at most `MAX_INCLUSIVE_PREFIXES` distinct prefixes of at most `MAX_PREFIX_BYTES` | nothing |
/// | DigestMethod | Algorithm = SHA-2 | nothing |
/// | KeyInfo | Id? | KeyName?, X509Data?, KeyValue?, in any order |
/// | X509Data | none | X509Certificate, X509SubjectName, X509SKI, X509IssuerSerial, one or more, in any order |
/// | X509IssuerSerial | none | X509IssuerName, X509SerialNumber |
/// | KeyValue | none | RSAKeyValue: Modulus, Exponent |
/// | DigestValue, SignatureValue (Id?), KeyName, X509 names and values, Modulus, Exponent | none | text |
///
/// bergshamra reads attributes by local name in any namespace and some children by local name
/// alone, so a prefixed attribute or an unlisted child could be what it acts on while this check
/// read another: those are refused, which leaves no attribute or element the two read differently.
/// So no reference or transform can read a file or run a stylesheet or an XPath, and a signature
/// costs one canonicalization and digest of the element holding it. That is not linear in the
/// response's size by itself: exclusive c14n writes a namespace declaration again on each element
/// that uses its prefix. `check_signatures` bounds it with a budget of canonical bytes.
fn check_signature_shape(doc: &Document<'_>, sig: NodeId) -> Result<(), SamlError> {
    let [Some(info), Some(signature_value), key_info] = element(
        doc,
        sig,
        &["Id"],
        &[
            ("SignedInfo", true),
            ("SignatureValue", true),
            ("KeyInfo", false),
        ],
    )?[..] else {
        return refuse(SHAPE);
    };
    let [Some(c14n), Some(method), Some(reference)] = element(
        doc,
        info,
        &["Id"],
        &[
            ("CanonicalizationMethod", true),
            ("SignatureMethod", true),
            ("Reference", true),
        ],
    )?[..] else {
        return refuse(SHAPE);
    };
    exclusive_c14n(doc, c14n)?;
    leaf(doc, method, &["Algorithm"])?;
    algorithm_in(doc, method, SIGNATURE_METHODS)?;

    let [Some(transforms), Some(digest), Some(value)] = element(
        doc,
        reference,
        &["URI", "Id"],
        &[
            ("Transforms", true),
            ("DigestMethod", true),
            ("DigestValue", true),
        ],
    )?[..] else {
        return refuse(SHAPE);
    };
    let target = attr(doc, reference, "URI")
        .and_then(|u| u.strip_prefix('#'))
        .unwrap_or("");
    if target.is_empty()
        || !target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return refuse(SHAPE);
    }
    let [Some(enveloped), Some(exclusive)] = element(
        doc,
        transforms,
        &[],
        &[("Transform", true), ("Transform", true)],
    )?[..] else {
        return refuse(SHAPE);
    };
    leaf(doc, enveloped, &["Algorithm"])?;
    algorithm_in(doc, enveloped, &[ENVELOPED])?;
    exclusive_c14n(doc, exclusive)?;
    leaf(doc, digest, &["Algorithm"])?;
    algorithm_in(doc, digest, DIGEST_METHODS)?;
    text_only(doc, value, &[])?;
    text_only(doc, signature_value, &["Id"])?;

    if let Some(key_info) = key_info {
        check_key_info(doc, key_info)?;
    }
    Ok(())
}

/// KeyInfo never supplies a key: bergshamra verifies with the pinned keys alone and uses KeyName,
/// X509Certificate and X509IssuerSerial only to try them in order. KeyValue is accepted because
/// the signature schema allows it beside X509Data and signers such as PingFederate can be set to
/// send it. Each at most once, in the order the identity provider writes them.
fn check_key_info(doc: &Document<'_>, key_info: NodeId) -> Result<(), SamlError> {
    attributes_only(doc, key_info, &["Id"])?;
    let mut seen: Vec<&str> = Vec::new();
    for c in element_children(doc, key_info)? {
        let Some(name) = ["KeyName", "X509Data", "KeyValue"]
            .into_iter()
            .find(|n| is(doc, c, NS_DSIG, n) && !seen.contains(n))
        else {
            return refuse(SHAPE);
        };
        seen.push(name);
        match name {
            "KeyName" => text_only(doc, c, &[])?,
            "X509Data" => {
                attributes_only(doc, c, &[])?;
                let items = element_children(doc, c)?;
                if items.is_empty() {
                    return refuse(SHAPE);
                }
                // Google Workspace sends X509SubjectName before the certificate.
                for item in items {
                    if ["X509Certificate", "X509SubjectName", "X509SKI"]
                        .into_iter()
                        .any(|n| is(doc, item, NS_DSIG, n))
                    {
                        text_only(doc, item, &[])?;
                    } else if is(doc, item, NS_DSIG, "X509IssuerSerial") {
                        let [Some(issuer), Some(serial)] = element(
                            doc,
                            item,
                            &[],
                            &[("X509IssuerName", true), ("X509SerialNumber", true)],
                        )?[..] else {
                            return refuse(SHAPE);
                        };
                        text_only(doc, issuer, &[])?;
                        text_only(doc, serial, &[])?;
                    } else {
                        return refuse(SHAPE);
                    }
                }
            }
            _ => {
                let [Some(rsa)] = element(doc, c, &[], &[("RSAKeyValue", true)])?[..] else {
                    return refuse(SHAPE);
                };
                let [Some(modulus), Some(exponent)] =
                    element(doc, rsa, &[], &[("Modulus", true), ("Exponent", true)])?[..]
                else {
                    return refuse(SHAPE);
                };
                text_only(doc, modulus, &[])?;
                text_only(doc, exponent, &[])?;
            }
        }
    }
    Ok(())
}

/// A CanonicalizationMethod or Transform of exclusive c14n, with at most one InclusiveNamespaces.
fn exclusive_c14n(doc: &Document<'_>, id: NodeId) -> Result<(), SamlError> {
    algorithm_in(doc, id, &[EXC_C14N])?;
    attributes_only(doc, id, &["Algorithm"])?;
    match element_children(doc, id)?[..] {
        [] => Ok(()),
        [inclusive] if is(doc, inclusive, EXC_C14N, "InclusiveNamespaces") => {
            leaf(doc, inclusive, &["PrefixList"])?;
            prefix_list(attr(doc, inclusive, "PrefixList").unwrap_or(""))
        }
        _ => refuse(SHAPE),
    }
}

/// A PrefixList of at most `MAX_INCLUSIVE_PREFIXES` distinct prefixes, each `#default` or an ASCII
/// NCName of at most `MAX_PREFIX_BYTES`. Exclusive c14n takes every listed prefix at every element
/// it renders, before any signature value is checked, so the list's length multiplies its work.
fn prefix_list(list: &str) -> Result<(), SamlError> {
    let mut seen: Vec<&str> = Vec::new();
    for p in list
        .split([' ', '\t', '\n', '\r'])
        .filter(|p| !p.is_empty())
    {
        let name = p.len() <= MAX_PREFIX_BYTES
            && p.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
        if seen.len() == MAX_INCLUSIVE_PREFIXES || seen.contains(&p) || !(p == "#default" || name) {
            return refuse(SHAPE);
        }
        seen.push(p);
    }
    Ok(())
}

fn algorithm_in(doc: &Document<'_>, id: NodeId, allowed: &[&str]) -> Result<(), SamlError> {
    match attr(doc, id, "Algorithm") {
        Some(a) if allowed.contains(&a) => Ok(()),
        _ => refuse(SHAPE),
    }
}

/// The element's attributes are among `allowed`, and none has a namespace: bergshamra takes the
/// first attribute of a local name in any namespace, `attr` the one without, and refusing every
/// prefixed attribute makes the two the same attribute.
fn attributes_only(doc: &Document<'_>, id: NodeId, allowed: &[&str]) -> Result<(), SamlError> {
    let Some(e) = doc.element(id) else {
        return refuse(SHAPE);
    };
    for a in &e.attributes {
        if a.name.namespace_uri.is_some()
            || a.name.prefix.is_some()
            || !allowed.contains(&&*a.name.local_name)
        {
            return refuse(SHAPE);
        }
    }
    Ok(())
}

/// The element's child elements; between them whitespace alone. Text, CDATA, comments and
/// processing instructions are refused here as well as document-wide.
fn element_children(doc: &Document<'_>, id: NodeId) -> Result<Vec<NodeId>, SamlError> {
    let mut out = Vec::new();
    for c in doc.children(id) {
        match doc.node_kind(c) {
            Some(NodeKind::Element(_)) => out.push(c),
            Some(NodeKind::Text(t)) if t.chars().all(|c| matches!(c, ' ' | '\t' | '\n' | '\r')) => {
            }
            _ => return refuse(SHAPE),
        }
    }
    Ok(out)
}

/// A signature element: its attributes among `attrs`, and its children exactly `pattern` in order,
/// each a signature-namespace name and whether it must be present. Returns what each entry matched.
fn element(
    doc: &Document<'_>,
    id: NodeId,
    attrs: &[&str],
    pattern: &[(&str, bool)],
) -> Result<Vec<Option<NodeId>>, SamlError> {
    attributes_only(doc, id, attrs)?;
    let children = element_children(doc, id)?;
    let mut rest = children.into_iter().peekable();
    let mut found = Vec::with_capacity(pattern.len());
    for &(local, required) in pattern {
        match rest.peek() {
            Some(&c) if is(doc, c, NS_DSIG, local) => {
                found.push(Some(c));
                rest.next();
            }
            _ if !required => found.push(None),
            _ => return refuse(SHAPE),
        }
    }
    if rest.next().is_some() {
        return refuse(SHAPE);
    }
    Ok(found)
}

/// An element with no children at all.
fn leaf(doc: &Document<'_>, id: NodeId, attrs: &[&str]) -> Result<(), SamlError> {
    element(doc, id, attrs, &[]).map(|_| ())
}

/// An element holding text alone.
fn text_only(doc: &Document<'_>, id: NodeId, attrs: &[&str]) -> Result<(), SamlError> {
    attributes_only(doc, id, attrs)?;
    text(doc, id).map(|_| ()).or_else(|_| refuse(SHAPE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    // Signed by xmlsec1 (scripts/saml-fixtures.sh). Key a signs; key b is the metadata's
    // encryption key, then a second signing key in the rollover metadata.
    const META: &str = include_str!("../tests/fixtures/saml/idp-metadata.xml");
    const ROLLOVER: &str = include_str!("../tests/fixtures/saml/idp-metadata-rollover.xml");
    const SIGNED: &str = include_str!("../tests/fixtures/saml/response-assertion-signed.xml");
    const BOTH: &str = include_str!("../tests/fixtures/saml/response-both-signed.xml");
    const RESPONSE_ONLY: &str = include_str!("../tests/fixtures/saml/response-response-signed.xml");
    const KEY_B: &str = include_str!("../tests/fixtures/saml/response-key-b.xml");
    const ELSEWHERE: &str = include_str!("../tests/fixtures/saml/response-signed-elsewhere.xml");
    // The signature forms identity providers send, signed by key a: AD FS 3.0 and later, indented;
    // Entra ID and AD FS 2.0; and every optional part the accepted shape has.
    const ADFS: &str = include_str!("../tests/fixtures/saml/response-adfs.xml");
    const ENTRA: &str = include_str!("../tests/fixtures/saml/response-entra.xml");
    const FULL_SHAPE: &str = include_str!("../tests/fixtures/saml/response-full-shape.xml");
    // SimpleSAMLphp's form, both signed, xsi on the Assertion, typed and null values to 249 KB.
    const SIMPLESAMLPHP: &str = include_str!("../tests/fixtures/saml/response-simplesamlphp.xml");
    // Keycloak 26.2.5 signing the Response and the Assertion, captured by tests/e2e/saml-capture.sh.
    const KEYCLOAK: &str = include_str!("../tests/fixtures/saml/keycloak-response.xml");
    const KEYCLOAK_META: &str = include_str!("../tests/fixtures/saml/keycloak-metadata.xml");
    const META_RSA_1024: &str = include_str!("../tests/fixtures/saml/idp-metadata-rsa-1024.xml");
    const META_RSA_2047: &str = include_str!("../tests/fixtures/saml/idp-metadata-rsa-2047.xml");
    const META_RSA_2048: &str = include_str!("../tests/fixtures/saml/idp-metadata-rsa-2048.xml");
    const META_RSA_8192: &str = include_str!("../tests/fixtures/saml/idp-metadata-rsa-8192.xml");
    const META_RSA_8200: &str = include_str!("../tests/fixtures/saml/idp-metadata-rsa-8200.xml");
    const META_EC_P256: &str = include_str!("../tests/fixtures/saml/idp-metadata-ec-p256.xml");
    const SID: &str = "S-1-5-21-1004336348-1177238915-682003330-1105";
    const ACS: &str = "https://access.example.test/api/saml/acs";

    fn cfg() -> SamlConfig {
        SamlConfig {
            url: "https://access.example.test".into(),
            idp_metadata: String::new(),
            entity_id: None,
            sid_attribute: "http://schemas.microsoft.com/ws/2008/06/identity/claims/primarysid"
                .into(),
            clock_skew_secs: 180,
        }
    }

    fn sp_with(c: &SamlConfig, meta: &str) -> ServiceProvider {
        ServiceProvider::new(c, parse_metadata(meta).unwrap())
    }

    fn sp() -> ServiceProvider {
        sp_with(&cfg(), META)
    }

    /// One minute after the fixtures were issued.
    fn at() -> i64 {
        parse_instant("2026-10-08T12:01:00Z").unwrap()
    }

    impl ServiceProvider {
        /// The flow cookie `start` would have set for request `id`.
        pub(crate) fn flow_for(&self, id: &str, expires: i64) -> String {
            format!("{id}.{expires}.{}", self.flow_mac(id, expires))
        }

        /// Fills the spent table with IDs current for an hour, all but one place, or empties it
        /// of them again.
        pub(crate) fn fill_spent(&self, full: bool) {
            let mut spent = lock(&self.spent);
            spent.retain(|k, _| !k.starts_with("x:"));
            if full {
                let until = at() + 3600;
                for i in 0..MAX_SPENT - 1 {
                    spent.insert(format!("x:{i}"), until);
                }
            }
        }

        /// The response, from the browser that started request `_req1`.
        fn take(&self, xml: &str) -> Result<Verified, SamlError> {
            let flow = self.flow_for("_req1", at() + FLOW_SECS);
            self.accept(&STANDARD.encode(xml), Some(&flow), at())
        }
    }

    #[track_caller]
    fn refused(r: Result<Verified, SamlError>, says: &str) {
        match r {
            Err(SamlError::Refused(m)) => assert!(m.contains(says), "refused, but: {m}"),
            other => panic!("not refused: {other:?}"),
        }
    }

    /// Every response refused with `says`; the failure names each one that was not.
    #[track_caller]
    fn all_refused(cases: Vec<(String, String)>, says: &str) {
        let wrong: Vec<String> = cases
            .iter()
            .filter_map(|(what, xml)| match sp().take(xml) {
                Err(SamlError::Refused(m)) if m.contains(says) => None,
                other => Some(format!("{what}\n    -> {other:?}")),
            })
            .collect();
        assert!(
            wrong.is_empty(),
            "{} of {} not refused with {says:?}:\n{}",
            wrong.len(),
            cases.len(),
            wrong.join("\n")
        );
    }

    /// The signed Assertion element of `SIGNED`.
    fn signed_assertion() -> &'static str {
        &SIGNED[SIGNED.find("<saml:Assertion").unwrap()..SIGNED.find("</samlp:Response>").unwrap()]
    }

    /// The same assertion with its signature cut out, its ID and name changed.
    fn forged_assertion() -> String {
        let a = signed_assertion();
        let start = a.find("<ds:Signature").unwrap();
        let end = a.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
        format!("{}{}", &a[..start], &a[end..])
            .replace("ID=\"_a1\"", "ID=\"_forged\"")
            .replace("jdoe@", "boss@")
    }

    #[test]
    fn a_signed_assertion_signs_in() {
        let v = sp().take(SIGNED).unwrap();
        assert_eq!(v.sid, SID);
        assert_eq!(v.name_id.as_deref(), Some("jdoe@corp.example.test"));
    }

    #[test]
    fn a_response_signed_as_well_signs_in() {
        assert_eq!(sp().take(BOTH).unwrap().sid, SID);
    }

    #[test]
    fn a_signature_on_the_response_alone_is_not_enough() {
        refused(sp().take(RESPONSE_ONLY), "the assertion is not signed");
    }

    #[test]
    fn a_key_outside_the_metadata_and_an_encryption_key_do_not_verify() {
        refused(sp().take(KEY_B), "did not verify");
    }

    #[test]
    fn during_a_rollover_either_signing_key_verifies() {
        assert_eq!(sp_with(&cfg(), ROLLOVER).take(KEY_B).unwrap().sid, SID);
        assert_eq!(sp_with(&cfg(), ROLLOVER).take(SIGNED).unwrap().sid, SID);
    }

    #[test]
    fn a_changed_name_breaks_the_signature() {
        refused(
            sp().take(&SIGNED.replace("jdoe@corp", "boss@corp")),
            "did not verify",
        );
    }

    #[test]
    fn comments_and_dtds_are_refused_before_anything_is_read() {
        let commented = SIGNED.replace(
            "jdoe@corp.example.test</saml:NameID>",
            "jdoe@corp.example.test<!---->.evil</saml:NameID>",
        );
        refused(sp().take(&commented), "comments");
        let dtd = format!("<!DOCTYPE r [<!ENTITY x \"y\">]>{SIGNED}");
        refused(sp().take(&dtd), "response is refused");
    }

    #[test]
    fn a_second_assertion_is_refused_wherever_it_is() {
        let signed = signed_assertion();
        let forged = forged_assertion();
        let hidden = forged.replace(
            "<saml:Subject>",
            &format!("<saml:Advice>{signed}</saml:Advice><saml:Subject>"),
        );
        for xml in [
            SIGNED.replace("<saml:Assertion", &format!("{forged}<saml:Assertion")),
            SIGNED.replace("</samlp:Response>", &format!("{forged}</samlp:Response>")),
            SIGNED.replace(signed, &hidden),
        ] {
            refused(sp().take(&xml), "exactly one assertion");
        }
    }

    #[test]
    fn a_valid_signature_on_another_element_is_refused() {
        // Signed by the identity provider's key over the element that holds it, beside a valid
        // assertion signature: only the Response and the Assertion may carry a signature.
        let doc = parse(ELSEWHERE).unwrap();
        let extensions = doc
            .descendants(doc.root())
            .into_iter()
            .find(|n| is(&doc, *n, NS_PROTOCOL, "Extensions"))
            .unwrap();
        let key = bergshamra_keys::loader::load_x509_cert_der(&sp().idp.certs[0]).unwrap();
        let mut keys = KeysManager::new();
        keys.add_key(key);
        let results = verify_all_document(&DsigContext::new(keys), &doc).unwrap();
        let on_extensions = results.iter().any(|r| match r {
            VerifyResult::Valid {
                signature_node,
                references,
                ..
            } => {
                doc.parent(*signature_node) == Some(extensions)
                    && r.all_reference_digests_verified()
                    && references.len() == 1
                    && references[0].resolved_node == Some(extensions)
            }
            _ => false,
        });
        assert!(
            on_extensions,
            "the Extensions signature is valid under key a"
        );
        refused(
            sp().take(ELSEWHERE),
            "somewhere other than the Response or the Assertion",
        );
    }

    #[test]
    fn two_signatures_on_one_element_are_refused() {
        // Both copies verify; each one more costs a canonicalization and a digest of the signed
        // element, so one per element is all that is accepted.
        let a = signed_assertion();
        let start = a.find("<ds:Signature").unwrap();
        let end = a.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
        let twice = format!("{}{}", &a[..end], &a[start..]);
        // The Response's own signature, which comes before the assertion, twice.
        let start = BOTH.find("<ds:Signature").unwrap();
        let end = BOTH.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
        assert!(end < BOTH.find("<saml:Assertion").unwrap());
        let doubled = BOTH.replacen(&BOTH[start..end], &BOTH[start..end].repeat(2), 1);
        all_refused(
            vec![
                ("on the Assertion".into(), SIGNED.replace(a, &twice)),
                ("on the Response".into(), doubled),
            ],
            "more than one signature",
        );
    }

    #[test]
    fn the_signature_forms_identity_providers_send_sign_in() {
        for (name, xml) in [("AD FS", ADFS), ("Entra ID", ENTRA), ("full", FULL_SHAPE)] {
            let v = sp().take(xml).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(v.sid, SID, "{name}");
            assert_eq!(
                v.name_id.as_deref(),
                Some("jdoe@corp.example.test"),
                "{name}"
            );
        }
    }

    #[test]
    fn the_prefix_list_is_read_into_the_digest() {
        // The Transform's list, the second one, without xs: the assertion declares xs and does not
        // use it, so the digest differs, and bergshamra says so before it checks the value.
        let i = FULL_SHAPE.rfind(" PrefixList=\"xs\"").unwrap();
        assert!(FULL_SHAPE[..i].contains(" PrefixList=\"xs\""));
        let unlisted = format!(
            "{} PrefixList=\"saml\"{}",
            &FULL_SHAPE[..i],
            &FULL_SHAPE[i + " PrefixList=\"xs\"".len()..]
        );
        let reasons = |xml: &str| {
            let doc = parse(xml).unwrap();
            let key = bergshamra_keys::loader::load_x509_cert_der(&sp().idp.certs[0]).unwrap();
            let mut keys = KeysManager::new();
            keys.add_key(key);
            verify_all_document(&DsigContext::new(keys), &doc)
                .unwrap()
                .into_iter()
                .map(|r| match r {
                    VerifyResult::Valid { .. } => "valid".to_owned(),
                    VerifyResult::Invalid { reason } => reason,
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(reasons(FULL_SHAPE), ["valid"]);
        let [reason] = &reasons(&unlisted)[..] else {
            panic!("one signature")
        };
        assert!(reason.starts_with("Reference digest failed"), "{reason}");
        refused(sp().take(&unlisted), "did not verify");
    }

    #[test]
    fn a_response_keycloak_signed_signs_in() {
        let doc = parse(KEYCLOAK).unwrap();
        let root = doc.document_element().unwrap();
        let request = attr(&doc, root, "InResponseTo").unwrap();
        let now = parse_instant(attr(&doc, root, "IssueInstant").unwrap()).unwrap() + 1;
        let mut c = cfg();
        c.url = "https://localhost:8447".into();
        let sp = sp_with(&c, KEYCLOAK_META);
        let flow = sp.flow_for(request, now + FLOW_SECS);
        let v = sp
            .accept(&STANDARD.encode(KEYCLOAK), Some(&flow), now)
            .unwrap();
        assert!(v.sid.starts_with("S-1-5-21-"), "{v:?}");
        assert_eq!(v.name_id.as_deref(), Some("jdoe"));
        assert_eq!(signing_key_bits(&sp.idp.certs[0]), Ok(2048));
    }

    /// The assertion signature of `SIGNED`, with `from` replaced by `to` once.
    fn signature_changed(from: &str, to: &str) -> String {
        let a = signed_assertion();
        let start = a.find("<ds:Signature").unwrap();
        let end = a.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
        let sig = &a[start..end];
        assert!(sig.contains(from), "{from}");
        SIGNED.replacen(sig, &sig.replacen(from, to, 1), 1)
    }

    #[test]
    fn a_prefixed_attribute_beside_a_read_one_is_refused() {
        // bergshamra reads an attribute by its local name in any namespace, the first it finds:
        // a prefixed URI or Algorithm before the plain one is what it would act on. Cargo.toml is
        // in the working directory the tests run in, so the URI form would read a real file.
        const X: &str = "xmlns:x=\"urn:x\"";
        const XSLT: &str = "http://www.w3.org/TR/1999/REC-xslt-19991116";
        let mut cases = Vec::new();
        for (from, to) in [
            (
                "<ds:Reference URI=",
                format!("<ds:Reference {X} x:URI=\"Cargo.toml\" URI="),
            ),
            (
                "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"",
                format!(
                    "<ds:Transform {X} x:Algorithm=\"{XSLT}\" \
                     Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\""
                ),
            ),
            (
                "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"",
                format!(
                    "<ds:Transform {X} x:Algorithm=\"http://www.w3.org/TR/1999/REC-xpath-19991116\" \
                     Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\""
                ),
            ),
            (
                "<ds:DigestMethod Algorithm=",
                format!(
                    "<ds:DigestMethod {X} x:Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\" \
                     Algorithm="
                ),
            ),
            (
                "<ds:SignatureMethod Algorithm=",
                format!(
                    "<ds:SignatureMethod {X} \
                     x:Algorithm=\"http://www.w3.org/2000/09/xmldsig#rsa-sha1\" Algorithm="
                ),
            ),
            (
                "<ds:CanonicalizationMethod Algorithm=",
                format!(
                    "<ds:CanonicalizationMethod {X} \
                     x:Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#WithComments\" Algorithm="
                ),
            ),
            // After the plain one, and in the signature's own namespace.
            (
                "URI=\"#_a1\"",
                "URI=\"#_a1\" ds:URI=\"Cargo.toml\"".to_owned(),
            ),
        ] {
            cases.push((to.clone(), signature_changed(from, &to)));
        }
        all_refused(cases, "form this proxy does not accept");
    }

    #[test]
    fn anything_the_signature_shape_does_not_name_is_refused() {
        const EXC: &str = "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>";
        const EXC_OPEN: &str =
            "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\">";
        const INC: &str = "<ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" PrefixList=\"xs\"/>";
        let stylesheet = "<xsl:stylesheet xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\" \
                          version=\"1.0\"><xsl:template match=\"/\"/></xsl:stylesheet>";
        let mut cases = Vec::new();
        for (from, to) in [
            // A stylesheet, or anything else, inside the exclusive transform.
            (EXC, format!("{EXC_OPEN}{stylesheet}</ds:Transform>")),
            (EXC, format!("{EXC_OPEN}{INC}{INC}</ds:Transform>")),
            (
                EXC,
                format!("{EXC_OPEN}<ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" PrefixList=\"xs\" Other=\"1\"/></ds:Transform>"),
            ),
            (
                EXC,
                format!("{EXC_OPEN}<ds:InclusiveNamespaces PrefixList=\"xs\"/></ds:Transform>"),
            ),
            (EXC, format!("{EXC_OPEN}text</ds:Transform>")),
            // Children nothing reads today.
            (
                "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
                format!("<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\">{stylesheet}</ds:CanonicalizationMethod>"),
            ),
            (
                "<ds:X509Data>",
                "<ds:RetrievalMethod URI=\"Cargo.toml\"/><ds:X509Data>".to_owned(),
            ),
            (
                "<ds:X509Certificate>",
                "<ds:X509IssuerSerial/><ds:X509Certificate>".to_owned(),
            ),
            (
                "</ds:KeyInfo>",
                "</ds:KeyInfo><ds:KeyInfo/>".to_owned(),
            ),
            (
                "</ds:Transforms>",
                "<x:Transform xmlns:x=\"urn:x\" Algorithm=\"http://www.w3.org/TR/1999/REC-xslt-19991116\"/></ds:Transforms>".to_owned(),
            ),
            ("</ds:DigestValue>", "<x:y xmlns:x=\"urn:x\"/></ds:DigestValue>".to_owned()),
            // Attributes nothing reads today, and text where only elements belong.
            ("<ds:Transforms>", "<ds:Transforms Other=\"1\">".to_owned()),
            (
                "<ds:Reference URI=",
                "<ds:Reference Type=\"http://www.w3.org/2000/09/xmldsig#Object\" URI=".to_owned(),
            ),
            ("<ds:Transforms>", "<ds:Transforms>text".to_owned()),
            ("<ds:SignedInfo>", "<ds:SignedInfo>text".to_owned()),
            ("</ds:Signature>", "text</ds:Signature>".to_owned()),
        ] {
            cases.push((to.clone(), signature_changed(from, &to)));
        }
        all_refused(cases, "form this proxy does not accept");
    }

    #[test]
    fn the_shape_check_refuses_comments_and_instructions_itself() {
        // The document-wide refusal runs first in `accept`; the shape check does not rely on it.
        let mut wrong = Vec::new();
        for (from, to) in [
            ("</ds:SignedInfo>", "<!--x--></ds:SignedInfo>"),
            ("</ds:Transforms>", "<?x y?></ds:Transforms>"),
        ] {
            let xml = signature_changed(from, to);
            let doc = parse(&xml).unwrap();
            let sig = doc
                .descendants(doc.root())
                .into_iter()
                .find(|n| is(&doc, *n, NS_DSIG, "Signature"))
                .unwrap();
            if check_signature_shape(&doc, sig).is_ok() {
                wrong.push(to);
            }
        }
        assert!(wrong.is_empty(), "accepted: {wrong:?}");
    }

    /// Metadata pinning `MAX_SIGNING_CERTS` signing certificates is read, and one more is
    /// refused at start: each response is checked against every one.
    #[test]
    fn metadata_pins_at_most_its_signing_certificates() {
        let certs_in = |xml: &str| {
            let mut found = Vec::new();
            let mut rest = xml;
            while let Some(i) = rest.find("X509Certificate>") {
                let after = &rest[i + "X509Certificate>".len()..];
                let end = after.find('<').unwrap_or(after.len());
                let text: String = after[..end].split_whitespace().collect();
                if !text.is_empty() {
                    found.push(text);
                }
                rest = &after[end..];
            }
            found
        };
        let mut usable: Vec<String> = Vec::new();
        for xml in [META, ROLLOVER, META_RSA_2048, META_RSA_8192, KEYCLOAK_META] {
            for c in certs_in(xml) {
                let fits = STANDARD
                    .decode(&c)
                    .is_ok_and(|der| signing_key_bits(&der).is_ok());
                if fits && !usable.contains(&c) {
                    usable.push(c);
                }
            }
        }
        assert!(
            usable.len() > MAX_SIGNING_CERTS,
            "{} certificates",
            usable.len()
        );
        let pinning = |n: usize| {
            let descriptors: String = usable[..n]
                .iter()
                .map(|c| {
                    format!(
                        "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo xmlns:ds=\"{NS_DSIG}\">\
                         <ds:X509Data><ds:X509Certificate>{c}</ds:X509Certificate></ds:X509Data>\
                         </ds:KeyInfo></md:KeyDescriptor>"
                    )
                })
                .collect();
            let at = META.find("<md:KeyDescriptor").unwrap();
            let end = META.find("<md:SingleSignOnService").unwrap();
            format!("{}{descriptors}{}", &META[..at], &META[end..])
        };
        let idp = parse_metadata(&pinning(MAX_SIGNING_CERTS)).unwrap();
        assert_eq!(idp.certs.len(), MAX_SIGNING_CERTS);
        match parse_metadata(&pinning(MAX_SIGNING_CERTS + 1)) {
            Err(SamlError::Metadata(m)) => {
                println!("{} certificates: {m}", MAX_SIGNING_CERTS + 1);
                assert!(m.contains("more than 4 signing certificates"), "{m}");
            }
            other => panic!("{} certificates pinned: {other:?}", MAX_SIGNING_CERTS + 1),
        }
    }

    #[test]
    fn signing_keys_are_rsa_of_2048_bits_or_more() {
        // The fixtures sit at the bounds: MIN_RSA_BITS and MAX_RSA_BITS are read, one bit under
        // MIN_RSA_BITS is refused, and so is the next size past MAX_RSA_BITS a key generator wrote.
        let bits = |meta| {
            let b64: String = cert_of(meta).split_ascii_whitespace().collect();
            signing_key_bits(&STANDARD.decode(b64).unwrap()).unwrap()
        };
        assert_eq!(bits(META_RSA_2048), MIN_RSA_BITS);
        assert_eq!(bits(META_RSA_8192), MAX_RSA_BITS);
        const { assert!(MAX_RSA_BITS < 8200 && 8200 - MAX_RSA_BITS <= 8) };
        let mut wrong = Vec::new();
        for (what, meta, says) in [
            (
                "RSA 1024",
                META_RSA_1024,
                format!("1024-bit RSA; at least {MIN_RSA_BITS}"),
            ),
            (
                "RSA 2047",
                META_RSA_2047,
                format!("{}-bit RSA; at least {MIN_RSA_BITS}", MIN_RSA_BITS - 1),
            ),
            (
                "RSA 8200",
                META_RSA_8200,
                "8200-bit RSA, too large".to_owned(),
            ),
            ("EC P-256", META_EC_P256, "key is EC, not RSA".to_owned()),
        ] {
            match parse_metadata(meta) {
                Err(SamlError::Metadata(m)) if m.contains(&says) => {}
                other => wrong.push(format!("{what} -> {other:?}")),
            }
        }
        for (what, meta) in [
            ("RSA 2048", META_RSA_2048),
            ("RSA 8192", META_RSA_8192),
            ("key a", META),
        ] {
            match parse_metadata(meta) {
                Ok(idp) if idp.certs.len() == 1 => {}
                other => wrong.push(format!("{what} -> {other:?}")),
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The first signing certificate of a metadata fixture, as base64.
    fn cert_of(meta: &str) -> &str {
        let start = meta.find("<ds:X509Certificate>").unwrap() + "<ds:X509Certificate>".len();
        &meta[start..start + meta[start..].find("</ds:X509Certificate>").unwrap()]
    }

    /// The first KeyDescriptor of a metadata fixture.
    fn key_descriptor(meta: &str) -> &str {
        let end = meta.find("</md:KeyDescriptor>").unwrap() + "</md:KeyDescriptor>".len();
        &meta[meta.find("<md:KeyDescriptor").unwrap()..end]
    }

    #[test]
    fn a_rollover_with_one_small_key_is_refused() {
        let kd = key_descriptor(META);
        let both = META.replacen(kd, &format!("{kd}{}", key_descriptor(META_RSA_1024)), 1);
        match parse_metadata(&both) {
            Err(SamlError::Metadata(m)) if m.contains("1024-bit RSA; at least 2048") => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_chain_after_the_signing_certificate_is_neither_checked_nor_pinned() {
        // META with `ca` after key a's certificate, in the same X509Data.
        let chain = |ca: &str| {
            let a = cert_of(META);
            META.replacen(
                &format!("{a}</ds:X509Certificate>"),
                &format!("{a}</ds:X509Certificate><ds:X509Certificate>{ca}</ds:X509Certificate>"),
                1,
            )
        };
        // A CA key this proxy would refuse as a signing key does not stop the start.
        for (what, ca) in [
            ("EC", cert_of(META_EC_P256)),
            ("RSA 1024", cert_of(META_RSA_1024)),
        ] {
            let idp = parse_metadata(&chain(ca)).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(idp.certs, parse_metadata(META).unwrap().certs, "{what}");
        }
        // Key b listed second in key a's X509Data signs nothing: ROLLOVER lists b first.
        let sp = sp_with(&cfg(), &chain(cert_of(ROLLOVER)));
        refused(sp.take(KEY_B), "did not verify");
        assert_eq!(sp.take(SIGNED).unwrap().sid, SID);
    }

    /// The assertion signature's X509Data content in `SIGNED`.
    fn x509_data() -> &'static str {
        let a = signed_assertion();
        let start = a.find("<ds:X509Data>").unwrap() + "<ds:X509Data>".len();
        &a[start..a.find("</ds:X509Data>").unwrap()]
    }

    const SUBJECT: &str = "<ds:X509SubjectName>ST=California,C=US,OU=Google For Work,CN=Google,\
                           L=Mountain View,O=Google Inc.</ds:X509SubjectName>";
    const SKI: &str = "<ds:X509SKI>AAECAwQFBgcICQoLDA0ODxAREhM=</ds:X509SKI>";
    const ISSUER_SERIAL: &str = "<ds:X509IssuerSerial><ds:X509IssuerName>CN=idp.example.test \
                                 signing a</ds:X509IssuerName><ds:X509SerialNumber>12345\
                                 </ds:X509SerialNumber></ds:X509IssuerSerial>";

    #[test]
    fn x509_data_may_name_the_certificate_as_identity_providers_do() {
        // Google Workspace sends X509SubjectName before the certificate. None of these is signed
        // or supplies a key, so each form still verifies under key a alone.
        let cert = x509_data();
        let mut wrong = Vec::new();
        for (what, data) in [
            ("Google Workspace", format!("{SUBJECT}{cert}")),
            ("every name", format!("{SKI}{ISSUER_SERIAL}{cert}{SUBJECT}")),
            ("no certificate", format!("{ISSUER_SERIAL}{SKI}")),
        ] {
            let xml = signature_changed(cert, &data);
            match sp().take(&xml) {
                Ok(v) if v.sid == SID => {}
                other => wrong.push(format!("{what} -> {other:?}")),
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn names_in_x509_data_supply_no_key() {
        // Key b's response, its KeyInfo naming key b every way, against metadata of key a.
        let b = &KEY_B[KEY_B.find("<ds:X509Data>").unwrap() + "<ds:X509Data>".len()
            ..KEY_B.find("</ds:X509Data>").unwrap()];
        let named = KEY_B.replacen(b, &format!("{SUBJECT}{SKI}{ISSUER_SERIAL}{b}"), 1);
        refused(sp().take(&named), "did not verify");
    }

    #[test]
    fn x509_data_holds_only_the_listed_names() {
        let cert = x509_data();
        let serial =
            |inner: &str| format!("<ds:X509IssuerSerial>{inner}</ds:X509IssuerSerial>{cert}");
        const NAME: &str = "<ds:X509IssuerName>CN=a</ds:X509IssuerName>";
        const NUMBER: &str = "<ds:X509SerialNumber>1</ds:X509SerialNumber>";
        let mut cases = Vec::new();
        for data in [
            serial(&format!("{NUMBER}{NAME}")),
            serial(NAME),
            serial(&format!("{NAME}{NUMBER}{NUMBER}")),
            serial(&format!(
                "{NAME}<ds:X509SerialNumber><x/></ds:X509SerialNumber>"
            )),
            format!("<ds:X509SubjectName>CN=<x/></ds:X509SubjectName>{cert}"),
            format!("<ds:X509CRL>AAAA</ds:X509CRL>{cert}"),
            format!("<x:X509SKI xmlns:x=\"urn:x\">AAAA</x:X509SKI>{cert}"),
        ] {
            cases.push((data.clone(), signature_changed(cert, &data)));
        }
        all_refused(cases, "form this proxy does not accept");
    }

    #[test]
    fn a_prefix_list_is_a_few_short_distinct_prefixes() {
        // FULL_SHAPE lists xs on both exclusive c14n steps. Eight prefixes pass the shape; the
        // ninth is refused before bergshamra canonicalizes anything, as is a repeat, a long or a
        // malformed prefix.
        let with = |list: &str| {
            FULL_SHAPE.replace(" PrefixList=\"xs\"", &format!(" PrefixList=\"{list}\""))
        };
        // The lists are signed, so a changed one no longer verifies, but it passes the shape.
        let prefixes = |n: usize| {
            let mut list = vec!["xs".to_owned()];
            list.extend((1..n).map(|i| format!("p{i}")));
            list.join(" ")
        };
        let longest = format!("xs {}", "p".repeat(MAX_PREFIX_BYTES));
        for list in [
            prefixes(MAX_INCLUSIVE_PREFIXES),
            "#default xs".into(),
            longest,
        ] {
            refused(sp().take(&with(&list)), "did not verify");
        }
        let mut cases = Vec::new();
        for list in [
            prefixes(MAX_INCLUSIVE_PREFIXES + 1),
            "xs xs".to_owned(),
            format!("xs {}", "p".repeat(MAX_PREFIX_BYTES + 1)),
            "xs 1p".to_owned(),
            "xs p:q".to_owned(),
            "xs p\u{a0}q".to_owned(),
            // The review's form: one token per element the canonicalization renders.
            (0..15_000).map(|i| format!("p{i} ")).collect(),
        ] {
            cases.push((list.chars().take(40).collect(), with(&list)));
        }
        all_refused(cases, "form this proxy does not accept");
    }

    #[test]
    fn the_stated_figures_are_their_constants() {
        // docs/architecture.md and the comments give each bound by its constant's name and this
        // figure; the tests beside these hold each at its limit.
        assert_eq!(MAX_RESPONSE_BYTES, 256 * 1024);
        assert_eq!(
            (MAX_DEPTH, MAX_ATTRIBUTES, MAX_NAMESPACES_IN_SCOPE),
            (64, 64, 64)
        );
        assert_eq!((MAX_INCLUSIVE_PREFIXES, MAX_PREFIX_BYTES), (8, 64));
        assert_eq!(MAX_NAMESPACE_URI_BYTES, 256);
        assert_eq!(BYTES_PER_NODE, 6);
        assert_eq!((C14N_BYTES_PER_BYTE, C14N_BASE_BYTES), (10, 16 * 1024));
        assert_eq!(c14n_budget(MAX_RESPONSE_BYTES), 2_637_824);
        assert_eq!((CHECKS_AT_ONCE, CHECKS_WAITING), (2, 16));
        assert_eq!(FLOW_SECS, 300);
        assert_eq!(MAX_SPENT, 100_000);
        assert_eq!((MIN_RSA_BITS, MAX_RSA_BITS), (2048, 8192));
        assert_eq!(
            (QUOTED_CHARS, QUOTED_MAX_BYTES, REFUSAL_MAX_BYTES),
            (100, 1034, 3614)
        );
        assert_eq!(MAX_SIGNING_CERTS, 4);
        // docs/bounds.md gives these.
        use crate::config as c;
        assert_eq!(c::SETTING_MAX_BYTES, 256);
        assert_eq!(
            (c::MAX_CONNECTIONS, c::AUDIT_DAYS_MAX, c::MAX_DIRECTORY_URLS),
            (4096, 1830, 8)
        );
        assert_eq!(
            (c::MAX_STAGED_MB, c::MAX_SCAN_TIMEOUT_SECS),
            (1_048_576, 3600)
        );
        assert_eq!(c::CHECK_INTERVAL_SECS, 30..=86_400);
        assert_eq!(crate::directory::CALL_BUDGET.as_secs(), 30);
        assert_eq!(crate::bodies::BODIES_HELD_MAX_BYTES, 38_965_680);
        assert_eq!(crate::sso::ACS_BODY_LIMIT, 1_082_380);
        assert_eq!(
            (crate::web::GATED_BODY_LIMIT, crate::web::LOGIN_BODY_LIMIT),
            (2_097_152, 8192)
        );
        assert_eq!(crate::server::CONNECTION_BUFFER_BYTES, 65_536);
        assert_eq!(crate::server::ACCEPT_ERROR_PAUSE.as_millis(), 100);
        assert_eq!(
            (
                crate::logfile::LOG_DAY_MAX_BYTES,
                crate::logfile::LOG_NOTE_MAX_BYTES
            ),
            (33_554_432, 256)
        );
        use crate::auth::{throttle_capacity, MAX_FAILED_SIGNINS_PER_ADDRESS, THROTTLE_KEY_BYTES};
        assert_eq!(
            (THROTTLE_KEY_BYTES, MAX_FAILED_SIGNINS_PER_ADDRESS),
            (448, 100)
        );
        assert_eq!(
            (
                throttle_capacity(5),
                throttle_capacity(30),
                throttle_capacity(100)
            ),
            (9169, 5217, 2364)
        );
        use crate::refusals as r;
        assert_eq!(
            (
                r::REFUSAL_BYTES_PER_HOUR,
                r::ROW_STORED_BYTES,
                r::REFUSAL_BYTES_PER_DAY
            ),
            (131_072, 64, 3_641_088)
        );
        assert_eq!(
            (
                crate::refusals::REFUSAL_ROW_MAX_BYTES,
                crate::refusals::REFUSALS_HELD_MAX_BYTES
            ),
            (4728, 4_841_472)
        );
    }

    #[test]
    fn elements_nest_to_the_depth_limit_and_no_deeper() {
        let nested = |n: usize| format!("{}{}", "<a>".repeat(n), "</a>".repeat(n));
        let deepest = (1..=2 * MAX_DEPTH as usize)
            .take_while(|&n| parse(&nested(n)).is_ok())
            .last()
            .unwrap();
        assert_eq!(deepest, MAX_DEPTH as usize);
    }

    #[test]
    fn a_namespace_uri_of_the_limit_is_read_and_a_longer_one_is_not() {
        let declared = |n: usize| format!("<a xmlns=\"urn:{}\"/>", "u".repeat(n - 4));
        parse(&declared(MAX_NAMESPACE_URI_BYTES)).unwrap();
        let e = parse(&declared(MAX_NAMESPACE_URI_BYTES + 1)).unwrap_err();
        assert!(
            e.contains(&format!("longer than {MAX_NAMESPACE_URI_BYTES} bytes")),
            "{e}"
        );
    }

    #[test]
    fn a_flow_lasts_its_seconds_and_no_longer() {
        let sp = sp();
        let (_, flow) = sp.start(at());
        assert!(sp.flow_request(Some(&flow), at() + FLOW_SECS - 1).is_ok());
        match sp.flow_request(Some(&flow), at() + FLOW_SECS) {
            Err(SamlError::Refused(m)) => assert!(m.contains("did not start"), "{m}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_response_of_256_kib_is_read_and_a_larger_one_is_not() {
        // Whitespace after the signed assertion leaves its signature whole.
        let padded = |len: usize| {
            let fill = " ".repeat(len - SIGNED.len());
            SIGNED.replacen("</samlp:Response>", &format!("{fill}</samlp:Response>"), 1)
        };
        let at_limit = padded(MAX_RESPONSE_BYTES);
        assert_eq!(at_limit.len(), MAX_RESPONSE_BYTES);
        assert_eq!(sp().take(&at_limit).unwrap().sid, SID);
        refused(sp().take(&padded(MAX_RESPONSE_BYTES + 1)), "too large");
        // Measured before it is decoded: this is not base64, and is refused for its size.
        let sp = sp();
        let flow = sp.flow_for("_req1", at() + FLOW_SECS);
        let long = "!".repeat(MAX_RESPONSE_BYTES.div_ceil(3) * 4 + 1);
        refused(sp.accept(&long, Some(&flow), at()), "too large");
    }

    #[test]
    fn attributes_and_namespaces_in_scope_are_counted_before_the_parser_scans_them() {
        // uppsala scans an element's earlier attributes for each attribute, and the namespaces in
        // scope for each prefixed name. Each limit holds those scans to 64 entries whatever the
        // input, so parsing costs at most a constant per byte. That each count comes before its
        // scan shows in which refusal wins where both apply: an attribute past the limit that
        // repeats an earlier one, and declarations past the limit on an element whose own prefix
        // is undeclared, are refused by the count, which a count after the scan would not be.
        let attrs = |n: usize| (0..n).map(|i| format!(" a{i}=\"\"")).collect::<String>();
        let decls = |p: &str, n: usize| {
            (0..n)
                .map(|i| format!(" xmlns:{p}{i}=\"urn:{p}{i}\""))
                .collect::<String>()
        };
        let (a, half) = (MAX_ATTRIBUTES, MAX_NAMESPACES_IN_SCOPE / 2);
        let too_many_attributes = format!("more than {a} attributes");
        let too_many_attributes = Some(too_many_attributes.as_str());
        let too_many_declarations =
            format!("More than {MAX_NAMESPACES_IN_SCOPE} namespace declarations");
        let too_many_declarations = Some(too_many_declarations.as_str());
        let mut wrong = Vec::new();
        for (what, xml, refusal) in [
            ("the most attributes", format!("<r{}/>", attrs(a)), None),
            (
                "one attribute more",
                format!("<r{}/>", attrs(a + 1)),
                too_many_attributes,
            ),
            (
                "declarations are attributes",
                format!("<r{}{}/>", attrs(a - 4), decls("p", 5)),
                too_many_attributes,
            ),
            (
                // Each sibling's declarations leave scope with it, closed by a tag or by `/>`.
                "half and half in scope, three times over",
                format!(
                    "<p0:r{}><q0:c{}/><q0:c{}></q0:c><q0:c{}/></p0:r>",
                    decls("p", half),
                    decls("q", half),
                    decls("q", half),
                    decls("q", half)
                ),
                None,
            ),
            (
                "half and one more in scope",
                format!(
                    "<p0:r{}><q0:c{}/></p0:r>",
                    decls("p", half),
                    decls("q", half + 1)
                ),
                too_many_declarations,
            ),
            (
                "one attribute more that repeats the first",
                format!("<r{} a0=\"\"/>", attrs(a)),
                too_many_attributes,
            ),
            (
                "one more in scope on an element of an undeclared prefix",
                format!(
                    "<p0:r{}><u:c{}/></p0:r>",
                    decls("p", half),
                    decls("q", half + 1)
                ),
                too_many_declarations,
            ),
            // The review's forms, within the size limit: a start tag of 20,000 attributes or of
            // 10,000 declarations, and declarations spread over nesting before prefixed names.
            (
                "a start tag of 20,000 attributes",
                format!("<r{}/>", attrs(20_000)),
                too_many_attributes,
            ),
            (
                "a start tag of 10,000 declarations",
                format!("<p0:r{}/>", decls("p", 10_000)),
                too_many_attributes,
            ),
            (
                "8 declarations at each of 16 levels",
                format!(
                    "<r>{}{}{}</r>",
                    (0..16)
                        .map(|l| format!("<c{}>", decls(&format!("p{l}_"), 8)))
                        .collect::<String>(),
                    "<p0_0:x/>".repeat(1000),
                    "</c>".repeat(16)
                ),
                too_many_declarations,
            ),
        ] {
            match (parse(&xml), refusal) {
                (Ok(_), None) => {}
                (Err(e), Some(says)) if e.contains(says) => {}
                (r, _) => wrong.push(format!("{what} -> {:?}", r.map(|_| ()))),
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        // Through the sign-in: refused at the parse, before any signature is read.
        refused(
            sp().take(&format!("<samlp:Response{}/>", attrs(20_000))),
            &format!("more than {a} attributes"),
        );
    }

    /// Bytes of owned strings in `doc`: what uppsala decoded or copied rather than sliced from
    /// the input.
    fn retained_bytes(doc: &Document<'_>) -> usize {
        use std::borrow::Cow;
        use uppsala::NodeKind;
        // The Cow itself is the question: owned or borrowed.
        #[allow(clippy::ptr_arg)]
        fn owned(s: &Cow<'_, str>) -> usize {
            match s {
                Cow::Owned(o) => o.len(),
                Cow::Borrowed(_) => 0,
            }
        }
        fn name(q: &uppsala::QName<'_>) -> usize {
            q.namespace_uri.as_ref().map_or(0, owned)
                + q.prefix.as_ref().map_or(0, owned)
                + owned(&q.local_name)
        }
        doc.descendants(doc.root())
            .into_iter()
            .map(|n| match doc.node_kind(n) {
                Some(NodeKind::Element(e)) => {
                    name(&e.name)
                        + e.attributes
                            .iter()
                            .map(|a| name(&a.name) + owned(&a.value))
                            .sum::<usize>()
                        + e.namespace_declarations
                            .iter()
                            .map(|(p, u)| owned(p) + owned(u))
                            .sum::<usize>()
                }
                Some(NodeKind::Text(t) | NodeKind::CData(t) | NodeKind::Comment(t)) => owned(t),
                Some(NodeKind::ProcessingInstruction(pi)) => {
                    owned(&pi.target) + pi.data.as_ref().map_or(0, owned)
                }
                _ => 0,
            })
            .sum()
    }

    /// uppsala with this proxy's other limits but no URI or retained-bytes limit.
    fn parse_unbudgeted(xml: &str) -> Document<'_> {
        uppsala::Parser::new()
            .with_forbid_dtd(true)
            .with_max_depth(MAX_DEPTH)
            .with_max_attributes(MAX_ATTRIBUTES)
            .with_max_namespace_bindings(MAX_NAMESPACES_IN_SCOPE)
            .parse(xml)
            .unwrap()
    }

    #[test]
    fn a_namespace_uri_written_with_a_reference_is_not_copied_past_the_input() {
        // uppsala copies a URI it decoded onto each element and attribute in its scope. The
        // review's form, a default namespace of a reference and 128 KiB, held 258 MB from 64 KiB.
        // Here 1,000 elements under a 16 KiB URI, then 2,000 under a 240-byte one: the length
        // limit refuses the first, the retained-bytes limit the second.
        let doc_of = |pad: usize, n: usize| {
            format!(
                "<r xmlns=\"urn:&#x61;{}\">{}</r>",
                "a".repeat(pad),
                "<c/>".repeat(n)
            )
        };
        let long = doc_of(16 * 1024, 1000);
        let held = retained_bytes(&parse_unbudgeted(&long));
        assert!(held > 1000 * 16 * 1024, "{held} bytes held");
        assert!(held > 500 * long.len(), "{held} from {}", long.len());
        let e = parse(&long).unwrap_err();
        assert!(e.contains("namespace URI is longer than 256 bytes"), "{e}");

        let short = doc_of(240, 2000);
        let held = retained_bytes(&parse_unbudgeted(&short));
        assert!(held > 2000 * 240, "{held} bytes held");
        assert!(held > 50 * short.len(), "{held} from {}", short.len());
        let e = parse(&short).unwrap_err();
        assert!(
            e.contains(&format!(
                "holds more than {} bytes of decoded strings",
                short.len()
            )),
            "{e}"
        );
        // The same copies onto attributes of the prefix, on elements of no namespace.
        let attrs = format!(
            "<r xmlns:p=\"urn:&#x61;{}\">{}</r>",
            "a".repeat(240),
            "<c p:a=\"\"/>".repeat(1000)
        );
        let held = retained_bytes(&parse_unbudgeted(&attrs));
        assert!(held > 1000 * 240, "{held} bytes held");
        let e = parse(&attrs).unwrap_err();
        assert!(e.contains("bytes of decoded strings"), "{e}");

        for (what, xml) in [("long", long), ("short", short)] {
            let wrapped =
                format!("<samlp:Response xmlns:samlp=\"{NS_PROTOCOL}\">{xml}</samlp:Response>");
            match sp().take(&wrapped) {
                Err(SamlError::Refused(m)) if m.contains("is refused") => {}
                other => panic!("{what}: {other:?}"),
            }
        }
    }

    #[test]
    fn identity_providers_write_short_namespaces_and_no_references_in_them() {
        // Every fixture holds no more decoded bytes than its own length, and the longest
        // namespace URI in them is 41 bytes, far under the limit.
        let mut longest = 0;
        for (name, xml) in fixtures() {
            let doc = parse(xml).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(retained_bytes(&doc) <= xml.len(), "{name}");
            for n in doc.descendants(doc.root()) {
                if let Some(e) = doc.element(n) {
                    for (_, uri) in &e.namespace_declarations {
                        longest = longest.max(uri.len());
                    }
                }
            }
        }
        assert_eq!(longest, 41);
        assert!(longest <= MAX_NAMESPACE_URI_BYTES / 2, "{longest}");
    }

    /// Every response and metadata fixture, by name. `every_fixture_file_is_listed` holds it to
    /// the files in tests/fixtures/saml.
    fn fixtures() -> [(&'static str, &'static str); 19] {
        [
            ("SIGNED", SIGNED),
            ("BOTH", BOTH),
            ("RESPONSE_ONLY", RESPONSE_ONLY),
            ("KEY_B", KEY_B),
            ("ELSEWHERE", ELSEWHERE),
            ("ADFS", ADFS),
            ("ENTRA", ENTRA),
            ("FULL_SHAPE", FULL_SHAPE),
            ("KEYCLOAK", KEYCLOAK),
            ("SIMPLESAMLPHP", SIMPLESAMLPHP),
            ("META", META),
            ("ROLLOVER", ROLLOVER),
            ("KEYCLOAK_META", KEYCLOAK_META),
            ("META_RSA_1024", META_RSA_1024),
            ("META_RSA_2047", META_RSA_2047),
            ("META_RSA_2048", META_RSA_2048),
            ("META_RSA_8192", META_RSA_8192),
            ("META_RSA_8200", META_RSA_8200),
            ("META_EC_P256", META_EC_P256),
        ]
    }

    #[test]
    fn every_fixture_file_is_listed() {
        // A fixture added to the directory and not to the list would go unchecked by every test
        // that walks the list; each file's text must be one of the list's, once.
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/saml");
        let mut files = 0;
        let mut missing = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let text = std::fs::read_to_string(&path).unwrap();
            files += 1;
            if fixtures().iter().filter(|(_, x)| *x == text).count() != 1 {
                missing.push(path.display().to_string());
            }
        }
        assert!(missing.is_empty(), "not listed in fixtures(): {missing:?}");
        assert_eq!(files, fixtures().len());
    }

    /// The signatures of `xml` checked against `meta`'s certificates under a budget of `budget`
    /// canonical bytes: "valid" or the reason for each, or the refusal, and the bytes the
    /// budget gave.
    fn verify_within(meta: &str, xml: &str, budget: usize) -> (Result<Vec<String>, String>, usize) {
        let doc = parse(xml).unwrap();
        let (results, used) = sp_with(&cfg(), meta).verify_signatures(&doc, budget);
        let reasons = results
            .map(|rs| {
                rs.into_iter()
                    .map(|r| match r {
                        VerifyResult::Valid { .. } => "valid".to_owned(),
                        VerifyResult::Invalid { reason } => reason,
                    })
                    .collect()
            })
            .map_err(|e| e.to_string());
        (reasons, used)
    }

    /// The exclusive canonical form of `node`'s subtree less `without`'s.
    fn exclusive(doc: &Document<'_>, node: NodeId, without: Option<NodeId>) -> Vec<u8> {
        let mut set = bergshamra_xml::NodeSet::tree_without_comments(node, doc);
        if let Some(cut) = without {
            for n in doc.descendants(cut) {
                set.remove_id(n);
            }
            set.remove_id(cut);
        }
        bergshamra_c14n::canonicalize_doc(
            doc,
            bergshamra_c14n::C14nMode::Exclusive,
            Some(&set),
            &[] as &[&str],
        )
        .unwrap()
    }

    #[test]
    fn a_signature_is_canonicalized_once_whatever_the_number_of_pinned_certificates() {
        // The budget counts the assertion without its signature and the SignedInfo, once each:
        // one key manager holds every pinned certificate and tries each on the one digest. The
        // response signed by the rollover's other key is the one a manager per certificate would
        // canonicalize twice.
        assert_eq!(sp_with(&cfg(), ROLLOVER).idp.certs.len(), 2);
        for (what, meta, xml) in [
            ("one certificate", META, SIGNED),
            ("two, signed by the first", ROLLOVER, SIGNED),
            ("two, signed by the other", ROLLOVER, KEY_B),
        ] {
            let doc = parse(xml).unwrap();
            let assertion = doc
                .descendants(doc.root())
                .into_iter()
                .find(|n| is(&doc, *n, NS_ASSERTION, "Assertion"))
                .unwrap();
            let sig = children_named(&doc, assertion, NS_DSIG, "Signature")[0];
            let info = children_named(&doc, sig, NS_DSIG, "SignedInfo")[0];
            let expected =
                exclusive(&doc, assertion, Some(sig)).len() + exclusive(&doc, info, None).len();
            let (r, used) = verify_within(meta, xml, usize::MAX);
            assert_eq!(r, Ok(vec!["valid".to_owned()]), "{what}");
            assert_eq!(used, expected, "{what}");
            assert!(sp_with(&cfg(), meta).take(xml).is_ok(), "{what}");
        }
    }

    #[test]
    fn identity_providers_responses_canonicalize_well_inside_the_budget() {
        // The budget's basis: the canonical bytes each response fixture's signatures produce, per
        // byte of the response, the Keycloak capture's Response and Assertion signatures included.
        let (mut worst, mut others) = (0.0f64, 0.0f64);
        for (name, meta, xml) in [
            ("assertion signed", META, SIGNED),
            ("both signed", META, BOTH),
            ("response signed", META, RESPONSE_ONLY),
            ("key b", ROLLOVER, KEY_B),
            ("AD FS", META, ADFS),
            ("Entra ID", META, ENTRA),
            ("full shape", META, FULL_SHAPE),
            ("Keycloak", KEYCLOAK_META, KEYCLOAK),
            ("SimpleSAMLphp", META, SIMPLESAMLPHP),
        ] {
            let (r, used) = verify_within(meta, xml, usize::MAX);
            assert!(
                r.as_ref().is_ok_and(|v| v.iter().all(|r| r == "valid")),
                "{name}: {r:?}"
            );
            let ratio = used as f64 / xml.len() as f64;
            eprintln!(
                "{name}: {} bytes, {used} canonical, {ratio:.3} per byte",
                xml.len()
            );
            worst = worst.max(ratio);
            if name != "SimpleSAMLphp" {
                others = others.max(ratio);
            }
        }
        // SimpleSAMLphp's typed and null values are the most, 4.0; the budget is over twice that.
        // The figures C14N_BYTES_PER_BYTE's comment gives.
        assert!((3.95..4.05).contains(&worst), "{worst}");
        assert!(others <= 1.3, "{others}");
        assert!(2.0 * worst < C14N_BYTES_PER_BYTE as f64, "{worst}");
    }

    #[test]
    fn a_simplesamlphp_response_near_the_size_limit_signs_in() {
        // Exclusive c14n declares xsi again on each of its 4,000 values, under both signatures.
        assert!(SIMPLESAMLPHP.len() > MAX_RESPONSE_BYTES * 9 / 10);
        assert!(SIMPLESAMLPHP.matches("xsi:nil=").count() >= 1000);
        let v = sp().take(SIMPLESAMLPHP).unwrap();
        assert_eq!(v.sid, SID);
    }

    #[test]
    fn the_worst_form_identity_providers_write_fits_the_budget() {
        // The SimpleSAMLphp response with every group a null value, unprefixed: the form the
        // budget's derivation puts at 6.4 canonical bytes per byte. The digests no longer match,
        // but each signature is canonicalized as far as its reference before that is known.
        let start = SIMPLESAMLPHP
            .find("<saml:Attribute Name=\"groups\"")
            .unwrap();
        let end = SIMPLESAMLPHP[start..].find("</saml:Attribute>").unwrap() + start;
        let open_end = SIMPLESAMLPHP[start..].find('>').unwrap() + start + 1;
        let fill = MAX_RESPONSE_BYTES - (SIMPLESAMLPHP.len() - (end - open_end)) - 64;
        let nil = "<AttributeValue xsi:nil=\"true\"/>";
        let xml = format!(
            "{}{}{}",
            &SIMPLESAMLPHP[..open_end],
            nil.repeat(fill / nil.len()),
            &SIMPLESAMLPHP[end..]
        );
        assert!(xml.len() <= MAX_RESPONSE_BYTES);
        let (r, used) = verify_within(META, &xml, usize::MAX);
        assert!(r.is_ok(), "{r:?}");
        let ratio = used as f64 / xml.len() as f64;
        eprintln!("{} bytes, {used} canonical, {ratio:.3} per byte", xml.len());
        assert!(
            (6.15..6.25).contains(&ratio),
            "{ratio}: the 6.2 C14N_BYTES_PER_BYTE gives"
        );
        assert!(used < c14n_budget(xml.len()), "{used}");
    }

    #[test]
    fn a_reference_outside_the_streaming_path_is_not_canonicalized_under_a_budget() {
        // The transforms reversed take bergshamra's generic pipeline, which no budget bounds.
        let reversed = signature_changed(
            &format!(
                "<ds:Transform Algorithm=\"{ENVELOPED}\"/><ds:Transform Algorithm=\"{EXC_C14N}\"/>"
            ),
            &format!(
                "<ds:Transform Algorithm=\"{EXC_C14N}\"/><ds:Transform Algorithm=\"{ENVELOPED}\"/>"
            ),
        );
        let (r, used) = verify_within(META, &reversed, usize::MAX);
        let [reason] = &r.unwrap()[..] else {
            panic!("one signature")
        };
        assert!(
            reason.contains("outside the bounded canonicalization"),
            "{reason}"
        );
        assert_eq!(used, 0);
    }

    /// The review's c14n amplification form: a prefix declared on the assertion with a long URI and
    /// used by thousands of its children, each of which exclusive c14n gives the declaration again.
    fn c14n_amplified() -> String {
        let uri = format!("urn:{}", "p".repeat(240));
        let children = "<p:c/>".repeat(30_000);
        let a = signed_assertion();
        let open_end = a.find('>').unwrap();
        let close = a.rfind("</saml:Assertion>").unwrap();
        let amplified = format!(
            "{} xmlns:p=\"{uri}\"{}{children}{}",
            &a[..open_end],
            &a[open_end..close],
            &a[close..]
        );
        SIGNED.replace(a, &amplified)
    }

    #[test]
    fn canonical_bytes_over_the_budget_are_refused_before_the_signature_is_checked() {
        // With the URI limit the review's 2.45 GB is about 45 bytes out per byte in; the budget
        // stops it at its limit.
        let xml = c14n_amplified();
        assert!(xml.len() <= MAX_RESPONSE_BYTES, "{}", xml.len());
        let budget = c14n_budget(xml.len());
        // Unbounded it is read through, and the digest of the changed assertion differs.
        let (r, unbounded) = verify_within(META, &xml, usize::MAX);
        assert!(r.is_ok(), "{r:?}");
        assert!(unbounded > 30_000 * 240, "{unbounded}");
        assert!(unbounded > 2 * budget, "{unbounded} against {budget}");
        let (r, used) = verify_within(META, &xml, budget);
        let e = r.unwrap_err();
        assert!(e.contains("bytes canonicalized"), "{e}");
        assert!(used <= budget, "{used} against {budget}");
        refused(
            sp().take(&xml),
            &format!("longer than {budget} bytes canonicalized"),
        );
    }

    #[test]
    fn canonicalization_stops_at_the_node_where_its_sink_is_exhausted() {
        // A sink that is exhausted after 1,000 bytes and counts the writes it gets after that:
        // the node being rendered finishes, and no other node is visited.
        struct Counting {
            bytes: usize,
            late_writes: usize,
        }
        impl bergshamra_c14n::C14nSink for Counting {
            fn write(&mut self, bytes: &[u8]) {
                if self.exhausted() {
                    self.late_writes += 1;
                }
                self.bytes += bytes.len();
            }
            fn exhausted(&self) -> bool {
                self.bytes >= 1000
            }
        }
        let xml = format!("<r>{}</r>", "<c a=\"1\">t</c>".repeat(10_000));
        let doc = parse(&xml).unwrap();
        let mut sink = Counting {
            bytes: 0,
            late_writes: 0,
        };
        let r = bergshamra_c14n::canonicalize_doc_to(
            &doc,
            bergshamra_c14n::C14nMode::Exclusive,
            None,
            &[] as &[&str],
            &mut sink,
        );
        assert!(r.is_err());
        assert!(sink.late_writes < 10, "{} late writes", sink.late_writes);
        // Run out on the last byte, with no node left to visit: still refused, not a short form.
        let doc = parse("<r/>").unwrap();
        let mut out = Vec::new();
        let budget = C14nBudget::new("<r></r>".len() - 1);
        let r = bergshamra_c14n::canonicalize_doc_bounded_to(
            &doc,
            bergshamra_c14n::C14nMode::Exclusive,
            None,
            &[] as &[&str],
            &mut out,
            &budget,
        );
        assert!(r.is_err(), "{:?}", String::from_utf8_lossy(&out));
        assert_eq!(out, b"<r></r"[..]);
    }

    /// A deterministic stream of numbers for generated documents.
    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// A document of at most `MAX_RESPONSE_BYTES`, mixing what amplifies: namespace URIs short
    /// and long, plain and written with references; prefixes declared on one element and used
    /// by many below it; references in values and text; deep and wide nesting. A third of the
    /// documents use short plain URIs and few children per prefix, a third long plain URIs and
    /// many, and a third anything.
    fn generated(rng: &mut XorShift) -> String {
        let mode = rng.below(3);
        let budget = 1024 + rng.below(MAX_RESPONSE_BYTES - 8192);
        let mut out = String::from("<r xmlns:q=\"urn:q\">");
        // The open elements, each with the prefix it declares.
        let mut open: Vec<(String, String)> = vec![("r".to_owned(), "q".to_owned())];
        while out.len() < budget {
            match rng.below(10) {
                0 | 1 if open.len() < 40 => {
                    let p = format!("p{}", rng.below(6));
                    let (pad, reference) = match mode {
                        0 => ([0, 20][rng.below(2)], false),
                        1 => (200, false),
                        _ => ([0, 20, 200, 300][rng.below(4)], rng.below(2) == 0),
                    };
                    let uri = format!(
                        "urn:{}{}",
                        if reference { "&#x61;" } else { "" },
                        "u".repeat(pad)
                    );
                    let tag = format!("q:e{}", rng.below(3));
                    out.push_str(&format!("<{tag} xmlns:{p}=\"{uri}\">"));
                    open.push((tag, p));
                }
                2 if open.len() > 1 => {
                    out.push_str(&format!("</{}>", open.pop().unwrap().0));
                }
                3..=5 => {
                    let p = &open[rng.below(open.len())].1;
                    let n = match mode {
                        0 => 1 + rng.below(3),
                        _ => 1 + rng.below(400),
                    };
                    for _ in 0..n {
                        out.push_str(&format!("<{p}:c/>"));
                    }
                }
                6 => out.push_str("<q:t a=\"x &amp; y\" q:b=\"&#x41;\">a &lt; b</q:t>"),
                _ => out.push_str(&"text ".repeat(1 + rng.below(50))),
            }
        }
        while let Some((tag, _)) = open.pop() {
            out.push_str(&format!("</{tag}>"));
        }
        out
    }

    #[test]
    fn generated_documents_stay_within_both_budgets_or_are_refused() {
        // Whatever the parser keeps is at most the input's length, and every canonical byte of
        // a document fits its budget, which never changes the bytes: the same as unbounded.
        let mut rng = XorShift(0x5eed_5a41_c14e_b0d9);
        let (mut kept, mut parse_refused, mut c14n_refused) = (0, 0, 0);
        for _ in 0..48 {
            let xml = generated(&mut rng);
            assert!(xml.len() <= MAX_RESPONSE_BYTES, "{}", xml.len());
            let doc = match parse(&xml) {
                Ok(d) => d,
                Err(_) => {
                    parse_refused += 1;
                    continue;
                }
            };
            assert!(retained_bytes(&doc) <= xml.len());
            let budget = C14nBudget::new(c14n_budget(xml.len()));
            let mut out = Vec::new();
            let r = bergshamra_c14n::canonicalize_doc_bounded_to(
                &doc,
                bergshamra_c14n::C14nMode::Exclusive,
                None,
                &[] as &[&str],
                &mut out,
                &budget,
            );
            assert!(out.len() <= budget.limit());
            assert_eq!(budget.used(), out.len());
            match r {
                Ok(()) => {
                    let whole = bergshamra_c14n::canonicalize_doc(
                        &doc,
                        bergshamra_c14n::C14nMode::Exclusive,
                        None,
                        &[] as &[&str],
                    )
                    .unwrap();
                    assert_eq!(out, whole);
                    kept += 1;
                }
                Err(_) => c14n_refused += 1,
            }
        }
        // Each outcome happens, so neither budget is checked only where it cannot bind.
        assert!(
            kept > 0 && parse_refused > 0 && c14n_refused > 0,
            "{kept} kept, {parse_refused} refused at the parse, {c14n_refused} at c14n"
        );
    }

    /// The uppsala the heap bound below was derived from, as patched in patches/uppsala, whose
    /// files and lines it cites. Its sizes and its parse are the bound's basis, so
    /// `the_heap_bound_was_derived_for_this_uppsala` fails when Cargo.lock names another.
    const DERIVED_FOR_UPPSALA: &str = "0.12.1";
    /// Bytes of a node in uppsala's arena (`NodeData`, src/dom.rs:376; `uppsala::dom::NODE_BYTES`),
    /// of an attribute (`Attribute`, src/dom.rs:184) and of a namespace declaration (a pair of
    /// `Cow<str>`, src/dom.rs:290), on a 64-bit target.
    const NODE: usize = 216;
    const ATTRIBUTE: usize = 96;
    const DECLARATION: usize = 48;
    /// Bytes per entry of a hashbrown table at its largest: just after it doubles, 16/7 buckets an
    /// entry, each its entry and a control byte, and while it doubles the old table too, half as
    /// many again: 24/7 of (entry + 1), in thousandths.
    const fn table_peak_milli(entry: usize) -> usize {
        (entry + 1) * 24_000 / 7
    }
    /// Heap per node besides the arena, in thousandths: uppsala's `descendants` walk (src/dom.rs:1694),
    /// its result and its stack each a `Vec<NodeId>` that doubles, 32; bergshamra's node set for a
    /// reference (`FxHashSet<usize>`, bergshamra-xml src/nodeset.rs:25), built by inserting, 30.9;
    /// the `children` vectors its `collect_subtree` (src/nodeset.rs:527) keeps for the open elements,
    /// each node in one of them, doubling, 16; and a text node's decoded string, `String::new` grown
    /// by pushes, whose first allocation is at least 8 bytes.
    const PER_NODE_MILLI: usize = 32_000 + table_peak_milli(8) + 16_000 + 8_000;
    /// The most heap `accept` holds at once per byte of response, and a fixed part. Derived from
    /// uppsala 0.12.1 (`DERIVED_FOR_UPPSALA`), bergshamra 0.12.0 and `accept`, not fitted, in the
    /// allocator's terms (bytes asked for; a reallocation counts as its change in size), which is
    /// what the test measures. For a response of L bytes:
    ///
    /// - The arena: the parse admits L / `BYTES_PER_NODE` + 1 nodes, and uppsala reserves room for
    ///   them and two more once and never grows it (`Parser::with_max_nodes`; patches/uppsala
    ///   src/pull.rs, `DomSink::with_node_limit`): 216 / 6, 36 per byte. Without the cap uppsala
    ///   reserves L/40 nodes below 256 KiB and L/14 from it (src/pull.rs:1217) and doubles, and its
    ///   densest form, `<a/>x`, is two nodes in five bytes: 86.4 per byte when the reservation
    ///   fits, 172.8 just after a doubling; the review measured 132.4 at the switch.
    /// - Per node besides the arena (`PER_NODE_MILLI`): 86.9 bytes, 14.48 per byte.
    /// - Per byte of markup, the most any markup costs: an attribute is at least 5 bytes (` a=""`)
    ///   and 96 in its element's exactly sized vector (src/pull.rs:877); an ID attribute (`ID`,
    ///   `Id`, `id`, `AssertionID`) is at least 6 and also an entry in bergshamra's ID map
    ///   (`String` and `NodeId`, 32 bytes, 113.1 at the map's peak; bergshamra-dsig
    ///   src/verify.rs:3808), (96 + 113.1) / 6, 34.86 per byte. Less than that: a decoded
    ///   attribute value's string starts at 32 bytes and doubles (src/parser.rs:746), 21.3 per byte
    ///   for a 6-byte attribute and 34.6 with an ID; a namespace declaration is at least 9 bytes
    ///   (` xmlns=""`) in a vector grown by pushes from 4 (src/pull.rs:646), 21.3 per byte; decoded
    ///   text doubles, 2 per byte; exclusive c14n copies a prefix at most 4 times for each open
    ///   element (src/exclusive.rs:212-348), 4 per byte of prefix; a SignedInfo is canonicalized
    ///   into a vector that doubles (src/verify.rs:421), at most `C14N_MAX_GROWTH` bytes for each
    ///   byte of it (a `"` in a single-quoted attribute value, its Id, becomes `&quot;`), 12 per
    ///   byte. That is under an ID attribute's 34.86 even where the two meet: the shape check
    ///   admits a fixed set of elements and attributes in a SignedInfo, so past their fixed cost
    ///   its bytes are attribute values and text, which add no node, attribute or map entry.
    /// - The copies of a URI written with a reference, at most L (`with_max_retained_bytes`), and
    ///   exactly sized: 1 per byte. Without that limit only the node cap would bound them, a
    ///   256-byte URI on each 6-byte element, 42.7 per byte and 95 in all; the most measured that
    ///   way is 84.6 ("copied URIs", signed), under the bound, so the limit has its own test
    ///   (`a_namespace_uri_written_with_a_reference_is_not_copied_past_the_input`).
    /// - The response, decoded, kept while it is parsed: 1 per byte. Before the parse `accept`
    ///   holds the base64 with its whitespace removed, in a buffer of the value's length that is
    ///   never grown and never more than the base64 of `MAX_RESPONSE_BYTES` (4/3 per byte), and
    ///   the decoded bytes (1), 2.4 per byte, less than it holds after. A value past that limit is
    ///   refused as it is collected, having decoded nothing, within `HEAP_BASE_BYTES`.
    ///
    /// 36 + 14.48 + 34.86 + 1 + 1 = 87.33, rounded up: 88, and 24,117,248 bytes at
    /// `MAX_RESPONSE_BYTES`. Measured, the most from 64 KiB is 56.3 per byte, a declaration on each
    /// element inside the signed assertion
    /// (`accept_holds_a_bounded_multiple_of_the_response_on_the_heap`).
    ///
    /// The fixed part, 982,488 bytes: the arena's room past L / 6, 3 nodes (648); one start tag's
    /// URI copies past the retained limit, 65 names of 256 bytes (16,640); for each of 64 open
    /// elements, c14n's attribute list (64 * 96), its prefix set (73 entries, 128 buckets of 25
    /// bytes, 4,824 at its peak) and its namespace changes (64 * 48), 898,560; the 73 bindings c14n
    /// renders, each URI and its entry kept 3 times (66,576); the walks' first nodes (64). With the
    /// pinned keys loaded again (the whole of `SIGNED`'s check besides its arena is 24 KB): under
    /// 1 MiB.
    const HEAP_PER_BYTE: usize = (NODE * 1000 / BYTES_PER_NODE
        + PER_NODE_MILLI / BYTES_PER_NODE
        + (ATTRIBUTE * 1000 + table_peak_milli(32)) / 6
        + 1000
        + 1000)
        .div_ceil(1000);
    const HEAP_BASE_BYTES: usize = 1 << 20;

    /// The most exclusive c14n writes for one byte of input: a `"` in a single-quoted attribute
    /// value becomes `&quot;`. Every other escape is shorter (`&amp;`, `&lt;`, `&gt;`, `&#xD;`).
    const C14N_MAX_GROWTH: usize = 6;

    #[test]
    fn a_quote_in_a_single_quoted_value_is_the_most_a_byte_grows_in_c14n() {
        let canonical = |xml: &str| {
            let doc = parse(xml).unwrap();
            bergshamra_c14n::canonicalize_doc(
                &doc,
                bergshamra_c14n::C14nMode::Exclusive,
                None,
                &[] as &[&str],
            )
            .unwrap()
        };
        // n raw bytes c14n escapes: a quote in a single-quoted value, and the next most, a `>`
        // in text.
        let n = 1000;
        let quotes = canonical(&format!("<a Id='{}'/>", "\"".repeat(n))).len();
        assert_eq!(quotes - canonical("<a Id=''/>").len(), C14N_MAX_GROWTH * n);
        let gts = canonical(&format!("<a>{}</a>", ">".repeat(n))).len();
        assert_eq!(gts - canonical("<a></a>").len(), 4 * n);
    }

    #[test]
    fn the_heap_bound_was_derived_for_this_uppsala() {
        // An uppsala upgrade forces the bound to be derived again, and so does a size it rests on.
        let lock = include_str!("../Cargo.lock");
        let version = lock
            .split("[[package]]")
            .find(|p| p.lines().any(|l| l == "name = \"uppsala\""))
            .and_then(|p| p.lines().find_map(|l| l.strip_prefix("version = \"")))
            .map(|v| v.trim_end_matches('"'));
        assert_eq!(
            version,
            Some(DERIVED_FOR_UPPSALA),
            "Cargo.lock's uppsala is not the one HEAP_PER_BYTE was derived from; derive it again"
        );
        assert_eq!(uppsala::dom::NODE_BYTES, NODE);
        assert_eq!(std::mem::size_of::<uppsala::Attribute<'_>>(), ATTRIBUTE);
        assert_eq!(
            std::mem::size_of::<(std::borrow::Cow<'_, str>, std::borrow::Cow<'_, str>)>(),
            DECLARATION
        );
        assert_eq!(std::mem::size_of::<(String, NodeId)>(), 32);
        assert_eq!(HEAP_PER_BYTE, 88);
        assert_eq!(HEAP_BASE_BYTES, 1 << 20);
        assert_eq!(
            HEAP_PER_BYTE * MAX_RESPONSE_BYTES + HEAP_BASE_BYTES,
            24_117_248
        );
    }

    /// `unit` repeated inside `<r>`, the rest of `len` bytes text.
    fn filled(unit: &dyn Fn(usize) -> String, len: usize) -> String {
        let mut out = String::from("<r>");
        for i in 0.. {
            let u = unit(i);
            if out.len() + u.len() + "</r>".len() > len {
                break;
            }
            out.push_str(&u);
        }
        out.push_str(&"x".repeat(len - out.len() - "</r>".len()));
        out.push_str("</r>");
        out
    }

    /// The same, inside an AttributeValue of the signed response, `len` bytes in all, so the
    /// signature checks run over it.
    fn filled_signed(unit: &dyn Fn(usize) -> String, len: usize) -> String {
        let wrap = |fill: &str| {
            SIGNED.replacen(
                "</saml:AttributeStatement>",
                &format!(
                    "<saml:Attribute Name=\"x\"><saml:AttributeValue>{fill}</saml:AttributeValue>\
                     </saml:Attribute></saml:AttributeStatement>"
                ),
                1,
            )
        };
        let inner = len - wrap("").len();
        let xml = wrap(&filled(unit, inner));
        assert_eq!(xml.len(), len);
        xml
    }

    /// A name from `i`, distinct for each `i`.
    fn name(i: usize) -> String {
        let letters = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let mut n = String::new();
        let mut i = i;
        loop {
            n.push(letters[i % letters.len()] as char);
            i /= letters.len();
            if i == 0 {
                return n;
            }
        }
    }

    /// A repeated piece of a document, from its index.
    type Unit = Box<dyn Fn(usize) -> String>;

    /// The densest form of each kind of thing `accept` keeps per byte: nodes past the cap and at
    /// it, attributes, ID attributes, namespace declarations, decoded values.
    fn densest_forms() -> Vec<(&'static str, Unit)> {
        vec![
            ("two nodes in 5 bytes", Box::new(|_| "<a/>x".to_owned())),
            (
                "two nodes in 12 bytes",
                Box::new(|_| "<a/>xxxxxxxx".to_owned()),
            ),
            (
                "64 attributes an element",
                Box::new(|_| {
                    let attrs: String = (0..64).map(|i| format!(" {}=\"\"", name(i))).collect();
                    format!("<a{attrs}/>")
                }),
            ),
            (
                "ID attributes",
                Box::new(|i| {
                    let k = name(i);
                    format!("<a ID=\"{k}\" Id=\"{k}.\" id=\"{k}-\" AssertionID=\"{k}_\"/>")
                }),
            ),
            (
                "a declaration an element",
                Box::new(|_| "<a xmlns=\"\"/>".to_owned()),
            ),
            (
                "decoded values",
                Box::new(|_| {
                    let attrs: String = (0..64).map(|i| format!(" {}=\"&lt;\"", name(i))).collect();
                    format!("<a{attrs}/>&lt;")
                }),
            ),
            (
                // A URI of the longest length, written with a reference, over elements as short as
                // the node cap admits: uppsala copies it onto each, 42.7 bytes for each byte.
                "copied URIs",
                Box::new(|_| {
                    let uri = format!("urn:&#x61;{}", "a".repeat(MAX_NAMESPACE_URI_BYTES - 5));
                    format!("<d xmlns=\"{uri}\">{}</d>", "<ccc/>".repeat(1000))
                }),
            ),
        ]
    }

    #[test]
    fn the_parse_reserves_its_node_arena_once() {
        // At the cap a document parses into an arena of exactly the cap and its two spare nodes,
        // at every size, either side of uppsala's 256 KiB switch; one node more is refused.
        for len in [600, 128 * 1024, 262_143, 262_144] {
            let cap = len / BYTES_PER_NODE + 1;
            // The root, then `<a/>` up to the cap, padded to `len` by an attribute on the root.
            let at = |nodes: usize| {
                let children = "<a/>".repeat(nodes - 1);
                let pad = len - "<r p=\"\"></r>".len() - children.len();
                format!("<r p=\"{}\">{children}</r>", "x".repeat(pad))
            };
            let xml = at(cap);
            assert_eq!(xml.len(), len);
            let doc = parse(&xml).unwrap();
            assert_eq!(doc.descendants(doc.root()).len(), cap);
            assert_eq!(doc.node_capacity(), cap + 2, "{len}");
            let e = parse(&at(cap + 1)).unwrap_err();
            assert!(e.contains(&format!("more than {cap} nodes")), "{len}: {e}");
            // The densest form of all is refused, and its arena never grew past the cap's.
            let dense = filled(&|_| "<a/>x".to_owned(), len);
            let e = parse(&dense).unwrap_err();
            assert!(e.contains("nodes"), "{len}: {e}");
        }
    }

    #[test]
    fn identity_providers_write_far_fewer_nodes_than_the_cap() {
        // Every fixture's nodes per byte, against the cap's one in BYTES_PER_NODE.
        let mut densest = (usize::MAX, "");
        for (name, xml) in fixtures() {
            let doc = parse(xml).unwrap_or_else(|e| panic!("{name}: {e}"));
            let bytes_per_node = xml.len() / doc.descendants(doc.root()).len();
            eprintln!("{name}: {bytes_per_node} bytes a node");
            densest = densest.min((bytes_per_node, name));
        }
        assert!(densest.0 >= 2 * BYTES_PER_NODE, "{densest:?}");
        // The figure BYTES_PER_NODE's comment gives.
        assert_eq!(densest, (38, "SIMPLESAMLPHP"));
    }

    #[test]
    fn accept_holds_a_bounded_multiple_of_the_response_on_the_heap() {
        // Measured by the allocator, not by the parser: the densest form of each kind of thing
        // accept keeps, bare and inside a signed assertion so canonicalization runs on it too,
        // either side of uppsala's 256 KiB switch and at the largest response the form limit
        // admits, then generated documents and every fixture.
        let mut cases: Vec<(String, String)> = Vec::new();
        for (what, unit) in densest_forms() {
            for len in [64 * 1024, 262_143, MAX_RESPONSE_BYTES] {
                cases.push((format!("{what}, {len}"), filled(&*unit, len)));
                cases.push((format!("{what}, {len}, signed"), filled_signed(&*unit, len)));
            }
        }
        // The form limit's largest response decodes to two bytes more than accept reads.
        let over = filled(&|_| "<a/>xxxxxxxx".to_owned(), MAX_RESPONSE_BYTES + 2);
        cases.push(("past the limit".into(), over));
        let mut rng = XorShift(0x4ea9_7e57_0bad_cafe);
        for i in 0..24 {
            let g = generated(&mut rng);
            let signed = SIGNED.replacen(
                "</saml:AttributeStatement>",
                &format!(
                    "<saml:Attribute Name=\"x\"><saml:AttributeValue>{g}</saml:AttributeValue>\
                     </saml:Attribute></saml:AttributeStatement>"
                ),
                1,
            );
            if signed.len() <= MAX_RESPONSE_BYTES {
                cases.push((format!("generated {i} signed"), signed));
            }
            cases.push((format!("generated {i}"), g));
        }
        // The review's form under the URI limit: a 240-byte URI written with a reference, which
        // uppsala copies onto each of 50,000 elements.
        let copied = format!(
            "<r xmlns=\"urn:&#x61;{}\">{}</r>",
            "a".repeat(240),
            "<c/>".repeat(50_000)
        );
        cases.push(("copied URI".into(), copied));
        // A SignedInfo whose Id is quotes, single-quoted, to the response limit: its canonical
        // form is C14N_MAX_GROWTH times as long, in a vector that doubles.
        let room = MAX_RESPONSE_BYTES - SIGNED.len() - " Id=''".len();
        let quoted_id = SIGNED.replacen(
            "<ds:SignedInfo>",
            &format!("<ds:SignedInfo Id='{}'>", "\"".repeat(room)),
            1,
        );
        cases.push(("a SignedInfo Id of quotes".into(), quoted_id));
        for (name, xml) in fixtures() {
            cases.push((name.into(), xml.into()));
        }
        let mut worst = (0.0f64, String::new());
        for (what, xml) in &cases {
            let encoded = STANDARD.encode(xml);
            let sp = sp_with(&cfg(), ROLLOVER);
            let flow = sp.flow_for("_req1", at() + FLOW_SECS);
            let (_, held) = crate::heap::peak(|| sp.accept(&encoded, Some(&flow), at()));
            let ratio = held as f64 / xml.len() as f64;
            eprintln!(
                "{what}: {} bytes, peak {held}, {ratio:.1} per byte",
                xml.len()
            );
            if xml.len() >= 64 * 1024 && ratio > worst.0 {
                worst = (ratio, what.clone());
            }
            assert!(
                held <= HEAP_PER_BYTE * xml.len() + HEAP_BASE_BYTES,
                "{what}: {held} bytes held for {} bytes",
                xml.len()
            );
        }
        eprintln!("worst from 64 KiB: {:.1} per byte, {}", worst.0, worst.1);
        // The figure HEAP_PER_BYTE's comment gives.
        assert!((56.25..56.35).contains(&worst.0), "{worst:?}");
    }

    /// Every way `accept` refuses, each at its largest, holds at most `HEAP_PER_BYTE` for each byte
    /// it decoded and `HEAP_BASE_BYTES`; a refusal before decoding holds `HEAP_BASE_BYTES` at
    /// most, whatever was sent. The accepted fixtures are held to it by
    /// `accept_holds_a_bounded_multiple_of_the_response_on_the_heap`.
    #[test]
    fn every_refusal_holds_a_bounded_multiple_of_what_it_decoded() {
        let limit = MAX_RESPONSE_BYTES.div_ceil(3) * 4;
        let late = parse_instant("2026-10-08T13:00:00Z").unwrap();
        let padded = |xml: &str| {
            format!(
                "<r>{}</r>",
                xml.repeat((MAX_RESPONSE_BYTES - 7) / xml.len())
            )
        };
        let unclosed = format!("<r>{}", "<a/>".repeat(MAX_RESPONSE_BYTES / 4 - 1));
        // (what, the form value, bytes decoded, the time, spent first, what the refusal says)
        let cases: Vec<(&str, String, usize, i64, bool, &str)> = vec![
            (
                "too large",
                "A".repeat(1_082_000),
                0,
                at(),
                false,
                "too large",
            ),
            (
                "too large once decoded, by one byte",
                STANDARD.encode(vec![b'<'; MAX_RESPONSE_BYTES + 1]),
                MAX_RESPONSE_BYTES + 1,
                at(),
                false,
                "too large",
            ),
            (
                "not base64",
                "!".repeat(limit),
                0,
                at(),
                false,
                "not base64",
            ),
            (
                "not UTF-8",
                STANDARD.encode(vec![0xff; MAX_RESPONSE_BYTES]),
                MAX_RESPONSE_BYTES,
                at(),
                false,
                "not UTF-8",
            ),
            (
                "unparsed",
                STANDARD.encode(&unclosed),
                unclosed.len(),
                at(),
                false,
                "is refused",
            ),
            (
                "not a Response",
                STANDARD.encode(padded("x")),
                padded("x").len(),
                at(),
                false,
                "SAML 2.0 Response",
            ),
            (
                "wrong key",
                STANDARD.encode(KEY_B),
                KEY_B.len(),
                at(),
                false,
                "signature",
            ),
            (
                "expired",
                STANDARD.encode(SIGNED),
                SIGNED.len(),
                late,
                false,
                "",
            ),
            (
                "spent",
                STANDARD.encode(SIGNED),
                SIGNED.len(),
                at(),
                true,
                "already used",
            ),
        ];
        for (what, value, decoded, now, spend_first, says) in cases {
            let sp = sp();
            let flow = sp.flow_for("_req1", now + FLOW_SECS);
            if spend_first {
                sp.accept(&value, Some(&flow), now).unwrap();
            }
            let (result, held) = crate::heap::peak(|| sp.accept(&value, Some(&flow), now));
            let bound = HEAP_PER_BYTE * decoded + HEAP_BASE_BYTES;
            println!(
                "{what}: {} bytes sent, {decoded} decoded, peak {held}, bound {bound}",
                value.len()
            );
            match result {
                Err(SamlError::Refused(m)) => assert!(m.contains(says), "{what}: {m}"),
                other => panic!("{what}: not refused: {other:?}"),
            }
            assert!(held <= bound, "{what}: {held} bytes held, over {bound}");
        }
    }

    /// How long one check takes, the SimpleSAMLphp fixture's and the c14n amplification form's,
    /// the slowest of 20 each: the figures `CHECKS_WAITING` quotes. A measurement, not a bound, so
    /// it runs only when asked: `cargo test --release -- --ignored how_long_a_check_takes`.
    #[test]
    #[ignore = "a timing, run in a release build on purpose"]
    fn how_long_a_check_takes() {
        for (what, xml) in [
            ("SimpleSAMLphp", SIMPLESAMLPHP.to_owned()),
            ("c14n amplification", c14n_amplified()),
        ] {
            let slowest = (0..20)
                .map(|_| {
                    let sp = sp();
                    let started = std::time::Instant::now();
                    let _ = sp.take(&xml);
                    started.elapsed()
                })
                .max()
                .unwrap();
            eprintln!("{what}: {} bytes, slowest check {slowest:?}", xml.len());
        }
    }

    #[test]
    fn a_response_whose_deadline_passed_first_is_not_spent() {
        // The request's deadline wins the race to spend: the response is Busy, nothing is spent,
        // and the same response passes after.
        let sp = sp();
        let flow = sp.flow_for("_req1", at() + FLOW_SECS);
        let encoded = STANDARD.encode(SIGNED);
        match sp.accept_if(&encoded, Some(&flow), at(), &|| false) {
            Err(SamlError::Busy(m)) => assert_eq!(m, LATE),
            other => panic!("spent past its deadline: {other:?}"),
        }
        assert!(lock(&sp.spent).is_empty());
        sp.accept(&encoded, Some(&flow), at()).unwrap();
    }

    #[test]
    fn an_id_on_two_elements_is_refused() {
        // The assertion's ID on a second element before it, after it, and under another ID
        // attribute name: a reference must name one element, whichever one an ID map would keep.
        for xml in [
            SIGNED.replacen("<saml:Issuer>", "<saml:Issuer ID=\"_a1\">", 1),
            SIGNED.replacen("<saml:Issuer>", "<saml:Issuer Id=\"_a1\">", 1),
            SIGNED.replace(
                "</samlp:Response>",
                "<samlp:Extensions ID=\"_a1\"/></samlp:Response>",
            ),
        ] {
            refused(sp().take(&xml), "duplicate ID");
        }
    }

    #[test]
    fn a_valid_signature_moved_off_the_assertion_does_not_cover_it() {
        // The enveloped transform drops the signature, so the assertion without it has the same
        // digest: only the signature's place ties it to what it signs.
        let a = signed_assertion();
        let start = a.find("<ds:Signature").unwrap();
        let end = a.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
        let bare = format!("{}{}", &a[..start], &a[end..]);
        let moved = SIGNED.replace(a, &bare).replace(
            "</saml:Issuer><samlp:Status>",
            &format!("</saml:Issuer>{}<samlp:Status>", &a[start..end]),
        );
        assert!(moved.contains("<ds:Signature"));
        refused(sp().take(&moved), "signature");
    }

    #[test]
    fn the_response_belongs_to_the_browser_that_asked_and_is_used_once() {
        let sp = sp();
        let xml = STANDARD.encode(SIGNED);
        refused(sp.accept(&xml, None, at()), "did not start");
        refused(
            sp.accept(&xml, Some("_req1.99999999999.00"), at()),
            "did not start",
        );
        let other_process = sp_with(&cfg(), META).flow_for("_req1", at() + FLOW_SECS);
        refused(sp.accept(&xml, Some(&other_process), at()), "did not start");
        let expired = sp.flow_for("_req1", at());
        refused(sp.accept(&xml, Some(&expired), at()), "did not start");
        let other_request = sp.flow_for("_req2", at() + FLOW_SECS);
        refused(
            sp.accept(&xml, Some(&other_request), at()),
            "different sign-in",
        );
        let flow = sp.flow_for("_req1", at() + FLOW_SECS);
        sp.accept(&xml, Some(&flow), at()).unwrap();
        refused(sp.accept(&xml, Some(&flow), at()), "already used");
    }

    #[test]
    fn a_full_spent_table_is_busy_and_spends_nothing() {
        // The table full of IDs still current: a valid response is turned away as busy, not
        // refused, and spends nothing, so once the table has room the same response signs in.
        let sp = sp();
        sp.fill_spent(true);
        match sp.take(SIGNED) {
            Err(SamlError::Busy(m)) => assert!(m.contains("too many sign-ins"), "{m}"),
            other => panic!("not busy: {other:?}"),
        }
        assert_eq!(lock(&sp.spent).len(), MAX_SPENT - 1);
        sp.fill_spent(false);
        assert_eq!(sp.take(SIGNED).unwrap().sid, SID);
    }

    #[test]
    fn an_unsolicited_response_is_refused() {
        let unsolicited = SIGNED.replacen(" InResponseTo=\"_req1\"", "", 1);
        refused(sp().take(&unsolicited), "did not ask for");
    }

    #[test]
    fn times_hold_within_the_skew_and_not_past_it() {
        // Issued 12:00, confirmation until 12:05, skew 180 s: 11:57:00 to 12:07:59.
        for (now, ok) in [
            ("2026-10-08T11:56:59Z", false),
            ("2026-10-08T11:57:00Z", true),
            ("2026-10-08T12:07:59Z", true),
            ("2026-10-08T12:08:00Z", false),
        ] {
            let now = parse_instant(now).unwrap();
            let sp = sp();
            let flow = sp.flow_for("_req1", now + FLOW_SECS);
            let r = sp.accept(&STANDARD.encode(SIGNED), Some(&flow), now);
            assert_eq!(r.is_ok(), ok, "{}: {r:?}", instant(now));
        }
    }

    #[test]
    fn the_status_destination_recipient_and_audience_are_checked() {
        refused(
            sp().take(&SIGNED.replace("status:Success", "status:Responder")),
            "refused the sign-in (\"Responder\")",
        );
        refused(
            sp().take(&SIGNED.replace(
                &format!("Destination=\"{ACS}\""),
                "Destination=\"https://elsewhere.test/acs\"",
            )),
            "addressed to",
        );
        let mut other_name = cfg();
        other_name.entity_id = Some("https://other.example.test".into());
        refused(
            sp_with(&other_name, META).take(SIGNED),
            "another relying party",
        );
        // Another address, and no Destination to give it away: the signed Recipient differs.
        let mut other_address = cfg();
        other_address.url = "https://other.example.test".into();
        other_address.entity_id = Some("https://access.example.test/api/saml/metadata".into());
        let undirected = SIGNED.replacen(&format!(" Destination=\"{ACS}\""), "", 1);
        refused(
            sp_with(&other_address, META).take(&undirected),
            "not addressed to this proxy",
        );
    }

    /// Text a sender chose: long, with line breaks, an escape, a bidirectional override and a
    /// quote, as XML character references where it goes into the response.
    fn hostile(n: usize) -> String {
        "a&#10;&#13;&#9;&#x85;&#x202E;&#x2028;\\&quot;".repeat(n)
    }

    #[track_caller]
    fn bounded(what: &str, m: &str, says: &str) {
        assert!(m.contains(says), "{what}: refused, but: {m}");
        assert!(
            m.len() <= REFUSAL_MAX_BYTES,
            "{what}: {} bytes, over {REFUSAL_MAX_BYTES}",
            m.len()
        );
        let raw = m
            .chars()
            .find(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{202e}'));
        assert_eq!(raw, None, "{what}: a raw control character in {m:?}");
    }

    #[test]
    fn quoted_text_is_cut_and_escaped() {
        assert_eq!(quoted("jdoe@corp"), "\"jdoe@corp\"");
        assert_eq!(quoted("a\"b\\c\nd"), "\"a\\u{22}b\\u{5c}c\\u{a}d\"");
        assert_eq!(quoted("Jos\u{e9}"), "\"Jos\\u{e9}\"");
        assert_eq!(
            quoted(&"x".repeat(QUOTED_CHARS)),
            format!("\"{}\"", "x".repeat(QUOTED_CHARS))
        );
        let long = quoted(&"x".repeat(10_000));
        assert!(long.ends_with("\"... (10000 bytes)"), "{long}");
        assert_eq!(long.len(), QUOTED_CHARS + 19);
        // The longest escape, 10 bytes, a hundred times, and the longest note the inputs here
        // reach; QUOTED_MAX_BYTES allows a 20-digit length on top.
        let q = quoted(&'\u{10ffff}'.to_string().repeat(1_000_000));
        assert_eq!(q.len(), 2 + QUOTED_CHARS * 10 + "... (4000000 bytes)".len());
        assert!(q.len() <= QUOTED_MAX_BYTES, "{} bytes", q.len());
        assert_eq!(QUOTED_MAX_BYTES, 1034);
        let hidden = "\0\t\r\n\x1b\u{7f}\u{85}\u{2028}\u{2029}\u{202a}\u{202e}\u{2066}\u{2069}";
        let q = quoted(hidden);
        assert!(!q.chars().any(|c| hidden.contains(c)), "{q}");
    }

    #[test]
    fn quoted_keeps_printable_ascii_and_escapes_every_other_character() {
        // The characters the deny-list let through: marks, zero-width and joiners, the byte-order
        // mark, word joiner, soft hyphen and tags.
        for (c, written) in [
            ('\u{200e}', "\\u{200e}"),
            ('\u{200f}', "\\u{200f}"),
            ('\u{61c}', "\\u{61c}"),
            ('\u{200b}', "\\u{200b}"),
            ('\u{feff}', "\\u{feff}"),
            ('\u{2060}', "\\u{2060}"),
            ('\u{ad}', "\\u{ad}"),
            ('\u{e0000}', "\\u{e0000}"),
            ('\u{e0041}', "\\u{e0041}"),
            ('\u{e007f}', "\\u{e007f}"),
        ] {
            assert_eq!(quoted(&c.to_string()), format!("\"{written}\""), "{c:?}");
        }
        // Every character: kept only if printable ASCII other than the quote and the backslash,
        // else written as its code point, so nothing but printable ASCII reaches the output.
        for c in (0..=0x10ffff).filter_map(char::from_u32) {
            let q = quoted(&c.to_string());
            let kept = (' '..='~').contains(&c) && c != '"' && c != '\\';
            if kept {
                assert_eq!(q, format!("\"{c}\""));
            } else {
                assert_eq!(q, format!("\"\\u{{{:x}}}\"", c as u32), "{c:?}");
            }
            assert!(q.chars().all(|o| (' '..='~').contains(&o)), "{c:?}: {q}");
        }
    }

    /// The refusals that name a setting, with the setting at the longest the config accepts and
    /// the input quoted at its longest: each within `REFUSAL_MAX_BYTES`, which counts one setting.
    #[test]
    fn a_refusal_naming_a_setting_holds_to_its_limit_at_the_longest_setting() {
        let most = crate::config::SETTING_MAX_BYTES;
        let take = |c: &SamlConfig, xml: &str| match sp_with(c, META).take(xml) {
            Err(SamlError::Refused(m)) => m,
            other => panic!("not refused: {other:?}"),
        };
        let long = hostile(1_500);
        let mut far = cfg();
        far.url = format!(
            "https://{}",
            "u".repeat(most - "https://".len() - "/api/saml/metadata".len())
        );
        far.entity_id = Some(ACS.replace("/acs", "/metadata"));
        let addressed = SIGNED.replace(
            &format!("Destination=\"{ACS}\""),
            &format!("Destination=\"https://elsewhere.test/{long}\""),
        );
        let m = take(&far, &addressed);
        println!(
            "Destination, {} bytes of address: {} bytes",
            far.acs_url().len(),
            m.len()
        );
        bounded("Destination", &m, "addressed to");
        let mut named = cfg();
        named.entity_id = Some(format!("urn:{}", "e".repeat(most - 4)));
        let m = take(&named, SIGNED);
        println!("audience, {most} bytes of entity ID: {} bytes", m.len());
        bounded("audience", &m, "another relying party");
        let mut attribute = cfg();
        attribute.sid_attribute = format!("urn:{}", "s".repeat(most - 4));
        let m = take(&attribute, SIGNED);
        println!("attribute, {most} bytes of name: {} bytes", m.len());
        bounded("attribute", &m, "attribute once");
    }

    #[test]
    fn no_refusal_carries_more_than_a_bounded_quote_of_what_was_sent() {
        let take = |xml: &str| match sp().take(xml) {
            Err(SamlError::Refused(m)) => m,
            other => panic!("not refused: {other:?}"),
        };
        let long = hostile(1_500);
        let addressed = SIGNED.replace(
            &format!("Destination=\"{ACS}\""),
            &format!("Destination=\"https://elsewhere.test/{long}\""),
        );
        bounded("Destination", &take(&addressed), "addressed to");
        let status = SIGNED.replace(
            "status:Success\"/>",
            &format!(
                "status:{long}\"><samlp:StatusCode Value=\"{long}\"/></samlp:StatusCode>\
                 <samlp:StatusMessage>{long}</samlp:StatusMessage>"
            ),
        );
        assert!(status.len() <= MAX_RESPONSE_BYTES);
        bounded("Status", &take(&status), "refused the sign-in");
        let name = "a".repeat(100_000);
        let malformed = format!("<samlp:Response {name}=\"\" {name}=\"\"/>");
        bounded("parse", &take(&malformed), "response is refused");

        let t = format!("<r t=\"{long}\"/>");
        let doc = parse(&t).unwrap();
        let r = doc.document_element().unwrap();
        match time_attr(&doc, r, "t") {
            Err(SamlError::Refused(m)) => bounded("time", &m, "not a SAML time"),
            other => panic!("not refused: {other:?}"),
        }

        let id = "_".to_owned() + &"i".repeat(100_000);
        let twice = SIGNED.replace(
            "</samlp:Response>",
            &format!("<x ID=\"{id}\"/><x ID=\"{id}\"/></samlp:Response>"),
        );
        let doc = parse(&twice).unwrap();
        match sp().verify_signatures(&doc, usize::MAX).0 {
            Err(SamlError::Refused(m)) => bounded("signature", &m, "duplicate ID"),
            other => panic!("not refused: {other:?}"),
        }

        let sid = SIGNED.replacen(SID, &long, 1);
        let doc = parse(&sid).unwrap();
        let root = doc.document_element().unwrap();
        let a = children_named(&doc, root, NS_ASSERTION, "Assertion")[0];
        match sp().check_assertion(&doc, a, "_req1", at()) {
            Err(SamlError::Refused(m)) => bounded("SID", &m, "not a SID"),
            other => panic!("not refused: {other:?}"),
        }

        let named = Verified {
            sid: SID.into(),
            name_id: Some("x\n".repeat(100_000)),
        };
        bounded("who", &named.who(), "x");
    }

    #[test]
    fn an_encrypted_assertion_is_refused_saying_what_to_ask_for() {
        let encrypted = SIGNED.replace(
            signed_assertion(),
            "<saml:EncryptedAssertion><xenc:EncryptedData \
             xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"/></saml:EncryptedAssertion>",
        );
        refused(sp().take(&encrypted), "unencrypted");
    }

    #[test]
    fn the_sid_attribute_must_be_present_once() {
        let mut c = cfg();
        c.sid_attribute = "objectSid".into();
        refused(
            sp_with(&c, META).take(SIGNED),
            "must carry the objectSid attribute once",
        );
    }

    #[test]
    fn a_signature_of_another_shape_is_refused_before_it_is_checked() {
        for (from, to) in [
            ("xmldsig-more#rsa-sha256", "xmldsig#rsa-sha1"),
            ("xmlenc#sha256", "xmldsig#sha1"),
            ("URI=\"#_a1\"", "URI=\"\""),
            ("URI=\"#_a1\"", "URI=\"secret.txt\""),
            (
                "CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"",
                "CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#WithComments\"",
            ),
            (
                "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
                "",
            ),
            (
                "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
                "<ds:Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>",
            ),
        ] {
            assert!(SIGNED.contains(from), "{from}");
            refused(
                sp().take(&SIGNED.replacen(from, to, 1)),
                "form this proxy does not accept",
            );
        }
    }

    #[test]
    fn the_request_and_the_metadata_name_this_proxy() {
        let sp = sp();
        let (url, flow) = sp.start(at());
        let query = url
            .strip_prefix("https://idp.example.test/adfs/ls/?")
            .unwrap();
        let (_, encoded) = form_urlencoded::parse(query.as_bytes())
            .find(|(k, _)| k == "SAMLRequest")
            .unwrap();
        let mut request = String::new();
        flate2::read::DeflateDecoder::new(&STANDARD.decode(encoded.as_bytes()).unwrap()[..])
            .read_to_string(&mut request)
            .unwrap();
        let doc = parse(&request).unwrap();
        let root = doc.document_element().unwrap();
        assert!(is(&doc, root, NS_PROTOCOL, "AuthnRequest"));
        assert_eq!(attr(&doc, root, "AssertionConsumerServiceURL"), Some(ACS));
        assert_eq!(
            attr(&doc, root, "IssueInstant"),
            Some("2026-10-08T12:01:00Z")
        );
        assert_eq!(
            attr(&doc, root, "Destination"),
            Some("https://idp.example.test/adfs/ls/")
        );
        let issuer = required_child(&doc, root, NS_ASSERTION, "Issuer").unwrap();
        assert_eq!(
            text(&doc, issuer).unwrap(),
            "https://access.example.test/api/saml/metadata"
        );
        let id = attr(&doc, root, "ID").unwrap();
        assert_eq!(sp.flow_request(Some(&flow), at()).unwrap(), id);

        let md = sp.metadata();
        let doc = parse(&md).unwrap();
        let root = doc.document_element().unwrap();
        assert_eq!(
            attr(&doc, root, "entityID"),
            Some("https://access.example.test/api/saml/metadata")
        );
        assert!(md.contains(&format!("Location=\"{ACS}\"")));
    }

    #[test]
    fn metadata_gives_the_redirect_endpoint_and_only_signing_keys() {
        let idp = parse_metadata(META).unwrap();
        assert_eq!(
            idp.entity_id,
            "https://idp.example.test/adfs/services/trust"
        );
        assert_eq!(idp.sso_url, "https://idp.example.test/adfs/ls/");
        assert_eq!(idp.certs.len(), 1);
        assert_eq!(parse_metadata(ROLLOVER).unwrap().certs.len(), 2);
        let no_redirect = META.replace("bindings:HTTP-Redirect", "bindings:SOAP");
        let no_signing = META.replace("use=\"signing\"", "use=\"encryption\"");
        let two = format!(
            "<md:EntitiesDescriptor xmlns:md=\"{NS_METADATA}\">{}{}</md:EntitiesDescriptor>",
            META.trim(),
            META.trim()
        );
        for bad in [no_redirect, no_signing, two, "<x/>".to_owned()] {
            assert!(
                matches!(parse_metadata(&bad), Err(SamlError::Metadata(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn saml_times_parse_in_utc_and_bad_ones_do_not() {
        assert_eq!(parse_instant("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_instant("2026-10-08T12:01:00Z"), Some(1_791_460_860));
        assert_eq!(
            parse_instant("2026-10-08T12:01:00.123Z"),
            parse_instant("2026-10-08T12:01:00Z")
        );
        assert_eq!(
            instant(parse_instant("2024-02-29T23:59:59Z").unwrap()),
            "2024-02-29T23:59:59Z"
        );
        for bad in [
            "2026-10-08T12:01:00",
            "2026-10-08T12:01:00+00:00",
            "2025-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-10-08 12:01:00Z",
            "26-10-08T12:01:00Z",
            "2026-10-08T12:01:00.Z",
            "2026-10-08T24:00:00Z",
        ] {
            assert_eq!(parse_instant(bad), None, "{bad}");
        }
    }
}
