use crate::attachment_analyzer::AttachmentAnalyzer;
use crate::dkim_verification::{DkimVerificationResult, DkimVerifier};
use crate::domain_age::DomainAgeChecker;
use crate::domain_utils::DomainUtils;
use crate::features::{FeatureEngine, FeatureExtractor};
use crate::heuristic_config::{Action, Config, Criteria, Module};
use crate::invoice_analyzer::{InvoiceAnalysis, InvoiceAnalyzer};
use crate::language::LanguageDetector;
use crate::media_analyzer::MediaAnalyzer;
use crate::milter::extract_email_from_header;
use crate::normalization::{EmailNormalizer, NormalizedEmail, NormalizedText};
use crate::toml_config::{BlocklistConfig, WhitelistConfig};

use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use encoding_rs::{Encoding, UTF_8, WINDOWS_1252};
use hickory_resolver::Resolver;
use lazy_static::lazy_static;
use regex::Regex;

#[derive(Debug, Clone, PartialEq)]
pub enum ForwardingType {
    UserInitiated,
    ServiceAutomatic,
}

#[derive(Debug, Clone)]
pub struct ForwardingInfo {
    pub forwarding_type: ForwardingType,
    pub forwarding_user: Option<String>,
    pub original_sender: Option<String>,
    pub confidence: f32,
}

fn extract_domain_from_email(email: &str) -> Option<String> {
    email
        .split('@')
        .nth(1)
        .map(sanitize_domain)
        .filter(|d| !d.is_empty())
}

/// Defensive cleanup for an extracted domain string.
///
/// A domain must not contain structural characters from surrounding header
/// syntax. In the wild we have seen extractors accidentally glue trailing
/// content onto a domain (e.g. a `List-Unsubscribe` hash producing
/// `promo.newegg.com<rp-<64hex>`), which then fails TLD/reputation checks and
/// flips a legitimate sender to spam. Truncate at the first character that
/// cannot legally appear in a hostname so a parsing regression upstream can no
/// longer silently corrupt the domain.
fn sanitize_domain(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches(['<', '>', '"', '\'']).trim();
    let end = trimmed
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':'))
        .unwrap_or(trimmed.len());
    trimmed[..end]
        .trim_end_matches('.')
        .trim_end_matches(':')
        .to_lowercase()
}

/// Normalize text encoding to handle malformed UTF-8 and encoding evasion
fn normalize_encoding(text: &str) -> String {
    // First try to decode any MIME encoded words (=?charset?encoding?data?=)
    let decoded = decode_mime_words(text);

    // Handle malformed UTF-8 by trying different encodings
    let bytes = decoded.as_bytes();

    // Try UTF-8 first
    if let Ok(utf8_str) = std::str::from_utf8(bytes) {
        return utf8_str.to_string();
    }

    // Try Windows-1252 (common for malformed emails)
    let (decoded_text, _, _) = WINDOWS_1252.decode(bytes);
    decoded_text.to_string()
}

/// Decode MIME encoded words like =?UTF-8?B?base64data?= and =?UTF-8?Q?quoted-printable?=
pub fn decode_mime_words(text: &str) -> String {
    lazy_static! {
        static ref MIME_WORD_RE: Regex = Regex::new(r"=\?([^?]+)\?([BQbq])\?([^?]*)\?=").unwrap();
    }

    let mut result = String::new();
    let mut last_end = 0;
    let mut last_was_encoded = false;

    for cap in MIME_WORD_RE.captures_iter(text) {
        let match_start = cap.get(0).unwrap().start();
        let match_end = cap.get(0).unwrap().end();

        // Add text between matches, but skip whitespace between adjacent encoded-words (RFC 2047)
        let between = &text[last_end..match_start];
        if !last_was_encoded || !between.trim().is_empty() {
            result.push_str(between);
        }

        let charset = &cap[1];
        let encoding = cap[2].to_uppercase();
        let data = &cap[3];

        let decoded_bytes = match encoding.as_str() {
            "B" => BASE64_STANDARD.decode(data).unwrap_or_default(),
            "Q" => decode_quoted_printable(data),
            _ => data.as_bytes().to_vec(),
        };

        // Try to decode with specified charset
        let encoding = Encoding::for_label(charset.as_bytes()).unwrap_or(UTF_8);
        let (decoded_text, _, _) = encoding.decode(&decoded_bytes);
        result.push_str(&decoded_text);

        last_end = match_end;
        last_was_encoded = true;
    }

    // Add any remaining text
    result.push_str(&text[last_end..]);
    result
}

/// Simple quoted-printable decoder
fn decode_quoted_printable(data: &str) -> Vec<u8> {
    let mut result = Vec::new();
    let mut chars = data.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '=' => {
                if let (Some(h1), Some(h2)) = (chars.next(), chars.next()) {
                    if let (Some(d1), Some(d2)) = (h1.to_digit(16), h2.to_digit(16)) {
                        result.push((d1 * 16 + d2) as u8);
                    }
                }
            }
            '_' => result.push(b' '), // Underscore represents space in Q encoding
            c if c.is_ascii() => result.push(c as u8),
            _ => {} // Skip non-ASCII characters in Q encoding
        }
    }

    result
}

/// This host's name: `$HOSTNAME`, else the system host name. Looked up once.
fn get_hostname() -> String {
    static HOSTNAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HOSTNAME
        .get_or_init(|| {
            std::env::var("HOSTNAME")
                .ok()
                .filter(|h| !h.is_empty())
                .or_else(system_hostname)
                .unwrap_or_else(|| "unknown".to_string())
        })
        .clone()
}

fn system_hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: the pointer and length describe `buf`, which outlives the call
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return None;
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let name = String::from_utf8_lossy(&buf[..len]).trim().to_string();
    (!name.is_empty()).then_some(name)
}

fn extract_sender_domain(context: &MailContext) -> Option<String> {
    if let Some(from) = &context.from_header {
        if let Some(email) = extract_email_from_header(from) {
            extract_domain_from_email(&email)
        } else {
            None
        }
    } else {
        None
    }
}
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use url::Url;

// Common regexes compiled once and reused across all email processing
lazy_static! {
    static ref RE_HTML_TAGS: Regex = Regex::new(r"<[^>]+>").unwrap();
    static ref RE_URL: Regex = Regex::new(r"https?://[^\s<>]+").unwrap();
    static ref RE_EMAIL_ADDR: Regex =
        Regex::new(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}").unwrap();
    static ref RE_WHITESPACE: Regex = Regex::new(r"\s+").unwrap();
    static ref RE_MIME_BOUNDARY: Regex = Regex::new(r"--[a-zA-Z0-9]+\r?\n").unwrap();
    static ref RE_CONTENT_WORDS: Regex = Regex::new(r"[a-z]{5,}").unwrap();
}

/// Registrable domains of shared link, tracking and asset infrastructure. A link to
/// one of these says nothing about whether the sender's call to action is related to
/// the sender.
const KNOWN_LINK_INFRA: &[&str] = &[
    "sendgrid.net",
    "cloudfront.net",
    "mjt.lu",
    "mailjet.com",
    "cloudinary.com",
    "googleapis.com",
    "w3.org",
    "toasttab.com",
    "list-manage.com",
    "mailchimp.com",
    "mcsv.net",
    "rsgsv.net",
    "amazonaws.com",
    "akamaihd.net",
    "sparkpostmail.com",
    "hubspotlinks.com",
    "hs-sites.com",
    "constantcontact.com",
    "exct.net",
    "bit.ly",
    "t.co",
    // Oracle Eloqua click tracking, pixels and assets
    "eoaclk.com",
    "eoapxl.com",
    "en25.com",
];

fn is_known_link_infra(registrable: &str) -> bool {
    // Marketo tracks clicks on per-customer `mkt<number>.com` domains
    let marketo = registrable
        .strip_prefix("mkt")
        .and_then(|rest| rest.strip_suffix(".com"))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    marketo
        || KNOWN_LINK_INFRA
            .iter()
            .any(|k| registrable == *k || registrable.ends_with(&format!(".{k}")))
}

/// `pattern` without a leading `.{0,N}`/`.*` and a trailing `.*`/`.{0,N}`.
///
/// Rule patterns are only used with `is_match`, an unanchored search, where those parts
/// can never change the result: a match with nothing before or after it is still a
/// match. They are not free, though: a leading `.{0,100}` makes the regex engine track
/// up to 100 extra paths from every position, which made rule matching ~30x slower.
fn match_only_pattern(pattern: &str) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    // Optional leading inline flags such as `(?i)` or `(?is)` (not a `(?i:...)` group)
    let flags_len = pattern
        .strip_prefix("(?")
        .and_then(|rest| {
            rest.find(')').filter(|&end| {
                rest[..end]
                    .bytes()
                    .all(|b| b.is_ascii_alphabetic() || b == b'-')
            })
        })
        .map_or(0, |end| end + 3);
    let (flags, body) = pattern.split_at(flags_len);

    let gap = crate::static_regex!(r"^(?:\.\*\??|\.\{0,\d+\}\??)");
    let body = match gap.find(body) {
        Some(m) => &body[m.end()..],
        None => body,
    };
    let tail = crate::static_regex!(r"(?:\.\*\??|\.\{0,\d+\}\??)$");
    let body = match tail.find(body) {
        // Only if the `.` isn't escaped (`\.*` repeats a literal dot)
        Some(m)
            if body[..m.start()]
                .bytes()
                .rev()
                .take_while(|&b| b == b'\\')
                .count()
                % 2
                == 0 =>
        {
            &body[..m.start()]
        }
        _ => body,
    };
    if flags.len() + body.len() == pattern.len() {
        Cow::Borrowed(pattern)
    } else {
        Cow::Owned(format!("{flags}{body}"))
    }
}

/// Our mail servers. Their Received hops are the only ones that count as evidence.
const OUR_HOSTS: &[&str] = &["hotel.baddomain.com", "juliett.baddomain.com"];

/// Decide where a message entered our mail servers.
///
/// The evidence is the address each of our servers saw its peer connect from, never a
/// HELO name or a Received header written by anyone else:
/// - `client`: the connection to the server running this check, from the milter connect
///   event (sendmail doesn't show a milter the Received header it is about to add), with
///   whether the client authenticated;
/// - `hops`: Received headers added by our servers earlier in the chain.
///
/// A connection is trusted when it came from loopback, a private network, one of our own
/// servers (`our_ips`), or an authenticated client. The first untrusted one decides:
/// the message is [`MailOrigin::External`]. With no evidence at all it is `Unknown`.
fn classify_origin(
    client: Option<(std::net::IpAddr, bool)>,
    hops: &[ReceivedHop],
    our_ips: &[std::net::IpAddr],
) -> MailOrigin {
    let trusted_ip = |ip: &std::net::IpAddr| {
        ip.is_loopback()
            || match ip {
                std::net::IpAddr::V4(v4) => v4.is_private(),
                std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
            }
            || our_ips.contains(ip)
    };

    let mut evidence = false;
    let connections = client
        .into_iter()
        .map(|(ip, auth)| (Some(ip), auth, false))
        .chain(
            hops.iter()
                .filter(|h| OUR_HOSTS.contains(&h.by.as_str()))
                .map(|h| (h.ip, h.authenticated, h.local_submission)),
        );
    for (ip, authenticated, local) in connections {
        match ip {
            Some(ip) if authenticated || trusted_ip(&ip) => evidence = true,
            Some(ip) => return MailOrigin::External(ip),
            None if local => evidence = true,
            None => {}
        }
    }
    if evidence {
        MailOrigin::Internal
    } else {
        MailOrigin::Unknown
    }
}

/// Where a message entered our mail servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MailOrigin {
    /// Submitted locally or relayed only between our servers
    Internal,
    /// Received from this outside address
    External(std::net::IpAddr),
    /// No hop recorded by our servers
    Unknown,
}

/// One Received hop: the receiving host, the connecting address the receiving MTA
/// recorded, and how the message was submitted.
#[derive(Debug, PartialEq)]
struct ReceivedHop {
    by: String,
    ip: Option<std::net::IpAddr>,
    authenticated: bool,
    local_submission: bool,
}

/// Split concatenated, lowercased Received headers into hops (most recent first).
///
/// The address is taken from the MTA's TCP-info comment after the HELO name
/// (`from helo (rdns [ip]) by host`), never from the HELO name itself.
fn received_hops(received: &str) -> Vec<ReceivedHop> {
    let starts: Vec<usize> = crate::static_regex!(r"(?:^|\s)from\s")
        .find_iter(received)
        .map(|m| m.end())
        .collect();
    let mut hops = Vec::new();
    for (i, &start) in starts.iter().enumerate() {
        let end = starts.get(i + 1).copied().unwrap_or(received.len());
        let chunk = &received[start..end];
        let Some(by) = crate::static_regex!(r"\bby\s+([^\s;()]+)")
            .captures(chunk)
            .map(|c| c[1].to_string())
        else {
            continue;
        };
        // TCP-info: the parenthesized comment right after the HELO name, which may
        // itself contain a nested "(may be forged)"
        let after_helo = chunk
            .split_once(char::is_whitespace)
            .map_or("", |(_, rest)| rest)
            .trim_start();
        let ip = after_helo.strip_prefix('(').and_then(|rest| {
            let mut depth = 1;
            let close = rest.char_indices().find_map(|(i, c)| {
                match c {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                (depth == 0).then_some(i)
            })?;
            crate::static_regex!(r"\[(?:ipv6:)?([0-9a-f.:]+)\]")
                .captures_iter(&rest[..close])
                .last()
                .and_then(|c| c[1].parse().ok())
        });
        hops.push(ReceivedHop {
            by,
            ip,
            authenticated: crate::static_regex!(r"\bwith\s+e?smtpsa?\b")
                .find(chunk)
                .is_some_and(|m| m.as_str().ends_with('a')),
            local_submission: chunk.contains("@localhost)"),
        });
    }
    hops
}

/// Built-in rules that match ordinary billing and receipt wording. They are skipped
/// for an established sender signing its own mail, which sends exactly this wording.
const BILLING_WORDING_RULES: &[&str] = &[
    "Credit Card Bill Phishing",
    "Payment Service Abuse",
    "Transaction Confirmation Enhanced",
];

// Cache for unsubscribe link validation results
#[derive(Clone)]
struct ValidationResult {
    is_valid: bool,
    timestamp: Instant,
}

// Global cache for validation results (with TTL)
lazy_static! {
    static ref VALIDATION_CACHE: Mutex<HashMap<String, ValidationResult>> =
        Mutex::new(HashMap::new());
}

const CACHE_TTL_SECONDS: u64 = 300; // 5 minutes cache TTL

pub struct FilterEngine {
    config: Config,
    toml_config: Option<crate::toml_config::TomlConfig>,
    modules: Vec<Module>,
    compiled_patterns: HashMap<String, Regex>,
    // Heuristic actions
    heuristic_reject: Action,
    heuristic_spam: Action,
    // Whitelist configuration
    whitelist_config: Option<WhitelistConfig>,
    // Blocklist configuration
    blocklist_config: Option<BlocklistConfig>,
    // Sender blocking patterns
    sender_blocking_patterns: Vec<Regex>,
    sender_blocking_action: Action,
    // Same server detection (can be disabled for testing)
    same_server_detection_enabled: bool,
    disable_upstream_trust: bool,
    // Invoice fraud analyzer
    invoice_analyzer: InvoiceAnalyzer,
    // Media content analyzer
    media_analyzer: MediaAnalyzer,
    // Feature-based analysis engine
    feature_engine: FeatureEngine,
    // Dynamic trust analyzer
    trust_analyzer: crate::trust_analyzer::TrustAnalyzer,
    // Business context analyzer
    business_analyzer: crate::business_context::BusinessContextAnalyzer,
    // Seasonal and behavioral analyzer
    seasonal_analyzer: crate::seasonal_behavioral::SeasonalBehavioralAnalyzer,
    // Email normalization engine
    normalizer: EmailNormalizer,
    // Domain age lookups, one cache for all messages
    domain_age_checker: DomainAgeChecker,
    // DNS resolver for the engine's own lookups, built on first use (needs the runtime).
    // hickory caches answers, so sharing it also shares the cache.
    dns_resolver: tokio::sync::OnceCell<Option<hickory_resolver::TokioResolver>>,
    // Shared domain registry
    pub domain_registry: std::sync::Arc<crate::domain_registry::DomainRegistry>,
}

#[derive(Debug, Clone)]
pub struct MailContext {
    pub sender: Option<String>,      // Envelope sender (MAIL FROM)
    pub from_header: Option<String>, // From header sender
    pub recipients: Vec<String>,
    pub headers: HashMap<String, String>,
    pub mailer: Option<String>,
    pub subject: Option<String>,
    pub hostname: Option<String>,
    pub helo: Option<String>,
    pub body: Option<String>,
    pub last_header_name: Option<String>, // Track last header for continuation lines
    pub attachments: Vec<AttachmentInfo>, // New: attachment analysis
    pub extracted_media_text: String,     // Text extracted from PDFs and images
    pub is_legitimate_business: bool,     // Flag for legitimate business senders
    pub is_first_hop: bool,               // True if this is the first mailer receiving the email
    pub forwarding_source: Option<String>, // Source of forwarding (gmail.com, aol.com, etc.)
    pub proximate_mailer: Option<String>, // The immediate/proximate mailer hostname
    pub forwarding_info: Option<ForwardingInfo>, // Detailed forwarding analysis
    pub normalized: Option<NormalizedEmail>, // Normalized email content
    pub dkim_verification: Option<DkimVerificationResult>, // Cached DKIM verification result
    pub trusted_esp: Option<String>,      // Detected trusted ESP (mailchimp, sendgrid, etc.)
    pub raw_body: Option<String>,         // Raw MIME body for attachment analysis
    pub media_spam_score: i32,            // Spam score from OCR/media analysis
    pub domain_registry: Option<std::sync::Arc<crate::domain_registry::DomainRegistry>>,
    /// Age in days of the From domain's registrable domain (WHOIS, cached). `None` when not
    /// looked up or unknown -- unknown must never be treated as established.
    pub sender_domain_age_days: Option<u32>,
    /// Age of the domain hosting a Google Group the message came through
    pub list_domain_age_days: Option<u32>,
    /// Feature analysis of this message, computed once per evaluation after the context
    /// is final. Read it through `FilterEngine::feature_analysis`, which computes it when
    /// it isn't set yet.
    pub feature_analysis: Option<std::sync::Arc<crate::features::FeatureAnalysis>>,
    /// CNAME target of the envelope sender's domain, resolved by `evaluate` before the
    /// feature analysis (custom ESP return-path domains such as `em123.example.com`
    /// alias the ESP). `None` when there is no CNAME or it wasn't looked up.
    pub sender_domain_cname: Option<String>,
    /// Whether the From header's host resolves (A/AAAA), resolved by `evaluate` for the
    /// sender alignment feature, which can't do async DNS. `None` when not looked up.
    pub from_host_resolves: Option<(String, bool)>,
    /// Address of the SMTP client that connected to this server, from the milter
    /// connect event. `None` when not running as a milter (saved messages) or unknown.
    /// Unlike Received headers and HELO names, the sender can't influence it.
    pub client_ip: Option<std::net::IpAddr>,
    /// The client authenticated with SMTP AUTH (the `{auth_authen}` macro was set).
    pub smtp_authenticated: bool,
}

impl Default for MailContext {
    fn default() -> Self {
        Self {
            sender: None,
            from_header: None,
            recipients: Vec::new(),
            headers: HashMap::new(),
            mailer: None,
            subject: None,
            hostname: None,
            helo: None,
            body: None,
            last_header_name: None,
            attachments: Vec::new(),
            extracted_media_text: String::new(),
            is_legitimate_business: false,
            is_first_hop: true, // Default to first hop
            forwarding_source: None,
            proximate_mailer: None,
            forwarding_info: None,
            normalized: None,
            dkim_verification: None,
            trusted_esp: None,
            raw_body: None,
            media_spam_score: 0,
            domain_registry: None,
            sender_domain_age_days: None,
            list_domain_age_days: None,
            feature_analysis: None,
            sender_domain_cname: None,
            from_host_resolves: None,
            client_ip: None,
            smtp_authenticated: false,
        }
    }
}

impl MailContext {
    /// Get the effective envelope sender for rule evaluation.
    /// This ensures consistent sender evaluation across milter mode (first/second hop) and test mode.
    ///
    /// Logic:
    /// - First hop (direct SMTP): Use context.sender from SMTP envelope
    /// - Second hop (forwarded): Use Return-Path header (original envelope sender)
    /// - Test mode: Use Return-Path header (no SMTP envelope available)
    pub fn get_effective_envelope_sender(&self) -> Option<String> {
        // If this is a forwarded email (second hop), always use Return-Path
        // because context.sender would be the forwarding service's envelope
        if self.forwarding_source.is_some() || !self.is_first_hop {
            if let Some(return_path) = self.headers.get("return-path") {
                let cleaned = return_path.trim_matches(['<', '>', ' ', '\r', '\n']);
                if !cleaned.is_empty() {
                    return Some(cleaned.to_string());
                }
            }
        }

        // First hop: prefer context.sender (SMTP envelope) if available
        if let Some(sender) = &self.sender {
            return Some(sender.clone());
        }

        // Fallback to Return-Path if context.sender not set (e.g., test mode)
        if let Some(return_path) = self.headers.get("return-path") {
            let cleaned = return_path.trim_matches(['<', '>', ' ', '\r', '\n']);
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }

        None
    }
}

impl MailContext {
    /// Get DKIM verification result (lazy evaluation with caching)
    pub fn dkim_verification(&mut self) -> &DkimVerificationResult {
        if self.dkim_verification.is_none() {
            let sender_domain = self
                .sender
                .as_ref()
                .or(self.from_header.as_ref())
                .and_then(|email| email.split('@').nth(1));

            self.dkim_verification = Some(DkimVerifier::verify(&self.headers, sender_domain));
        }

        self.dkim_verification
            .as_ref()
            .expect("dkim_verification must be populated before access")
    }

    /// Get DKIM verification result without mutable access (returns default if not cached)
    pub fn dkim_verification_readonly(&self) -> DkimVerificationResult {
        self.dkim_verification.clone().unwrap_or_default()
    }
}

#[derive(Debug, Clone)]
pub struct AttachmentInfo {
    pub content_type: String,
    pub filename: Option<String>,
    pub contains_executables: bool,
    pub executable_files: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct UpstreamTrustResult {
    pub reason: String,
    pub score: i32,
}

impl FilterEngine {
    /// Decode email body based on Content-Transfer-Encoding
    fn decode_body(&self, body: &str, encoding: &str, charset: &str) -> String {
        let raw_bytes = match encoding.to_lowercase().as_str() {
            "quoted-printable" => {
                let mut decoded = Vec::new();
                let mut chars = body.chars().peekable();
                while let Some(ch) = chars.next() {
                    if ch == '=' {
                        if let Some(&'\n') = chars.peek() {
                            chars.next();
                            continue;
                        } else if let Some(&'\r') = chars.peek() {
                            chars.next();
                            if let Some(&'\n') = chars.peek() {
                                chars.next();
                            }
                            continue;
                        } else {
                            let hex1 = chars.next().unwrap_or('0');
                            let hex2 = chars.next().unwrap_or('0');
                            if let Ok(byte_val) =
                                u8::from_str_radix(&format!("{}{}", hex1, hex2), 16)
                            {
                                decoded.push(byte_val);
                            } else {
                                decoded.push(b'=');
                                decoded.push(hex1 as u8);
                                decoded.push(hex2 as u8);
                            }
                        }
                    } else {
                        // For non-ASCII chars already decoded, push UTF-8 bytes
                        let mut buf = [0u8; 4];
                        decoded.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                }
                decoded
            }
            "base64" => {
                use base64::{engine::general_purpose, Engine as _};
                let cleaned = body
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect::<String>();
                general_purpose::STANDARD
                    .decode(&cleaned)
                    .unwrap_or_else(|_| body.as_bytes().to_vec())
            }
            _ => body.as_bytes().to_vec(),
        };

        // Convert from declared charset to UTF-8
        let enc =
            encoding_rs::Encoding::for_label(charset.as_bytes()).unwrap_or(encoding_rs::UTF_8);
        let (decoded_text, _, _) = enc.decode(&raw_bytes);
        decoded_text.to_string()
    }

    /// Text of a multipart body for analysis: the first HTML part, otherwise the
    /// first plain text part, decoded to UTF-8. Attachments (including text
    /// attachments such as certificates) are skipped. Returns `None` if the body
    /// has no text part.
    ///
    /// MIME parsing is left to `mail-parser`, which handles folded part headers,
    /// case-sensitive boundaries, nested multiparts and charsets. Line endings
    /// are normalized to `\n`: the milter receives CRLF, test mode reads files
    /// with LF, and both must analyze the same text.
    fn extract_mime_text_part(body: &str, content_type: &str) -> Option<String> {
        use mail_parser::{MessageParser, PartKind};

        // Only the top-level Content-Type is needed to split the body
        let raw = format!("Content-Type: {}\r\n\r\n{}", content_type, body);
        let message = MessageParser::default().parse(raw.as_bytes())?;

        // `html_body` and `text_body` list the displayable parts; each falls back
        // to the other kind, so check the actual part kind.
        let html = message
            .html_body()
            .find(|part| matches!(part.kind(), PartKind::Html))
            .and_then(|part| part.text().map(|t| t.to_string()));
        html.or_else(|| {
            message
                .text_body()
                .find(|part| matches!(part.kind(), PartKind::Text))
                .and_then(|part| part.text().map(|t| t.to_string()))
        })
        .map(|text| text.replace("\r\n", "\n"))
    }

    /// Get evasion score from normalized content with authentication-based exclusions
    pub fn get_evasion_score(&self, context: &MailContext) -> i32 {
        if let Some(normalized) = &context.normalized {
            let base_score = self.calculate_evasion_score(normalized);

            if base_score > 0 {
                // Check DKIM authentication status
                let dkim = context.dkim_verification_readonly();
                let has_valid_dkim = dkim.has_signature
                    && matches!(
                        dkim.auth_status,
                        crate::dkim_verification::DkimAuthStatus::Pass
                    );

                // Check if this is a legitimate business email
                let is_legitimate_business = self.is_legitimate_business_email(context);

                // For legitimate business emails with valid DKIM, encoding is usually for content formatting
                if has_valid_dkim && is_legitimate_business {
                    let reduced_score = 0; // No penalty for legitimate business emails with DKIM
                    log::debug!(
                        "Reducing encoding evasion score for legitimate business email from {} to {}",
                        base_score,
                        reduced_score
                    );
                    return reduced_score;
                }

                // For legitimate business emails without DKIM but with business subject
                if is_legitimate_business {
                    let reduced_score = base_score / 200; // Reduce by 99.5% for legitimate business emails
                    log::debug!(
                        "Reducing encoding evasion score for legitimate business email (no DKIM) from {} to {}",
                        base_score,
                        reduced_score
                    );
                    return reduced_score;
                }

                // For legitimate senders with valid DKIM, encoding is usually for internationalization
                if has_valid_dkim {
                    let reduced_score = base_score / 100; // Reduce by 99% for DKIM-authenticated senders
                    log::debug!(
                        "Reducing encoding evasion score for DKIM-authenticated sender from {} to {}",
                        base_score,
                        reduced_score
                    );
                    return reduced_score;
                }

                // Check if this is likely legitimate encoding (single layer, standard patterns)
                if self.is_likely_legitimate_encoding(normalized) {
                    let reduced_score = base_score / 20; // Reduce by 95% for likely legitimate encoding
                    log::debug!(
                        "Reducing encoding evasion score for likely legitimate encoding from {} to {}",
                        base_score,
                        reduced_score
                    );
                    return reduced_score;
                }
            }

            base_score
        } else {
            0
        }
    }

    /// Check if encoding patterns suggest legitimate use rather than evasion
    fn is_likely_legitimate_encoding(&self, normalized: &NormalizedEmail) -> bool {
        // Check for single-layer standard encoding (UTF-8 Base64 in subject lines)
        let subject_layers = normalized.subject.encoding_layers.len();
        let body_layers = normalized.body_text.encoding_layers.len();

        // Legitimate encoding typically has 1-2 layers max and uses standard encodings
        let has_reasonable_layers = subject_layers <= 2 && body_layers <= 2;

        // Check for standard legitimate encoding patterns
        let has_standard_patterns = normalized
            .subject
            .encoding_layers
            .iter()
            .chain(normalized.body_text.encoding_layers.iter())
            .all(|layer| {
                matches!(
                    layer.encoding_type,
                    crate::normalization::EncodingType::Base64
                        | crate::normalization::EncodingType::QuotedPrintable
                        | crate::normalization::EncodingType::UrlEncoding
                        | crate::normalization::EncodingType::HtmlEntities
                )
            });

        has_reasonable_layers && has_standard_patterns
    }

    /// Check if this is a legitimate business email that commonly uses encoding
    fn is_legitimate_business_email(&self, context: &MailContext) -> bool {
        // Check sender domain for known legitimate businesses
        let sender_domain = context
            .from_header
            .as_deref()
            .and_then(|from| {
                // Extract domain from "Name <email@domain.com>" or "email@domain.com" format
                if let Some(email_start) = from.rfind('<') {
                    let email_part = &from[email_start + 1..];
                    if let Some(email_end) = email_part.find('>') {
                        let email = &email_part[..email_end];
                        email.split('@').nth(1)
                    } else {
                        email_part.split('@').nth(1)
                    }
                } else {
                    from.split('@').nth(1)
                }
            })
            .unwrap_or("");

        log::debug!("Checking legitimate business domain: {}", sender_domain);

        let legitimate_business_domains = [
            "namecheap.com",
            "godaddy.com",
            "bluehost.com",
            "hostgator.com",
            "siteground.com",
            "digitalocean.com",
            "linode.com",
            "vultr.com",
            "cloudflare.com",
            "amazon.com",
            "amazonmusic.com",
            "microsoft.com",
            "google.com",
            "apple.com",
            "paypal.com",
            "stripe.com",
            "square.com",
            "shopify.com",
            "costco.com",
            "walmart.com",
            "target.com",
            "bestbuy.com",
            "homedepot.com",
            "lowes.com",
            "macys.com",
            "nordstrom.com",
            "kohls.com",
            "jcpenney.com",
            "sears.com",
            "overstock.com",
            "wayfair.com",
            "etsy.com",
            "ebay.com",
            "daburns.com",
            "pmpress.org",
            "uvwaudi.com",
            "arrived.com",
            "arrivedhomes.com",
        ];

        let is_legitimate_domain = legitimate_business_domains
            .iter()
            .any(|domain| sender_domain.contains(domain));

        // Check subject for business email patterns
        let subject = context.subject.as_deref().unwrap_or("").to_lowercase();
        let is_business_subject = subject.contains("order")
            || subject.contains("receipt")
            || subject.contains("invoice")
            || subject.contains("statement")
            || subject.contains("confirmation")
            || subject.contains("summary")
            || subject.contains("welcome")
            || subject.contains("account")
            || subject.contains("subscription")
            || subject.contains("payment");

        log::debug!(
            "Legitimate business check: domain={}, subject={}, result={}",
            is_legitimate_domain,
            is_business_subject,
            is_legitimate_domain || is_business_subject
        );

        // Don't grant business status based on subject alone if sender looks suspicious
        let has_numeric_username = context
            .from_header
            .as_deref()
            .and_then(|f| f.split('@').next())
            .and_then(|local| local.split('<').next_back())
            .map(|local| local.chars().filter(|c| c.is_ascii_digit()).count() > 5)
            .unwrap_or(false);
        let is_short_random_domain = sender_domain
            .split('.')
            .next()
            .map(|n| n.len() <= 5 && n.chars().any(|c| c.is_ascii_digit()))
            .unwrap_or(false);

        if has_numeric_username || is_short_random_domain {
            return is_legitimate_domain; // Only domain list, not subject
        }

        // A domain on the explicit allowlist is trusted unconditionally.
        if is_legitimate_domain {
            return true;
        }

        // The subject-keyword heuristic is weak and heavily abused by phishing
        // (e.g. "Document Summary", "Payment Confirmation"). Only honor it when the
        // message does not carry hard authentication-fraud or suspicious-infrastructure
        // signals. This generalizes: any spoofed/misaligned or suspicious-TLD sender
        // loses the 70% "business discount" regardless of its subject line.
        if is_business_subject && !self.has_business_discount_disqualifier(context, sender_domain) {
            return true;
        }

        false
    }

    /// Returns true when the sender exhibits authentication-fraud or suspicious-
    /// infrastructure signals that should disqualify it from the subject-based
    /// "legitimate business" discount. Kept intentionally generic so it catches a
    /// pattern (spoofed / misaligned / throwaway-TLD senders) rather than a single email.
    fn has_business_discount_disqualifier(
        &self,
        context: &MailContext,
        sender_domain: &str,
    ) -> bool {
        use crate::dkim_verification::{DkimAuthStatus, DkimVerifier, DomainAlignment};

        // 1. Authentication signal: a misaligned or failing DKIM (not explained by a
        //    recognized ESP) means the "business-looking" subject cannot be trusted.
        let dkim = DkimVerifier::verify(&context.headers, Some(sender_domain));
        let auth_disqualifies = match dkim.auth_status {
            DkimAuthStatus::Fail(_) | DkimAuthStatus::PermError => true,
            DkimAuthStatus::Pass => match dkim.domain_alignment {
                DomainAlignment::Misaligned {
                    dkim_domain,
                    sender_domain: aligned_sender,
                } => {
                    // Allow recognized ESP misalignment (e.g. mailchimp, sendgrid).
                    let esp_domains = [
                        "sendgrid.net",
                        "mailchimp.com",
                        "amazonses.com",
                        "mailgun.org",
                        "sparkpostmail.com",
                        "mcsv.net",
                        "rsgsv.net",
                    ];
                    !esp_domains
                        .iter()
                        .any(|esp| dkim_domain.contains(esp) || aligned_sender.contains(esp))
                }
                _ => false,
            },
            _ => false,
        };
        if auth_disqualifies {
            return true;
        }

        // 2. Infrastructure signal: suspicious / high-risk TLDs are disproportionately
        //    used for throwaway phishing domains. Keep this list conservative to avoid
        //    false positives on legitimate senders.
        const SUSPICIOUS_TLDS: [&str; 18] = [
            ".tech", ".top", ".xyz", ".online", ".site", ".club", ".icu", ".cyou", ".sbs", ".rest",
            ".quest", ".click", ".link", ".live", ".shop", ".cfd", ".buzz", ".monster",
        ];
        let domain_lc = sender_domain.to_lowercase();
        if SUSPICIOUS_TLDS.iter().any(|tld| domain_lc.ends_with(tld)) {
            return true;
        }

        false
    }

    /// Normalize email content for enhanced analysis
    pub fn normalize_email(&self, raw_email: &str) -> NormalizedEmail {
        self.normalizer.normalize_email(raw_email)
    }

    /// Calculate evasion score from normalized content
    pub fn calculate_evasion_score(&self, normalized: &NormalizedEmail) -> i32 {
        let mut total_score = 0;

        // Score subject evasion
        total_score += self.normalizer.calculate_evasion_score(&normalized.subject);

        // Score body evasion
        total_score += self
            .normalizer
            .calculate_evasion_score(&normalized.body_text);

        total_score
    }

    /// Check if a domain exists using DNS lookup (optimized for performance)
    async fn domain_exists(&self, domain: &str) -> bool {
        if domain.is_empty() || domain == "unknown" {
            return false;
        }

        // Skip check for legitimate email services to avoid false positives
        let legitimate_services = [
            "gmail.com",
            "outlook.com",
            "yahoo.com",
            "hotmail.com",
            "aol.com",
            "icloud.com",
            "protonmail.com",
            "sendgrid.net",
            "mailchimp.com",
            "klaviyomail.com",
            "salesforce.com",
            "amazonses.com",
            "mailgun.org",
        ];

        if legitimate_services
            .iter()
            .any(|&service| domain.ends_with(service))
        {
            return true;
        }

        // Try to resolve the domain (async; a blocking lookup would stall a runtime worker)
        match self.host_resolves(domain, Duration::from_secs(5)).await {
            Some(true) => true,
            _ => {
                // Check for obviously suspicious patterns
                let suspicious_patterns = [
                    "automated",
                    "outreach",
                    "pro",
                    "bulk",
                    "mass",
                    "spam",
                    "marketing",
                    "promo",
                    "blast",
                    "campaign",
                    "mailer",
                ];

                let domain_lower = domain.to_lowercase();
                let has_suspicious_pattern = suspicious_patterns
                    .iter()
                    .any(|pattern| domain_lower.contains(pattern));

                // Only flag as non-existent if it has suspicious patterns AND doesn't resolve
                if has_suspicious_pattern {
                    false // Flag as non-existent
                } else {
                    true // Assume exists for other domains to avoid false positives
                }
            }
        }
    }

    fn should_exempt_rule_for_business(&self, module_name: &str, rule_name: &str) -> bool {
        let exempt_rules = [
            ("Advanced Security", "Final ultra-aggressive spam detection"),
            ("Media Content Analysis", "Financial Scams (All Text)"),
            ("Advanced Security", "Final spam catch-all"),
            ("Advanced Security", "Ultra-specific final spam patterns"),
        ];

        exempt_rules
            .iter()
            .any(|(mod_name, rule)| module_name == *mod_name && rule_name == *rule)
    }

    fn detect_email_hop(&self, context: &MailContext) -> (bool, Option<String>, Option<String>) {
        // Check Received headers to determine proximate mailer and pass-through status
        let received_headers: Vec<&String> = context
            .headers
            .iter()
            .filter(|(k, _)| k.to_lowercase() == "received")
            .map(|(_, v)| v)
            .collect();

        // If no Received headers, assume first hop
        if received_headers.is_empty() {
            return (true, None, None);
        }

        // Parse the most recent (first) Received header to find proximate mailer
        if let Some(first_received) = received_headers.first() {
            let header_lower = first_received.to_lowercase();

            // Extract the "from" hostname from the Received header
            // Format: "Received: from hostname.domain.com (ip) by ..."
            if let Some(from_start) = header_lower.find("from ") {
                let from_part = &header_lower[from_start + 5..];
                if let Some(space_pos) = from_part.find(' ') {
                    let hostname = &from_part[..space_pos];

                    // Clean up hostname (remove brackets, parentheses)
                    let clean_hostname = hostname
                        .trim_matches(|c| c == '[' || c == ']' || c == '(' || c == ')')
                        .trim();

                    // Check if this is a known forwarding service
                    let forwarding_services = [
                        (
                            "gmail.com",
                            vec!["gmail.com", "google.com", "googlemail.com"],
                        ),
                        ("aol.com", vec!["aol.com", "aim.com"]),
                        ("yahoo.com", vec!["yahoo.com", "yahoomail.com"]),
                        (
                            "outlook.com",
                            vec!["outlook.com", "hotmail.com", "live.com", "microsoft.com"],
                        ),
                        (
                            "icloud.com",
                            vec!["icloud.com", "me.com", "mac.com", "apple.com"],
                        ),
                    ];

                    let forwarding_match = forwarding_services.iter().find(|(_, domains)| {
                        domains.iter().any(|domain| clean_hostname.contains(domain))
                    });

                    if let Some((service_name, _)) = forwarding_match {
                        log::info!(
                            "Proximate mailer: {} (forwarding service: {})",
                            clean_hostname,
                            service_name
                        );
                        return (
                            false,
                            Some(service_name.to_string()),
                            Some(clean_hostname.to_string()),
                        );
                    } else {
                        // Check if this looks like an internal mail server hop
                        let hop_count = received_headers.len();
                        let is_first_hop = hop_count <= 2;

                        log::info!(
                            "Proximate mailer: {} (hop count: {}, first_hop: {})",
                            clean_hostname,
                            hop_count,
                            is_first_hop
                        );

                        return (is_first_hop, None, Some(clean_hostname.to_string()));
                    }
                }
            }
        }

        // Fallback: Check number of Received headers
        let is_first_hop = received_headers.len() <= 2;
        log::info!(
            "Fallback hop detection: {} headers, first_hop: {}",
            received_headers.len(),
            is_first_hop
        );

        (is_first_hop, None, None)
    }

    /// Get properly normalized context for rule evaluation using Unicode normalization
    fn get_normalized_context_for_rules(&self, context: &MailContext) -> MailContext {
        if let Some(normalized) = &context.normalized {
            // Use the proper Unicode-normalized content
            MailContext {
                sender: context.sender.clone(),
                from_header: context.from_header.as_ref().map(|h| normalize_encoding(h)), // Ensure MIME decoding
                recipients: context.recipients.clone(),
                headers: context.headers.clone(),
                mailer: context.mailer.clone(),
                subject: Some(normalized.subject.normalized.clone()),
                hostname: context.hostname.clone(),
                helo: context.helo.clone(),
                body: Some(normalized.body_text.normalized.clone()),
                last_header_name: context.last_header_name.clone(),
                attachments: context.attachments.clone(),
                extracted_media_text: context.extracted_media_text.clone(),
                is_legitimate_business: self.is_legitimate_business_email(context),
                is_first_hop: context.is_first_hop,
                forwarding_source: context.forwarding_source.clone(),
                proximate_mailer: context.proximate_mailer.clone(),
                forwarding_info: context.forwarding_info.clone(),
                normalized: context.normalized.clone(),
                dkim_verification: context.dkim_verification.clone(),
                trusted_esp: context.trusted_esp.clone(),
                raw_body: context.raw_body.clone(),
                media_spam_score: context.media_spam_score,
                domain_registry: context.domain_registry.clone(),
                sender_domain_age_days: context.sender_domain_age_days,
                list_domain_age_days: context.list_domain_age_days,
                feature_analysis: context.feature_analysis.clone(),
                sender_domain_cname: context.sender_domain_cname.clone(),
                from_host_resolves: context.from_host_resolves.clone(),
                client_ip: context.client_ip,
                smtp_authenticated: context.smtp_authenticated,
            }
        } else {
            // Fallback to simple normalization if proper normalization not available
            self.normalize_mail_context(context)
        }
    }

    /// Normalize encoding in MailContext to handle malformed UTF-8 and encoding evasion
    fn normalize_mail_context(&self, context: &MailContext) -> MailContext {
        MailContext {
            sender: context.sender.as_ref().map(|s| normalize_encoding(s)),
            recipients: context
                .recipients
                .iter()
                .map(|r| normalize_encoding(r))
                .collect(),
            subject: context.subject.as_ref().map(|s| normalize_encoding(s)),
            body: context.body.as_ref().map(|b| normalize_encoding(b)),
            headers: context
                .headers
                .iter()
                .map(|(k, v)| (normalize_encoding(k), normalize_encoding(v)))
                .collect(),
            from_header: context.from_header.as_ref().map(|f| normalize_encoding(f)),
            helo: context.helo.as_ref().map(|h| normalize_encoding(h)),
            hostname: context.hostname.as_ref().map(|h| normalize_encoding(h)),
            attachments: context.attachments.clone(), // Attachments handled separately
            last_header_name: context.last_header_name.clone(),
            mailer: context.mailer.clone(),
            extracted_media_text: context.extracted_media_text.clone(),
            is_legitimate_business: self.is_legitimate_business_email(context),
            is_first_hop: context.is_first_hop,
            forwarding_source: context.forwarding_source.clone(),
            proximate_mailer: context.proximate_mailer.clone(),
            forwarding_info: context.forwarding_info.clone(),
            normalized: context.normalized.clone(),
            dkim_verification: context.dkim_verification.clone(),
            trusted_esp: context.trusted_esp.clone(),
            raw_body: context.raw_body.clone(),
            media_spam_score: context.media_spam_score,
            domain_registry: context.domain_registry.clone(),
            sender_domain_age_days: context.sender_domain_age_days,
            list_domain_age_days: context.list_domain_age_days,
            feature_analysis: context.feature_analysis.clone(),
            sender_domain_cname: context.sender_domain_cname.clone(),
            from_host_resolves: context.from_host_resolves.clone(),
            client_ip: context.client_ip,
            smtp_authenticated: context.smtp_authenticated,
        }
    }

    pub fn new(config: Config) -> anyhow::Result<Self> {
        let modules = crate::builtin_rules::builtin_modules();
        log::info!(
            "Loaded {} built-in modules with {} rules",
            modules.len(),
            modules.iter().map(|m| m.rules.len()).sum::<usize>()
        );

        // Extract feature config directory before moving config
        let feature_config_dir = config.feature_config_dir.clone();

        let mut engine = FilterEngine {
            config,
            toml_config: None,
            modules,
            compiled_patterns: HashMap::new(),
            heuristic_reject: Action::Reject {
                message: "Message rejected by heuristic analysis".to_string(),
            },
            heuristic_spam: Action::TagAsSpam {
                header_name: "X-Spam-Flag".to_string(),
                header_value: "YES".to_string(),
            },
            whitelist_config: None,
            blocklist_config: None,
            sender_blocking_patterns: Vec::new(),
            sender_blocking_action: Action::Reject {
                message: "Sender blocked by pattern".to_string(),
            },
            same_server_detection_enabled: true,
            disable_upstream_trust: false,
            invoice_analyzer: InvoiceAnalyzer::default(),
            media_analyzer: MediaAnalyzer::new(),
            feature_engine: if let Some(feature_dir) = &feature_config_dir {
                FeatureEngine::from_config_dir(feature_dir).unwrap_or_else(|e| {
                    log::warn!(
                        "Failed to load feature config from {}, using defaults: {}",
                        feature_dir,
                        e
                    );
                    FeatureEngine::default_config()
                })
            } else {
                FeatureEngine::new()
            },
            trust_analyzer: crate::trust_analyzer::TrustAnalyzer::new(),
            business_analyzer: crate::business_context::BusinessContextAnalyzer::new(),
            seasonal_analyzer: crate::seasonal_behavioral::SeasonalBehavioralAnalyzer::new(),
            normalizer: EmailNormalizer::new(),
            domain_age_checker: DomainAgeChecker::new(5, false),
            dns_resolver: tokio::sync::OnceCell::new(),
            domain_registry: std::sync::Arc::new(crate::domain_registry::DomainRegistry::default()),
        };

        // Pre-compile all regex patterns for better performance
        engine.compile_patterns()?;
        Ok(engine)
    }

    /// The domain age checker, to hand its cache to a replacement engine.
    pub fn domain_age_checker(&self) -> &DomainAgeChecker {
        &self.domain_age_checker
    }

    /// Use `checker` (and its cache) for domain age lookups, e.g. after a reload.
    pub fn set_domain_age_checker(&mut self, checker: DomainAgeChecker) {
        self.domain_age_checker = checker;
    }

    pub fn set_toml_config(&mut self, toml_config: crate::toml_config::TomlConfig) {
        // Update invoice analyzer with features directory if available
        if let Some(ref features_config) = toml_config.features {
            if features_config.enabled {
                self.invoice_analyzer =
                    InvoiceAnalyzer::with_features_dir(&features_config.config_dir);
            }
        }

        self.toml_config = Some(toml_config);
    }

    pub fn set_whitelist_config(&mut self, whitelist_config: Option<WhitelistConfig>) {
        self.whitelist_config = whitelist_config;
    }

    pub fn set_blocklist_config(&mut self, blocklist_config: Option<BlocklistConfig>) {
        self.blocklist_config = blocklist_config;
    }

    pub fn set_same_server_detection(&mut self, enabled: bool) {
        self.same_server_detection_enabled = enabled;
    }

    pub fn set_disable_upstream_trust(&mut self, disabled: bool) {
        self.disable_upstream_trust = disabled;
    }

    pub fn set_sender_blocking(
        &mut self,
        sender_blocking: Option<crate::toml_config::SenderBlockingConfig>,
    ) {
        if let Some(config) = sender_blocking {
            if config.enabled {
                let mut patterns = Vec::new();
                for pattern_str in &config.block_patterns {
                    match Regex::new(pattern_str) {
                        Ok(regex) => patterns.push(regex),
                        Err(e) => {
                            log::warn!("Invalid sender blocking pattern '{}': {}", pattern_str, e)
                        }
                    }
                }
                self.sender_blocking_patterns = patterns;
                self.sender_blocking_action = match config.action.as_str() {
                    "reject" => Action::Reject {
                        message: "Sender blocked by pattern".to_string(),
                    },
                    "tag" => Action::TagAsSpam {
                        header_name: "X-Spam-Flag".to_string(),
                        header_value: "BLOCKED_SENDER".to_string(),
                    },
                    _ => Action::Reject {
                        message: "Sender blocked by pattern".to_string(),
                    },
                };
                log::info!(
                    "Loaded {} sender blocking patterns",
                    self.sender_blocking_patterns.len()
                );
            }
        }
    }

    fn check_sender_blocking(&self, context: &MailContext) -> Option<String> {
        if self.sender_blocking_patterns.is_empty() {
            return None;
        }

        // Check envelope sender
        if let Some(sender) = &context.sender {
            for pattern in &self.sender_blocking_patterns {
                if pattern.is_match(sender) {
                    return Some(sender.clone());
                }
            }
        }

        // Check From header
        if let Some(from_header) = &context.from_header {
            if let Some(email) = extract_email_from_header(from_header) {
                for pattern in &self.sender_blocking_patterns {
                    if pattern.is_match(&email) {
                        return Some(email);
                    }
                }
            }
        }

        None
    }

    fn check_upstream_trust(&self, context: &MailContext) -> Option<UpstreamTrustResult> {
        // Skip upstream trust if disabled (for force reanalysis)
        if self.disable_upstream_trust {
            return None;
        }
        // Look for existing FOFF-milter processing headers
        let has_foff_score = context
            .headers
            .keys()
            .any(|key| key.to_lowercase().starts_with("x-foff-score"));

        let has_foff_evidence = context.headers.keys().any(|key| {
            let key_lower = key.to_lowercase();
            key_lower.starts_with("x-foff-feature-evidence")
                || key_lower.starts_with("x-foff-rule-matched")
        });

        // If we have FOFF processing evidence, extract the score
        if has_foff_score || has_foff_evidence {
            let mut upstream_score = 0;
            let mut is_spam_tagged = false;

            // Extract score and check spam status
            for (key, value) in &context.headers {
                let key_lower = key.to_lowercase();
                let value_lower = value.to_lowercase();

                // Check for spam indicators
                if key_lower == "x-spam-flag" && value_lower.contains("yes") {
                    is_spam_tagged = true;
                } else if key_lower.starts_with("x-foff-score") {
                    // Extract score from "X-FOFF-Score: 75 - analyzed by foff-milter..."
                    if let Some(score_str) = value.split_whitespace().next() {
                        if let Ok(score) = score_str.parse::<i32>() {
                            upstream_score = score;
                            if score >= 50 {
                                is_spam_tagged = true;
                            }
                        }
                    }
                }
            }

            // ONLY trust if upstream marked it as spam
            if is_spam_tagged {
                Some(UpstreamTrustResult {
                    reason: "Trusting upstream FOFF-milter spam classification".to_string(),
                    score: upstream_score,
                })
            } else {
                // Email processed upstream but not spam - continue normal processing
                None
            }
        } else {
            None
        }
    }

    /// Whether the sender domain's age could change the verdict for this message.
    fn sender_age_is_relevant(context: &MailContext) -> bool {
        let has_list_headers = context.headers.keys().any(|k| {
            let k = k.to_lowercase();
            k == "list-unsubscribe" || k == "list-id"
        });
        let text = format!(
            "{} {}",
            context.subject.as_deref().unwrap_or(""),
            context.body.as_deref().unwrap_or("")
        )
        .to_lowercase();
        let invoice_like = ["invoice", "amount due", "payment", "receipt", "billing"]
            .iter()
            .any(|k| text.contains(k));
        // Credential requests: a young domain asking to verify a mailbox is phishing
        let credential_like = [
            "verify",
            "verification",
            "credential",
            "password",
            "mailbox",
        ]
        .iter()
        .any(|k| text.contains(k));
        // Only an authenticated sender can earn "established" status, so only then does
        // the domain's age change anything
        let dkim_aligned = context.dkim_verification.as_ref().is_some_and(|d| {
            matches!(
                d.auth_status,
                crate::dkim_verification::DkimAuthStatus::Pass
            ) && matches!(
                d.domain_alignment,
                crate::dkim_verification::DomainAlignment::Aligned
            )
        });
        has_list_headers || invoice_like || credential_like || dkim_aligned
    }

    /// The shared DNS resolver, or `None` if the system configuration can't be read.
    /// Callers bound each lookup with their own timeout.
    async fn dns_resolver(&self) -> Option<&hickory_resolver::TokioResolver> {
        self.dns_resolver
            .get_or_init(|| async {
                Resolver::builder_tokio()
                    .and_then(|b| b.build())
                    .map_err(|e| log::warn!("DNS resolver unavailable: {e}"))
                    .ok()
            })
            .await
            .as_ref()
    }

    /// Whether `host` has A/AAAA records: `Some(true)` if it resolves, `Some(false)` if
    /// the lookup fails (no records, NXDOMAIN, timeout), `None` if DNS is unavailable.
    async fn host_resolves(&self, host: &str, timeout: Duration) -> Option<bool> {
        let resolver = self.dns_resolver().await?;
        Some(matches!(
            tokio::time::timeout(timeout, resolver.lookup_ip(host)).await,
            Ok(Ok(addrs)) if addrs.iter().next().is_some()
        ))
    }

    /// CNAME target of `domain` (lowercased, without the trailing dot), or `None` when
    /// it has none or the lookup fails.
    async fn lookup_cname(&self, domain: &str) -> Option<String> {
        use hickory_resolver::proto::rr::{RData, RecordType};
        let resolver = self.dns_resolver().await?;
        let lookup = resolver.lookup(domain, RecordType::CNAME);
        let answer = match tokio::time::timeout(Duration::from_secs(2), lookup).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(e)) => {
                log::debug!("CNAME lookup for {domain}: {e}");
                return None;
            }
            Err(_) => {
                log::debug!("CNAME lookup for {domain} timed out");
                return None;
            }
        };
        answer
            .answers()
            .iter()
            .find_map(|record| match &record.data {
                RData::CNAME(target) => {
                    let target = target.0.to_utf8().trim_end_matches('.').to_lowercase();
                    (!target.is_empty() && target != domain).then_some(target)
                }
                _ => None,
            })
    }

    /// Age in days of the From domain's registrable domain, or `None` when it cannot be
    /// determined (timeout, no WHOIS data). `None` must never be read as "established";
    /// callers either fail closed (invoice exemption) or fall back to prior behavior.
    async fn lookup_sender_domain_age(&self, context: &MailContext) -> Option<u32> {
        let domain = crate::features::from_registrable_domain(context)?;
        let checker = &self.domain_age_checker;
        let root = checker.extract_root_domain(&domain);
        match checker.get_domain_info(&root).await {
            Ok(info) => info.age_days,
            Err(e) => {
                log::debug!("Sender domain age lookup failed for {root}: {e}");
                None
            }
        }
    }

    fn analyze_invoice_fraud(&self, context: &MailContext) -> InvoiceAnalysis {
        let subject = context.subject.as_deref().unwrap_or("");
        let body = context.body.as_deref().unwrap_or("");
        let sender = context.sender.as_deref().unwrap_or("");
        let from_header = context.from_header.as_deref().unwrap_or("");

        // Skip invoice-fraud scoring for a DKIM-authenticated organizational
        // identity delivered via a recognized ESP (e.g. a Travelers Insurance
        // bill sent through Salesforce with a CDN-fronted From domain). A real
        // bill/receipt from the authenticated brand is not fraud, and the
        // generic invoice keyword patterns ("total amount", "invoice number",
        // "overdue") would otherwise push confidence past the fake-invoice
        // threshold purely because the CDN From domain is not on any allow-list.
        // Likewise skip for an established, self-contained sender: a long-lived domain that
        // signs its own mail and links only to itself (e.g. a hosting provider's invoice).
        if crate::features::is_dkim_authenticated_org_identity(context)
            || crate::features::is_established_self_contained_sender(context)
        {
            return InvoiceAnalysis {
                is_fake_invoice: false,
                confidence_score: 0.0,
                detected_patterns: vec![],
                risk_factors: vec![],
            };
        }

        // Skip for medical appointment confirmations
        let subject_lower = subject.to_lowercase();
        let from_lower = from_header.to_lowercase();
        if (subject_lower.contains("appointment") || subject_lower.contains("visit"))
            && (subject_lower.contains(" md")
                || subject_lower.contains("dr.")
                || from_lower.contains("dermatology")
                || from_lower.contains("medical")
                || from_lower.contains("clinic")
                || sender.to_lowercase().contains("nextpatient"))
        {
            return InvoiceAnalysis {
                is_fake_invoice: false,
                confidence_score: 0.0,
                detected_patterns: vec![],
                risk_factors: vec![],
            };
        }

        // Extract domain for business recognition
        let domain = self
            .extract_sender_domain(context)
            .unwrap_or_default()
            .to_lowercase();

        // Skip invoice fraud analysis for known legitimate financial institutions
        let legitimate_financial = [
            "citi.com",
            "chase.com",
            "wellsfargo.com",
            "bankofamerica.com",
            "paypal.com",
            "discover.com",
            "capitalone.com",
            "capitaloneshopping.com",
            "accounts.capitaloneshopping.com",
            "usbank.com",
            "netsuite.com",
            "sent-via.netsuite.com",
            "oracleemaildelivery.com",
            "pb.com",
            "pitneybowes.com",
        ];

        for financial_domain in &legitimate_financial {
            if sender.contains(financial_domain) || from_header.contains(financial_domain) {
                return InvoiceAnalysis {
                    is_fake_invoice: false,
                    confidence_score: 0.0,
                    detected_patterns: vec![],
                    risk_factors: vec![],
                };
            }
        }

        // Skip invoice fraud analysis for established businesses with order confirmations
        if self.is_established_business_domain(&domain) {
            // Check if this looks like a legitimate order confirmation
            let order_confirmation_patterns = [
                "order confirmation",
                "order receipt",
                "purchase confirmation",
                "your order",
                "order #",
                "confirmation #",
                "receipt #",
            ];

            let content_lower = format!("{} {}", subject, body).to_lowercase();
            for pattern in &order_confirmation_patterns {
                if content_lower.contains(pattern) {
                    return InvoiceAnalysis {
                        is_fake_invoice: false,
                        confidence_score: 0.0,
                        detected_patterns: vec![],
                        risk_factors: vec![],
                    };
                }
            }
        }

        self.invoice_analyzer.analyze(
            subject,
            body,
            sender,
            from_header,
            &context.extracted_media_text,
        )
    }

    fn is_blocklisted(&self, context: &MailContext) -> bool {
        if let Some(blocklist) = &self.blocklist_config {
            if !blocklist.enabled {
                return false;
            }

            // Check sender email address
            if let Some(sender) = &context.sender {
                // Check exact addresses
                if blocklist.addresses.contains(sender) {
                    log::info!("Email blocklisted by exact address: {}", sender);
                    return true;
                }

                // Extract domain from sender
                if let Some(domain) = extract_domain_from_email(sender) {
                    // Check exact domains
                    if blocklist.domains.contains(&domain) {
                        log::info!("Email blocklisted by domain: {}", domain);
                        return true;
                    }

                    // Check domain patterns
                    for pattern in &blocklist.domain_patterns {
                        if let Ok(regex) = crate::cached_regex(pattern) {
                            if regex.is_match(&domain) {
                                log::info!(
                                    "Email blocklisted by domain pattern '{}': {}",
                                    pattern,
                                    domain
                                );
                                return true;
                            }
                        }
                    }
                }
            }

            // Check From header if different from sender
            if let Some(from_header) = &context.from_header {
                if let Some(from_email) = extract_email_from_header(from_header) {
                    // Check exact addresses
                    if blocklist.addresses.contains(&from_email) {
                        log::info!("Email blocklisted by From header address: {}", from_email);
                        return true;
                    }

                    // Extract domain from From header
                    if let Some(domain) = extract_domain_from_email(&from_email) {
                        // Check exact domains
                        if blocklist.domains.contains(&domain) {
                            log::info!("Email blocklisted by From header domain: {}", domain);
                            return true;
                        }

                        // Check domain patterns
                        for pattern in &blocklist.domain_patterns {
                            if let Ok(regex) = crate::cached_regex(pattern) {
                                if regex.is_match(&domain) {
                                    log::info!(
                                        "Email blocklisted by From header domain pattern '{}': {}",
                                        pattern,
                                        domain
                                    );
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }

        false
    }

    fn is_whitelisted(&self, context: &MailContext) -> bool {
        if let Some(whitelist) = &self.whitelist_config {
            if !whitelist.enabled {
                return false;
            }

            // Check sender email address
            if let Some(sender) = &context.sender {
                // Check exact addresses
                if whitelist.addresses.contains(sender) {
                    log::info!("Email whitelisted by exact address: {}", sender);
                    return true;
                }

                // Extract domain from sender
                if let Some(domain) = extract_domain_from_email(sender) {
                    // Check exact domains
                    if whitelist.domains.contains(&domain) {
                        log::info!("Email whitelisted by domain: {}", domain);
                        return true;
                    }

                    // Check domain patterns
                    for pattern in &whitelist.domain_patterns {
                        if let Ok(regex) = crate::cached_regex(pattern) {
                            if regex.is_match(&domain) {
                                log::info!(
                                    "Email whitelisted by domain pattern '{}': {}",
                                    pattern,
                                    domain
                                );
                                return true;
                            }
                        }
                    }
                }
            }

            // Check From header if different from sender
            if let Some(from_header) = &context.from_header {
                if let Some(from_email) = extract_email_from_header(from_header) {
                    // Check exact addresses
                    if whitelist.addresses.contains(&from_email) {
                        log::info!("Email whitelisted by From header address: {}", from_email);
                        return true;
                    }

                    // Extract domain from From header
                    if let Some(domain) = extract_domain_from_email(&from_email) {
                        // Check exact domains
                        if whitelist.domains.contains(&domain) {
                            log::info!("Email whitelisted by From header domain: {}", domain);
                            return true;
                        }

                        // Check domain patterns
                        for pattern in &whitelist.domain_patterns {
                            if let Ok(regex) = crate::cached_regex(pattern) {
                                if regex.is_match(&domain) {
                                    log::info!(
                                        "Email whitelisted by From header domain pattern '{}': {}",
                                        pattern,
                                        domain
                                    );
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }

        false
    }

    /// Clean expired entries from the validation cache
    fn clean_validation_cache() {
        if let Ok(mut cache) = VALIDATION_CACHE.lock() {
            let now = Instant::now();
            cache.retain(|_, result| {
                now.duration_since(result.timestamp).as_secs() < CACHE_TTL_SECONDS
            });
        }
    }

    /// Check if domain1 is a subdomain of domain2
    /// Examples:
    /// - is_subdomain_of("mail.etsy.com", "etsy.com") -> true
    /// - is_subdomain_of("etsy.com", "mail.etsy.com") -> false  
    /// - is_subdomain_of("badsite.com", "etsy.com") -> false
    /// - is_subdomain_of("notetsy.com", "etsy.com") -> false
    fn is_subdomain_of(&self, domain1: &str, domain2: &str) -> bool {
        if domain1 == domain2 {
            return true;
        }

        // domain1 is a subdomain of domain2 if:
        // 1. domain1 ends with domain2
        // 2. The character before domain2 in domain1 is a dot
        if domain1.len() > domain2.len() && domain1.ends_with(domain2) {
            let prefix_len = domain1.len() - domain2.len();
            // Check if there's a dot before the parent domain
            domain1.chars().nth(prefix_len - 1) == Some('.')
        } else {
            false
        }
    }

    /// Get cached validation result if available and not expired
    fn get_cached_validation(url: &str) -> Option<bool> {
        if let Ok(cache) = VALIDATION_CACHE.lock() {
            if let Some(result) = cache.get(url) {
                let age = Instant::now().duration_since(result.timestamp).as_secs();
                if age < CACHE_TTL_SECONDS {
                    log::debug!(
                        "Using cached validation result for {url}: {} (age: {age}s)",
                        result.is_valid
                    );
                    return Some(result.is_valid);
                }
            }
        }
        None
    }

    /// Validate a mailto unsubscribe link
    async fn validate_mailto_link(
        &self,
        mailto_url: &str,
        timeout_seconds: u64,
        check_dns: bool,
    ) -> bool {
        log::debug!("Validating mailto link: {mailto_url}");

        // Extract email address from mailto: URL
        // Format: mailto:email@domain.com or mailto:email@domain.com?subject=...
        let email_part = mailto_url.strip_prefix("mailto:").unwrap_or(mailto_url);

        // Split on '?' to remove query parameters if present
        let email_address = email_part.split('?').next().unwrap_or(email_part);

        // Extract domain from email address
        let domain = match email_address.split('@').nth(1) {
            Some(domain) => domain,
            None => {
                log::debug!("Invalid mailto format - no @ symbol found: {mailto_url}");
                return false;
            }
        };

        log::debug!("Extracted domain from mailto: {domain}");

        // If DNS checking is disabled, consider mailto links valid
        // (since we can't validate the email address without sending email)
        if !check_dns {
            log::debug!("DNS checking disabled for mailto - considering valid");
            return true;
        }

        // For mailto links, check MX records first (more appropriate for email domains)
        // then fall back to A/AAAA records
        self.validate_email_domain_dns(domain, timeout_seconds)
            .await
    }

    /// Validate email domain via MX and A/AAAA record lookup
    /// This is more appropriate for mailto domains than just A/AAAA records
    async fn validate_email_domain_dns(&self, domain: &str, timeout_seconds: u64) -> bool {
        log::debug!("Checking email domain DNS for: {domain} (timeout: {timeout_seconds}s)");

        let resolver = match self.dns_resolver().await {
            Some(resolver) => resolver,
            None => {
                log::warn!("No DNS resolver to check {domain}");
                return false;
            }
        };

        // First, try MX record lookup (most appropriate for email domains)
        log::debug!("Checking MX records for {domain}");
        let mx_future = resolver.lookup(domain, hickory_resolver::proto::rr::RecordType::MX);
        let mx_timeout_future =
            tokio::time::timeout(Duration::from_secs(timeout_seconds), mx_future);

        match mx_timeout_future.await {
            Ok(Ok(mx_response)) => {
                let mx_count = mx_response.answers().len();
                if mx_count > 0 {
                    log::debug!("MX record validation successful for {domain} ({mx_count} MX records found)");
                    return true;
                }
                log::debug!("No MX records found for {domain}, falling back to A/AAAA lookup");
            }
            Ok(Err(e)) => {
                log::debug!("MX lookup failed for {domain}: {e}, falling back to A/AAAA lookup");
            }
            Err(_) => {
                log::debug!("MX lookup timed out for {domain}, falling back to A/AAAA lookup");
            }
        }

        // Fall back to A/AAAA record lookup
        log::debug!("Checking A/AAAA records for {domain}");
        self.validate_domain_dns(domain, timeout_seconds).await
    }

    /// Validate domain via DNS lookup
    async fn validate_domain_dns(&self, domain: &str, timeout_seconds: u64) -> bool {
        log::debug!("Checking DNS for domain: {domain} (timeout: {timeout_seconds}s)");

        let resolver = match self.dns_resolver().await {
            Some(resolver) => resolver,
            None => {
                log::warn!("No DNS resolver to check {domain}");
                return false;
            }
        };

        // Add timeout to DNS lookup
        let lookup_future = resolver.lookup_ip(domain);
        let timeout_future =
            tokio::time::timeout(Duration::from_secs(timeout_seconds), lookup_future);

        match timeout_future.await {
            Ok(Ok(response)) => {
                // Check if we have any IP addresses
                let mut has_ips = false;
                let mut ip_count = 0;
                for ip in response.iter() {
                    log::debug!("DNS found IP for {domain}: {ip}");

                    // Check if the IP resolves to localhost (127.0.0.1)
                    if ip.to_string() == "127.0.0.1" {
                        log::warn!("Domain resolves to localhost (127.0.0.1): {domain} - marking as invalid");
                        return false;
                    }

                    has_ips = true;
                    ip_count += 1;
                }

                if has_ips {
                    log::debug!("DNS validation successful for {domain} ({ip_count} IPs found)");
                    true
                } else {
                    log::debug!("DNS lookup returned no IPs for {domain}");
                    false
                }
            }
            Ok(Err(e)) => {
                log::debug!("DNS lookup failed for {domain}: {e}");
                false
            }
            Err(_) => {
                log::debug!("DNS lookup timed out for {domain} after {timeout_seconds}s");
                false
            }
        }
    }

    /// Cache validation result
    fn cache_validation_result(url: &str, is_valid: bool) {
        if let Ok(mut cache) = VALIDATION_CACHE.lock() {
            cache.insert(
                url.to_string(),
                ValidationResult {
                    is_valid,
                    timestamp: Instant::now(),
                },
            );
            log::debug!("Cached validation result for {url}: {is_valid}");
        }
    }

    /// Extract email address from an optional string (sender field)
    fn extract_email_address(&self, email_option: &Option<String>) -> Option<String> {
        email_option
            .as_ref()
            .and_then(|email| extract_email_from_header(email))
    }

    /// Case-insensitive header lookup
    fn get_header_case_insensitive<'a>(
        &self,
        headers: &'a std::collections::HashMap<String, String>,
        header_name: &str,
    ) -> Option<&'a String> {
        let header_lower = header_name.to_lowercase();
        headers
            .iter()
            .find(|(k, _)| k.to_lowercase() == header_lower)
            .map(|(_, v)| v)
    }

    /// Extract email address from header value using the existing function
    fn extract_email_from_header(&self, header_value: &str) -> Option<String> {
        extract_email_from_header(header_value)
    }

    /// The feature analysis of `context`: the one computed for this evaluation, or a
    /// fresh one when it hasn't been computed yet (or for a different context).
    fn feature_analysis(
        &self,
        context: &MailContext,
    ) -> std::sync::Arc<crate::features::FeatureAnalysis> {
        match &context.feature_analysis {
            Some(analysis) => std::sync::Arc::clone(analysis),
            None => std::sync::Arc::new(self.feature_engine.analyze(context)),
        }
    }

    /// Check if an IP address is in a private range
    fn is_private_ip(&self, ip_str: &str) -> bool {
        let parts: Vec<&str> = ip_str.split('.').collect();
        if parts.len() != 4 {
            return false;
        }

        // Parse octets
        let octets: Result<Vec<u8>, _> = parts.iter().map(|s| s.parse::<u8>()).collect();
        if let Ok(octets) = octets {
            // Check private IP ranges
            // 10.0.0.0/8 (10.0.0.0 to 10.255.255.255)
            if octets[0] == 10 {
                return true;
            }
            // 172.16.0.0/12 (172.16.0.0 to 172.31.255.255)
            if octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31 {
                return true;
            }
            // 192.168.0.0/16 (192.168.0.0 to 192.168.255.255)
            if octets[0] == 192 && octets[1] == 168 {
                return true;
            }
            // 127.0.0.0/8 (localhost)
            if octets[0] == 127 {
                return true;
            }
        }
        false
    }

    fn compile_patterns(&mut self) -> anyhow::Result<()> {
        // Compile patterns from heuristic rules
        let rules = self.config.rules.clone();
        for rule in &rules {
            // Skip disabled rules during pattern compilation
            if !rule.enabled {
                continue;
            }
            self.compile_criteria_patterns(&rule.criteria)?;
        }

        // Compile patterns from modules
        let modules = self.modules.clone();
        for module in &modules {
            for rule in &module.rules {
                // Skip disabled rules during pattern compilation
                if !rule.enabled {
                    continue;
                }
                self.compile_criteria_patterns(&rule.criteria)?;
            }
        }

        Ok(())
    }

    fn compile_criteria_patterns(&mut self, criteria: &Criteria) -> anyhow::Result<()> {
        match criteria {
            Criteria::MailerPattern { pattern }
            | Criteria::SenderPattern { pattern }
            | Criteria::RecipientPattern { pattern }
            | Criteria::SubjectPattern { pattern }
            | Criteria::BodyPattern { pattern }
            | Criteria::MediaTextPattern { pattern }
            | Criteria::CombinedTextPattern { pattern } => {
                if !self.compiled_patterns.contains_key(pattern) {
                    let regex = Regex::new(&match_only_pattern(pattern)).map_err(|e| {
                        anyhow::anyhow!("Invalid regex pattern '{}': {}", pattern, e)
                    })?;
                    self.compiled_patterns.insert(pattern.clone(), regex);
                }
            }
            Criteria::HeaderPattern { pattern, .. } => {
                if !self.compiled_patterns.contains_key(pattern) {
                    let regex = Regex::new(&match_only_pattern(pattern)).map_err(|e| {
                        anyhow::anyhow!("Invalid regex pattern '{}': {}", pattern, e)
                    })?;
                    self.compiled_patterns.insert(pattern.clone(), regex);
                }
            }
            Criteria::HeaderContains { .. } => {
                // No pattern compilation needed for simple text matching
            }
            Criteria::SubjectContainsLanguage { language } => {
                // Validate that the language is supported
                if !matches!(
                    language.to_lowercase().as_str(),
                    "japanese"
                        | "ja"
                        | "chinese"
                        | "zh"
                        | "korean"
                        | "ko"
                        | "arabic"
                        | "ar"
                        | "russian"
                        | "ru"
                        | "thai"
                        | "th"
                        | "hebrew"
                        | "he"
                ) {
                    return Err(anyhow::anyhow!("Unsupported language: {}", language));
                }
            }
            Criteria::HeaderContainsLanguage { language, .. } => {
                // Validate that the language is supported
                if !matches!(
                    language.to_lowercase().as_str(),
                    "japanese"
                        | "ja"
                        | "chinese"
                        | "zh"
                        | "korean"
                        | "ko"
                        | "arabic"
                        | "ar"
                        | "russian"
                        | "ru"
                        | "thai"
                        | "th"
                        | "hebrew"
                        | "he"
                ) {
                    return Err(anyhow::anyhow!("Unsupported language: {}", language));
                }
            }
            Criteria::UnsubscribeLinkValidation { .. } => {
                // No regex patterns to compile for unsubscribe link validation
                // Validation is done at runtime
            }
            Criteria::UnsubscribeLinkPattern { pattern } => {
                if !self.compiled_patterns.contains_key(pattern) {
                    let regex = Regex::new(&match_only_pattern(pattern)).map_err(|e| {
                        anyhow::anyhow!("Invalid regex pattern '{}': {}", pattern, e)
                    })?;
                    self.compiled_patterns.insert(pattern.clone(), regex);
                }
            }
            Criteria::UnsubscribeLinkIPAddress { .. } => {
                // No regex patterns to compile for IP address detection
                // Detection is done at runtime by analyzing unsubscribe URLs
            }
            Criteria::UnsubscribeMailtoOnly { .. } => {
                // No regex patterns to compile for mailto-only detection
                // Detection is done at runtime by analyzing link types
            }
            Criteria::PhishingSenderSpoofing { .. } => {
                // No regex patterns to compile for sender spoofing detection
            }
            Criteria::FeatureAnalysis { .. } => {
                // No regex patterns to compile for feature analysis
            }
            Criteria::PhishingSuspiciousLinks {
                suspicious_patterns,
                ..
            } => {
                if let Some(patterns) = suspicious_patterns {
                    for pattern in patterns {
                        if !self.compiled_patterns.contains_key(pattern) {
                            let regex = Regex::new(&match_only_pattern(pattern)).map_err(|e| {
                                anyhow::anyhow!("Invalid regex pattern '{}': {}", pattern, e)
                            })?;
                            self.compiled_patterns.insert(pattern.clone(), regex);
                        }
                    }
                }
            }
            Criteria::PhishingDomainMismatch { .. } => {
                // No regex patterns to compile for domain mismatch detection
            }
            Criteria::PhishingLinkRedirection {
                suspicious_redirect_patterns,
                ..
            } => {
                if let Some(patterns) = suspicious_redirect_patterns {
                    for pattern in patterns {
                        if !self.compiled_patterns.contains_key(pattern) {
                            let regex = Regex::new(&match_only_pattern(pattern)).map_err(|e| {
                                anyhow::anyhow!("Invalid regex pattern '{}': {}", pattern, e)
                            })?;
                            self.compiled_patterns.insert(pattern.clone(), regex);
                        }
                    }
                }
            }
            Criteria::ImageOnlyEmail { .. } => {
                // No regex patterns to compile for image-only detection
            }
            Criteria::PhishingFreeEmailReplyTo { .. } => {
                // No regex patterns to compile for free email detection
            }
            Criteria::ReplyToValidation { .. } => {
                // No regex patterns to compile for reply-to validation
            }
            Criteria::DomainAge { .. } => {
                // No regex patterns to compile for domain age checking
            }
            Criteria::InvalidUnsubscribeHeaders => {
                // No regex patterns to compile for invalid unsubscribe headers
            }
            Criteria::AttachmentOnlyEmail { .. } => {
                // No regex patterns to compile for attachment-only detection
            }
            Criteria::EmptyContentEmail { .. } => {
                // No regex patterns to compile for empty content detection
            }
            Criteria::EmailServiceAbuse { .. } => {
                // No regex patterns to compile for email service abuse detection
                // Uses string matching and contains() operations instead
            }
            Criteria::GoogleGroupsAbuse { .. } => {
                // No regex patterns to compile for Google Groups abuse detection
                // Uses string matching and wildcard pattern operations instead
            }
            Criteria::SenderSpoofingExtortion { .. } => {
                // No regex patterns to compile for sender spoofing extortion detection
                // Uses string matching and email address comparison instead
            }
            Criteria::DocuSignAbuse { .. } => {
                // No regex patterns to compile for DocuSign abuse detection
                // Uses string matching and domain comparison instead
            }
            Criteria::DkimAnalysis { .. } => {
                // No regex patterns to compile for DKIM analysis
                // Uses string parsing and domain extraction instead
            }
            Criteria::LanguageGeographyMismatch {
                domain_pattern,
                content_pattern,
                ..
            } => {
                self.compiled_patterns.insert(
                    domain_pattern.clone(),
                    Regex::new(&match_only_pattern(domain_pattern))?,
                );
                self.compiled_patterns.insert(
                    content_pattern.clone(),
                    Regex::new(&match_only_pattern(content_pattern))?,
                );
            }
            Criteria::MixedScriptDetection { .. } => {
                // No regex patterns to compile for mixed script detection
                // Uses Unicode character range analysis instead
            }
            Criteria::BrandImpersonation {
                subject_patterns,
                sender_patterns,
                body_patterns,
                ..
            } => {
                // Compile all brand impersonation patterns
                if let Some(patterns) = subject_patterns {
                    for pattern in patterns {
                        if !self.compiled_patterns.contains_key(pattern) {
                            let regex = Regex::new(&match_only_pattern(pattern)).map_err(|e| {
                                anyhow::anyhow!("Invalid regex pattern '{}': {}", pattern, e)
                            })?;
                            self.compiled_patterns.insert(pattern.clone(), regex);
                        }
                    }
                }
                if let Some(patterns) = sender_patterns {
                    for pattern in patterns {
                        if !self.compiled_patterns.contains_key(pattern) {
                            let regex = Regex::new(&match_only_pattern(pattern)).map_err(|e| {
                                anyhow::anyhow!("Invalid regex pattern '{}': {}", pattern, e)
                            })?;
                            self.compiled_patterns.insert(pattern.clone(), regex);
                        }
                    }
                }
                if let Some(patterns) = body_patterns {
                    for pattern in patterns {
                        if !self.compiled_patterns.contains_key(pattern) {
                            let regex = Regex::new(&match_only_pattern(pattern)).map_err(|e| {
                                anyhow::anyhow!("Invalid regex pattern '{}': {}", pattern, e)
                            })?;
                            self.compiled_patterns.insert(pattern.clone(), regex);
                        }
                    }
                }
            }
            Criteria::EmailInfrastructure { tld_patterns, .. } => {
                // Compile TLD patterns for infrastructure detection
                if let Some(patterns) = tld_patterns {
                    for pattern in patterns {
                        if !self.compiled_patterns.contains_key(pattern) {
                            let regex = Regex::new(&match_only_pattern(pattern)).map_err(|e| {
                                anyhow::anyhow!("Invalid regex pattern '{}': {}", pattern, e)
                            })?;
                            self.compiled_patterns.insert(pattern.clone(), regex);
                        }
                    }
                }
            }
            Criteria::FreeEmailProvider { .. } => {
                // No regex patterns to compile for free email provider detection
                // Uses domain list comparison instead
            }
            Criteria::MaliciousAttachment { .. } => {
                // No regex patterns to compile for malicious attachment detection
                // Uses attachment content analysis instead
            }
            Criteria::And { criteria } | Criteria::Or { criteria } => {
                for c in criteria {
                    self.compile_criteria_patterns(c)?;
                }
            }
            Criteria::SenderDomain { .. }
            | Criteria::FromDomain { .. }
            | Criteria::ReplyToDomain { .. }
            | Criteria::DkimStatus { .. }
            | Criteria::DkimAlignment { .. } => {
                // No regex patterns to compile for domain/DKIM criteria
            }
            // Normalized criteria don't need pattern compilation
            Criteria::NormalizedSubjectContains { .. }
            | Criteria::NormalizedBodyContains { .. }
            | Criteria::NormalizedContentContains { .. }
            | Criteria::EncodingLayers { .. }
            | Criteria::EncodingTypeDetected { .. }
            | Criteria::ObfuscationDetected { .. }
            | Criteria::EvasionScore { .. } => {
                // No regex patterns to compile for normalized criteria
            }
            Criteria::Not { criteria } => {
                self.compile_criteria_patterns(criteria)?;
            }
        }
        Ok(())
    }

    pub async fn evaluate(
        &self,
        context: &MailContext,
    ) -> (Action, Vec<String>, Vec<(String, String)>) {
        // Clone context to modify hop detection fields
        let mut context = context.clone();

        // Verify DKIM before anything reads it or modifies headers. Doing it here,
        // not in the callers, keeps milter and test mode identical: the trust
        // analysis and the ESP checks below need the result, and the milter never
        // computed it before evaluate().
        context.dkim_verification();

        // Compute legitimate business status once for consistent use throughout evaluation
        let is_legitimate_business = self.is_legitimate_business_email(&context);

        // Check if this is from the same server FIRST - but still allow user forwarding analysis
        let is_same_server = self.is_same_server_email(&context).await;

        // Mail claiming our own domain as sender that entered from an outside host
        let own_domain_spoof = match Self::sender_in_our_domain(&context) {
            Some(domain) => match self.mail_origin(&context).await {
                MailOrigin::External(ip) => Some((domain, ip)),
                _ => None,
            },
            None => None,
        };
        if is_same_server {
            log::info!(
                "Same server email detected - checking for user forwarding before accepting"
            );

            // Still detect user forwarding for same server emails
            if let Some(forwarding_info) = self.detect_user_forwarding(&context) {
                log::info!(
                    "User forwarding detected in same server email: {:?}",
                    forwarding_info
                );
                // Continue with normal processing for forwarded emails
            } else {
                log::info!("No forwarding detected - removing X-FOFF headers and accepting");
                // Remove any existing X-FOFF headers
                let mut headers_to_remove = Vec::new();
                for name in context.headers.keys() {
                    if name.to_lowercase().starts_with("x-foff")
                        || name.to_lowercase() == "x-spam-flag"
                    {
                        headers_to_remove.push(name.clone());
                    }
                }

                return (
                    Action::Accept,
                    vec!["Same server email - X-FOFF headers removed".to_string()],
                    headers_to_remove
                        .into_iter()
                        .map(|name| (name, String::new()))
                        .collect(),
                );
            }
        }

        // Decode body content if needed (ensures parity between milter and test modes)
        // Decode body content if needed (skip for multipart — parts have their own encoding)
        let is_multipart = context
            .headers
            .get("content-type")
            .or_else(|| context.headers.get("Content-Type"))
            .map(|ct| ct.to_lowercase().contains("multipart"))
            .unwrap_or(false);

        if !is_multipart {
            if let Some(body) = &context.body {
                if let Some(encoding) = context
                    .headers
                    .get("content-transfer-encoding")
                    .or_else(|| context.headers.get("Content-Transfer-Encoding"))
                {
                    let ct = context
                        .headers
                        .get("content-type")
                        .map(|s| s.to_lowercase())
                        .unwrap_or_default();
                    let charset = ct
                        .find("charset")
                        .and_then(|i| {
                            ct[i..].find('=').map(|eq| {
                                ct[i + eq + 1..]
                                    .trim()
                                    .trim_matches('"')
                                    .split(';')
                                    .next()
                                    .unwrap_or("utf-8")
                                    .trim()
                                    .to_string()
                            })
                        })
                        .unwrap_or_else(|| "utf-8".to_string());
                    let decoded = self.decode_body(body, encoding, &charset);
                    context.body = Some(decoded);
                }
            }
        }

        // Extract text from multipart MIME bodies
        if is_multipart {
            if let Some(body) = &context.body {
                if let Some(content_type) = context
                    .headers
                    .get("content-type")
                    .or_else(|| context.headers.get("Content-Type"))
                {
                    if let Some(extracted) = Self::extract_mime_text_part(body, content_type) {
                        context.body = Some(extracted);
                    }
                }
            }
        }

        // Normalize email content for enhanced analysis (directly from context for milter/test parity)
        if let Some(body) = &context.body {
            let subject = context.subject.as_deref().unwrap_or("");
            let normalized =
                self.normalizer
                    .normalize_from_context(body, subject, &context.headers);
            context.normalized = Some(normalized);
        }

        // Detect email hop status and forwarding
        let (is_first_hop, forwarding_source, proximate_mailer) = self.detect_email_hop(&context);
        context.is_first_hop = is_first_hop;
        context.forwarding_source = forwarding_source.clone();
        context.proximate_mailer = proximate_mailer.clone();

        // Detect user-initiated forwarding
        if let Some(forwarding_info) = self.detect_user_forwarding(&context) {
            context.forwarding_info = Some(forwarding_info.clone());
            log::info!("User forwarding detected: {:?}", forwarding_info);
        }

        if let Some(source) = &forwarding_source {
            log::info!("Email forwarded from: {}", source);
        }
        if let Some(mailer) = &proximate_mailer {
            log::info!("Proximate mailer: {}", mailer);
        }
        log::info!("First hop: {}", is_first_hop);

        // Perform dynamic trust analysis
        let trust_score = self.trust_analyzer.analyze_domain_trust(&context);
        let trust_adjustment = self
            .trust_analyzer
            .get_trust_adjustment(trust_score.total_trust);

        log::info!(
            "Domain trust analysis: auth={}, infra={}, behavior={}, content={}, total={}, adjustment={}",
            trust_score.authentication_score,
            trust_score.infrastructure_score,
            trust_score.behavioral_score,
            trust_score.content_score,
            trust_score.total_trust,
            trust_adjustment
        );

        // Perform business context analysis
        let business_score = self.business_analyzer.analyze_business_context(&context);
        let business_adjustment = self
            .business_analyzer
            .get_business_adjustment(business_score.total_business_score);

        log::info!(
            "Business context analysis: comm={}, legit={}, industry={}, compliance={}, total={}, adjustment={}",
            business_score.professional_communication,
            business_score.business_legitimacy,
            business_score.industry_recognition,
            business_score.compliance_indicators,
            business_score.total_business_score,
            business_adjustment
        );

        // Perform seasonal and behavioral analysis
        let seasonal_score = self.seasonal_analyzer.analyze_seasonal_behavioral(&context);
        let seasonal_adjustment = self
            .seasonal_analyzer
            .get_seasonal_adjustment(seasonal_score.total_seasonal_score);

        log::info!(
            "Seasonal behavioral analysis: seasonal={}, consistency={}, patterns={}, timing={}, total={}, adjustment={}",
            seasonal_score.seasonal_context,
            seasonal_score.behavioral_consistency,
            seasonal_score.sending_patterns,
            seasonal_score.content_timing,
            seasonal_score.total_seasonal_score,
            seasonal_adjustment
        );

        // Skip scoring for internal/local mail
        let from_domain = context
            .from_header
            .as_deref()
            .and_then(|f| f.split('@').nth(1))
            .unwrap_or("")
            .trim_end_matches('>')
            .to_lowercase();
        if from_domain == "localdomain"
            || from_domain.ends_with(".localdomain")
            || from_domain.ends_with(".local")
            || from_domain.ends_with(".internal")
        {
            let headers = vec![(
                "X-FOFF-Score".to_string(),
                format!(
                    "0 - internal mail by foff-milter v{} on {}",
                    env!("CARGO_PKG_VERSION"),
                    get_hostname()
                ),
            )];
            return (Action::Accept, vec!["Internal mail".to_string()], headers);
        }

        // Check for upstream FOFF-milter processing and trust existing tags
        if let Some(trust_result) = self.check_upstream_trust(&context) {
            log::info!(
                "Trusting upstream FOFF-milter processing: {} (score: {})",
                trust_result.reason,
                trust_result.score
            );

            // Get thresholds from TOML config or use defaults
            let reject_threshold = self
                .toml_config
                .as_ref()
                .and_then(|c| c.heuristics.as_ref())
                .map(|h| h.reject_threshold)
                .unwrap_or(350);
            let spam_threshold = self
                .toml_config
                .as_ref()
                .and_then(|c| c.heuristics.as_ref())
                .map(|h| h.spam_threshold)
                .unwrap_or(50);

            // Determine action based on upstream score
            let action = if trust_result.score >= reject_threshold {
                Action::Reject {
                    message: "Upstream FOFF-milter marked as high threat".to_string(),
                }
            } else if trust_result.score >= spam_threshold {
                Action::TagAsSpam {
                    header_name: "X-Spam-Flag".to_string(),
                    header_value: "YES".to_string(),
                }
            } else {
                Action::Accept
            };

            return (
                action,
                vec![trust_result.reason.clone()],
                vec![(
                    "X-FOFF-Score".to_string(),
                    format!(
                        "{} - trusted from upstream foff-milter v{} on {}",
                        trust_result.score,
                        env!("CARGO_PKG_VERSION"),
                        get_hostname()
                    ),
                )],
            );
        }

        // Check sender blocking patterns first - highest priority (no normalization needed)
        if let Some(blocked_sender) = self.check_sender_blocking(&context) {
            log::warn!("Email blocked by sender pattern: {}", blocked_sender);
            let headers = vec![(
                "X-FOFF-Score".to_string(),
                format!(
                    "1000 - blocked sender by foff-milter v{} on {}",
                    env!("CARGO_PKG_VERSION"),
                    get_hostname()
                ),
            )];

            // Apply selective reject based on hop detection
            let action = if context.is_first_hop {
                self.sender_blocking_action.clone()
            } else {
                // Convert reject to tag for forwarded emails
                match &self.sender_blocking_action {
                    Action::Reject { .. } => Action::TagAsSpam {
                        header_name: "X-Spam-Flag".to_string(),
                        header_value: "YES".to_string(),
                    },
                    other => other.clone(),
                }
            };

            return (action, vec!["Sender Blocking".to_string()], headers);
        }

        // Use proper Unicode normalization for rule evaluation
        let mut context_with_attachments = self.get_normalized_context_for_rules(&context);
        context_with_attachments.domain_registry = Some(self.domain_registry.clone());

        // Look up the sender domain's age (WHOIS, cached) -- but only for mail where an
        // established sender changes the verdict: invoice/billing-style mail, or mail that
        // carries its own List-* headers (which can earn the mailing-list bonus).
        if Self::sender_age_is_relevant(&context_with_attachments) {
            context_with_attachments.sender_domain_age_days = self
                .lookup_sender_domain_age(&context_with_attachments)
                .await;
        }

        // A Google Group is free on any Workspace domain, so Google Groups headers say
        // nothing about the list unless its domain has standing. Look up the group domain's age.
        let is_google_group = {
            let h = &context_with_attachments.headers;
            h.keys().any(|k| {
                k.eq_ignore_ascii_case("x-google-group-id")
                    || k.eq_ignore_ascii_case("mailing-list")
            }) || h.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("list-id") && v.to_lowercase().contains("groups.google.com")
            })
        };
        if is_google_group {
            if let Some(domain) = Self::list_domain(&context_with_attachments) {
                let checker = &self.domain_age_checker;
                let root = checker.extract_root_domain(&domain);
                context_with_attachments.list_domain_age_days = checker
                    .get_domain_info(&root)
                    .await
                    .ok()
                    .and_then(|i| i.age_days);
            }
        }

        // The ESP and domain reputation features check whether the envelope sender's
        // domain aliases an ESP. Resolve it here, asynchronously and once.
        if let Some(domain) = context_with_attachments
            .sender
            .as_deref()
            .and_then(|s| s.split('@').nth(1))
        {
            context_with_attachments.sender_domain_cname = self.lookup_cname(domain).await;
        }
        if let Some(host) = crate::features::sender_alignment::SenderAlignmentAnalyzer::from_host(
            &context_with_attachments,
        ) {
            if let Some(resolves) = self.host_resolves(&host, Duration::from_secs(5)).await {
                context_with_attachments.from_host_resolves = Some((host, resolves));
            }
        }

        // Analyze attachments (uses raw_body for MIME parsing)
        self.analyze_attachments(&mut context_with_attachments);

        // Check whitelist first - if whitelisted, accept immediately
        if self.is_whitelisted(&context_with_attachments) {
            log::info!("Email whitelisted, accepting without further processing");
            let headers = vec![(
                "X-FOFF-Score".to_string(),
                format!(
                    "0 - whitelisted by foff-milter v{} on {}",
                    env!("CARGO_PKG_VERSION"),
                    get_hostname()
                ),
            )];
            return (Action::Accept, vec!["Whitelisted".to_string()], headers);
        }

        // Check blocklist second - if blocklisted, reject immediately
        if self.is_blocklisted(&context_with_attachments) {
            log::info!("Email blocklisted, rejecting immediately");
            // Always tag blocklisted emails as spam (default behavior)
            log::info!("Blocklist: Using spam tag action (default behavior)");
            let headers = vec![
                (
                    "X-FOFF-Reject-Converted".to_string(),
                    "WOULD-REJECT: Message rejected by blocklist".to_string(),
                ),
                ("X-Spam-Flag".to_string(), "YES".to_string()),
            ];
            let blocklist_action = self.heuristic_spam.clone();
            log::info!("Blocklist action: {:?}", blocklist_action);
            return (blocklist_action, vec!["Blocklisted".to_string()], headers);
        }

        let mut matched_rules = Vec::new();
        let mut final_action = &self.config.default_action;
        let mut headers_to_add = Vec::new();
        let mut total_score = 0i32;
        let mut scoring_rules = Vec::new();

        // FIRST: Detect and strip Gmail forwarding headers before any rule processing
        let is_gmail_forwarded =
            self.detect_and_strip_gmail_forwarding(&mut context_with_attachments);
        if is_gmail_forwarded {
            log::info!(
                "Gmail forwarding detected and headers stripped - processing with original sender"
            );
        }

        // The context is final from here on: analyze the features once and share the
        // result with every check and rule criterion that needs it.
        context_with_attachments.feature_analysis = Some(std::sync::Arc::new(
            self.feature_engine.analyze(&context_with_attachments),
        ));

        // Handle user-initiated forwarding with dual context analysis
        let mut user_forwarding_adjustment = 0i32;
        if let Some(forwarding_info) = &context_with_attachments.forwarding_info {
            if forwarding_info.forwarding_type == ForwardingType::UserInitiated {
                log::info!("Applying user forwarding analysis");

                // Apply trust bonus for known internal users
                if let Some(forwarding_user) = &forwarding_info.forwarding_user {
                    if self.is_trusted_internal_user(forwarding_user) {
                        user_forwarding_adjustment -= 50;
                        log::info!("Trusted internal user forwarding bonus: -50");
                    }
                }

                // Reduce scoring severity for user-forwarded content
                user_forwarding_adjustment -= 25;
                log::info!("User forwarding reduction: -25");
            }
        }

        // Check for legitimate mailing list infrastructure
        let is_mailing_list = self.is_legitimate_mailing_list(&context_with_attachments);
        // Don't trust mailing list headers if display name has "via gibberish" (Google Groups abuse)
        // or if the List-Id domain looks like a gibberish/spam domain
        let from_display_ml = context_with_attachments
            .from_header
            .as_deref()
            .and_then(|f| f.split('<').next())
            .unwrap_or("")
            .trim()
            .trim_matches('"')
            .to_lowercase();
        let has_via_gibberish = {
            // Skip if this is a verified Google Groups / mailing list (has X-Google-Group-Id
            // or List-Post pointing to a real groups platform)
            let has_google_group_headers = context_with_attachments.headers.iter().any(|(k, v)| {
                let kl = k.to_lowercase();
                kl == "x-google-group-id"
                    || (kl == "list-post" && v.to_lowercase().contains("groups.google.com"))
                    || (kl == "list-post" && v.to_lowercase().contains("groups.io"))
            });
            if has_google_group_headers {
                false
            } else {
                let re = crate::static_regex!(r"via\s+([a-z0-9]{3,})\s*'?\s*$");
                re.captures(&from_display_ml)
                    .map(|c| {
                        let name = &c[1];
                        ![
                            "docusign",
                            "google",
                            "groups",
                            "linkedin",
                            "facebook",
                            "outlook",
                            "microsoft",
                            "dropbox",
                            "slack",
                        ]
                        .iter()
                        .any(|l| name.contains(l))
                    })
                    .unwrap_or(false)
            }
        };
        let has_suspicious_list_id = context_with_attachments.headers.iter().any(|(k, v)| {
            k.to_lowercase() == "list-id" && {
                // Check if List-Id has a very short group name on a gibberish domain
                let cleaned = v.trim_matches(['<', '>', ' ']);
                let parts: Vec<&str> = cleaned.splitn(2, '.').collect();
                let group_name = parts.first().unwrap_or(&"");
                let domain = parts.get(1).unwrap_or(&"");
                // Short group name (1-2 chars like "R2") on non-well-known domain
                group_name.len() <= 2 && !domain.contains("google") && !domain.contains("yahoo")
            }
        });
        // Check if brand impersonation is detected (suppresses mailing list bonus)
        let has_brand_impersonation = {
            let bi_feature = crate::features::brand_impersonation::BrandImpersonationFeature::new();
            let bi_result = bi_feature.extract(&context_with_attachments);
            let bi_detected = bi_result
                .tags
                .iter()
                .any(|t| matches!(t, crate::features::FeatureTag::BrandImpersonation(_)))
                || bi_result
                    .evidence
                    .iter()
                    .any(|e| e.contains("Claims to be"));
            // Also check Sender Alignment for brand claims
            let sa_feature = crate::features::sender_alignment::SenderAlignmentAnalyzer::new();
            let sa_result = sa_feature.extract(&context_with_attachments);
            let sa_detected = sa_result.evidence.iter().any(|e| {
                e.contains("Brand impersonation")
                    || e.contains("Claims")
                    || e.contains("mentioned but sender domain")
            });
            // Also check Health Spam for health brand impersonation
            let hs_feature = crate::features::health_spam::HealthSpamAnalyzer::new();
            let hs_result = hs_feature.extract(&context_with_attachments);
            let hs_detected = hs_result
                .evidence
                .iter()
                .any(|e| e.contains("impersonation"));
            bi_detected || sa_detected || hs_detected
        };
        // Check if domain is suspicious (suppresses mailing list bonus)
        let has_suspicious_domain_reputation = {
            let dr_feature = crate::features::domain_reputation::DomainReputationFeature::new();
            let dr_result = dr_feature.extract(&context_with_attachments);
            let dr_detected = dr_result
                .evidence
                .iter()
                .any(|e| e.contains("Suspicious domain pattern detected"));
            // Also check Server Role Analysis
            let sr_feature = crate::features::server_role_analyzer::ServerRoleAnalyzer::new();
            let sr_result = sr_feature.extract(&context_with_attachments);
            let sr_detected = sr_result
                .tags
                .contains(&crate::features::FeatureTag::SuspiciousDomain)
                || sr_result
                    .evidence
                    .iter()
                    .any(|e| e.contains("Authentication bonus should be reduced"));
            dr_detected || sr_detected
        };
        // Check DMARC - suspicious domains with DMARC pass are OK
        let has_dmarc_pass = context_with_attachments
            .headers
            .get("authentication-results")
            .map(|v| v.contains("dmarc=pass"))
            .unwrap_or(false);
        // Also check context analysis for high spam signals
        let ca_feature = crate::features::context_analyzer::ContextAnalyzer::new();
        let ca_result = ca_feature.extract(&context_with_attachments);
        let has_high_spam_signals = {
            let has_homoglyph = ca_result
                .evidence
                .iter()
                .any(|e| e.contains("Homoglyph evasion") || e.contains("Number obfuscation"));
            ca_result.score >= 100 || has_homoglyph
        };
        // Check for gibberish username from consumer email
        let has_gibberish_consumer_sender =
            self.get_gibberish_username_score(&context_with_attachments) > 0;
        // Verified Google Groups / mailing list platform (trusted infrastructure)
        let has_verified_group_platform = context_with_attachments.headers.iter().any(|(k, v)| {
            let kl = k.to_lowercase();
            kl == "x-google-group-id"
                || (kl == "list-post" && v.to_lowercase().contains("groups.google.com"))
                || (kl == "list-post" && v.to_lowercase().contains("groups.io"))
        });

        // Cheap inline check: Japanese account-restriction phishing keywords in
        // subject/body from a non-.jp domain. Mirrors the ContextAnalyzer detection
        // but computed here (before full feature analysis) to suppress the mailing
        // list bonus. Spammers set up DKIM + List-ID to farm the -200 bonus.
        let has_japanese_phishing = {
            let subj = context_with_attachments.subject.as_deref().unwrap_or("");
            let body = context_with_attachments.body.as_deref().unwrap_or("");
            let jp_text = format!("{} {}", subj, body);
            let jp_account_keywords = [
                "制限",
                "認証",
                "確認",
                "解除",
                "停止",
                "凍結",
                "本人確認",
                "利用制限",
            ];
            let sender_domain = context_with_attachments
                .from_header
                .as_deref()
                .and_then(|f| f.split('@').nth(1))
                .map(|d| d.trim_end_matches('>').to_lowercase())
                .unwrap_or_default();
            jp_account_keywords.iter().any(|kw| jp_text.contains(kw))
                && !sender_domain.ends_with(".jp")
                && !sender_domain.contains("amazon")
                && !sender_domain.contains("rakuten")
                && !sender_domain.contains("apple")
                || {
                    // The raw subject/body may be MIME/ISO-2022-JP encoded here, so the
                    // keyword scan above can miss. The ContextAnalyzer decodes headers and
                    // already flags Japanese account/delivery phishing from a non-Japanese
                    // domain — trust that evidence to suppress the mailing-list bonus.
                    ca_result.evidence.iter().any(|e| {
                        e.contains("Japanese delivery notification from non-Japanese domain")
                            || e.contains("Japanese account")
                            || e.contains("Japanese phishing")
                    })
                }
        };

        // Language-agnostic phishing invariant: the body's call-to-action links
        // point to a domain unrelated to the sender, and at least one link lands
        // on throwaway-looking infrastructure. This catches the "vague pretext +
        // link to an unrelated random domain" pattern (e.g. a fake "your request
        // was processed" notice linking to a random-hex host) without needing a
        // per-language keyword list.
        let has_unrelated_cta_link = self.has_unrelated_cta_link_domain(&context_with_attachments);

        let suppress_mailing_list = has_brand_impersonation
            || has_japanese_phishing
            || has_unrelated_cta_link
            || (has_suspicious_domain_reputation
                && !has_dmarc_pass
                && !has_verified_group_platform)
            || has_high_spam_signals
            || has_gibberish_consumer_sender
            || {
                // Suppress mailing list bonus when From domain doesn't match Return-Path domain
                // (but not for consumer email From addresses — common in mailing lists)
                let from_domain = context_with_attachments
                    .from_header
                    .as_deref()
                    .and_then(|h| {
                        if let Some(start) = h.rfind('<') {
                            h[start + 1..].split('@').nth(1)
                        } else {
                            h.split('@').nth(1)
                        }
                    })
                    .unwrap_or("")
                    .trim_end_matches('>')
                    .to_lowercase();
                let rp_domain = context_with_attachments
                    .headers
                    .get("return-path")
                    .and_then(|rp| rp.split('@').nth(1))
                    .unwrap_or("")
                    .trim_end_matches('>')
                    .to_lowercase();
                let consumer_from = [
                    "gmail.com",
                    "yahoo.com",
                    "hotmail.com",
                    "outlook.com",
                    "aol.com",
                ]
                .iter()
                .any(|d| from_domain.contains(d));
                !from_domain.is_empty()
                    && !rp_domain.is_empty()
                    && !consumer_from
                    && !from_domain.contains(&rp_domain)
                    && !rp_domain.contains(&from_domain)
                    && !self.is_legitimate_email_service_provider(&rp_domain)
            };
        if is_mailing_list
            && !has_via_gibberish
            && !has_suspicious_list_id
            && !suppress_mailing_list
        {
            // The -200 mailing-list bonus is powerful enough to single-handedly
            // flip a verdict, so spammers farm it by adding a self-signed
            // List-Unsubscribe/List-Id. Only grant the full bonus when the
            // sender has *independently* earned trust (aligned DMARC pass, or a
            // recognized ESP / legitimate provider). Otherwise cap it so the
            // bonus can discount but not by itself whitewash an email.
            let from_domain_ml = context_with_attachments
                .from_header
                .as_deref()
                .and_then(extract_email_from_header)
                .and_then(|e| extract_domain_from_email(&e))
                .unwrap_or_default()
                .to_lowercase();
            // A sender that merely signs its own mail (no DMARC, not a recognized ESP) only
            // earns the full bonus if it is also credible: an established (aged) domain, or
            // content links that stay on its own domain. A fresh throwaway domain that
            // advertises List-Unsubscribe but sends you to a different site does not qualify.
            // Mailing-list detection keys off more than List-* headers, so the age may not
            // have been looked up yet; fetch it now (cached) when still unknown.
            let sender_age_days = match context_with_attachments.sender_domain_age_days {
                Some(a) => Some(a),
                None => {
                    self.lookup_sender_domain_age(&context_with_attachments)
                        .await
                }
            };
            // Credibility for a merely self-signed sender:
            //  * established (aged) domain -> credible;
            //  * known-young domain -> credible only if its links stay on its own domain;
            //  * unknown age -> credible (fail open; see below).
            let links_home = crate::features::links_stay_on_domain(
                context_with_attachments.body.as_deref().unwrap_or(""),
                &DomainUtils::registrable_domain(&from_domain_ml),
            );
            let self_signed_credible = match sender_age_days {
                Some(a) if a >= crate::features::ESTABLISHED_DOMAIN_MIN_AGE_DAYS => true,
                // Known-young domain: credible only if its links stay on its own domain.
                Some(_) => links_home,
                // Age unknown (WHOIS unavailable/timeout): fail open to the prior behavior.
                // Large senders legitimately link across sister domains and click trackers,
                // so off-domain links alone are too weak to withhold trust without age data.
                None => true,
            };
            let independently_trusted = has_dmarc_pass
                || has_verified_group_platform
                || self.is_legitimate_email_service_provider(&from_domain_ml)
                || self.is_dkim_aligned_esp_sender(&context_with_attachments)
                || {
                    // A DKIM-aligned sender (header.d matches the From domain)
                    // has independently earned trust even if we don't recognize
                    // it as an ESP — e.g. aws.com signing its own invoicing mail.
                    context_with_attachments
                        .headers
                        .get("authentication-results")
                        .map(|ar| {
                            let ar_l = ar.to_lowercase();
                            ar_l.contains("dkim=pass")
                                && ar_l.split("header.d=").skip(1).any(|rest| {
                                    let d: String = rest
                                        .chars()
                                        .take_while(|c| {
                                            c.is_ascii_alphanumeric() || *c == '.' || *c == '-'
                                        })
                                        .collect();
                                    !d.is_empty()
                                        && DomainUtils::same_registrable_domain(&d, &from_domain_ml)
                                })
                        })
                        .unwrap_or(false)
                        && self_signed_credible
                };
            // Not independently trusted: a small discount at most. When the sender is also not
            // credible (fresh domain AND content links pointing elsewhere), the List-* headers
            // are almost certainly self-added camouflage, so the discount is minimal.
            let bonus = if independently_trusted {
                200
            } else if self_signed_credible {
                75
            } else {
                25
            };
            log::warn!(
                "MAILING LIST DETECTED: Applying -{} score (independently_trusted={}) for email from: {}",
                bonus,
                independently_trusted,
                context_with_attachments
                    .from_header
                    .as_deref()
                    .unwrap_or("unknown")
            );
            total_score -= bonus; // Negative score to override false positives
            scoring_rules.push(format!(
                "Mailing List Detection: Legitimate mailing list (-{})",
                bonus
            ));
        } else {
            log::info!(
                "No mailing list detected for email from: {}",
                context_with_attachments
                    .from_header
                    .as_deref()
                    .unwrap_or("unknown")
            );
        }

        // Positive signal (not just a mailing-list suppressor): the body's
        // call-to-action links point to a domain unrelated to the sender and at
        // least one lands on throwaway-looking infrastructure. This is a strong,
        // language-agnostic phishing indicator — e.g. a "your request was
        // processed, click to review" notice whose link goes to a random-hex
        // host on an unrelated domain.
        if has_unrelated_cta_link {
            total_score += 60;
            scoring_rules.push(
                "Link Analysis: Call-to-action link on unrelated throwaway domain (+60)"
                    .to_string(),
            );
            log::info!(
                "Unrelated CTA link domain detected (+60) for email from: {}",
                context_with_attachments
                    .from_header
                    .as_deref()
                    .unwrap_or("unknown")
            );
        }

        let (mut anomaly_score, mut anomaly_findings) =
            self.delivery_anomaly_score(&context_with_attachments);
        if let Some((domain, ip)) = &own_domain_spoof {
            anomaly_score += 150;
            anomaly_findings.push(format!(
                "sender in our own domain {domain} sent from outside host {ip}"
            ));
        }
        if anomaly_score > 0 {
            total_score += anomaly_score;
            scoring_rules.push(format!(
                "Delivery Anomaly: {} (+{})",
                anomaly_findings.join("; "),
                anomaly_score
            ));
        }

        let (credential_score, credential_reason) =
            self.credential_phishing_score(&context_with_attachments);
        if credential_score > 0 {
            total_score += credential_score;
            scoring_rules.push(format!(
                "Credential Phishing: {} (+{})",
                credential_reason, credential_score
            ));
        }

        // Check for domain-content semantic mismatch
        let mismatch_score = self.get_domain_content_mismatch_score(&context_with_attachments);
        if mismatch_score > 0 {
            total_score += mismatch_score;
            scoring_rules.push(format!(
                "Domain-Content Mismatch: Semantic mismatch detected (+{})",
                mismatch_score
            ));
        }

        // Check for domain impersonation (critical security threat)
        let domain_impersonation_score =
            self.get_domain_impersonation_score(&context_with_attachments);
        if domain_impersonation_score > 0 {
            total_score += domain_impersonation_score;
            scoring_rules.push(format!(
                "CRITICAL SECURITY THREAT: Domain Impersonation Attack (+{})",
                domain_impersonation_score
            ));
        }

        // Check for brand impersonation
        let brand_impersonation_score =
            self.get_brand_impersonation_score(&context_with_attachments);
        if brand_impersonation_score > 0 {
            total_score += brand_impersonation_score;
            scoring_rules.push(format!(
                "Brand Impersonation: Major brand claimed by unrelated domain (+{})",
                brand_impersonation_score
            ));
        }

        // Check for insurance spam
        let insurance_spam_score = self.get_insurance_spam_score(&context_with_attachments);
        if insurance_spam_score > 0 {
            total_score += insurance_spam_score;
            scoring_rules.push(format!(
                "Insurance Spam: Insurance offers and quotes detected (+{})",
                insurance_spam_score
            ));
        }

        // Check for solar/energy spam
        let solar_spam_score = self.get_solar_energy_spam_score(&context_with_attachments);
        if solar_spam_score > 0 {
            total_score += solar_spam_score;
            scoring_rules.push(format!(
                "Solar/Energy Spam: Energy offers and solar sales detected (+{})",
                solar_spam_score
            ));
        }

        // Check for suspicious domain patterns
        let suspicious_domain_score = self.get_suspicious_domain_score(&context_with_attachments);
        if suspicious_domain_score > 0 {
            total_score += suspicious_domain_score;
            scoring_rules.push(format!(
                "Suspicious Domain: Domain pattern indicates spam operation (+{})",
                suspicious_domain_score
            ));
        }

        // Check for gibberish sender domain (random-looking domains used by spammers)
        let gibberish_domain_score = self.get_gibberish_domain_score(&context_with_attachments);
        if gibberish_domain_score > 0 {
            total_score += gibberish_domain_score;
            scoring_rules.push(format!(
                "Gibberish Domain: Random-looking sender domain (+{})",
                gibberish_domain_score
            ));
        }

        // Check for gibberish username from consumer email providers
        let gibberish_username_score = self.get_gibberish_username_score(&context_with_attachments);
        if gibberish_username_score > 0 {
            total_score += gibberish_username_score;
            scoring_rules.push(format!(
                "Gibberish Username: Random username from consumer email (+{})",
                gibberish_username_score
            ));
        }

        // Add media/OCR spam score from image analysis
        if context_with_attachments.media_spam_score > 0 {
            let mut image_score = context_with_attachments.media_spam_score;
            // Boost image spam score when sender domain is suspicious (no DMARC)
            let has_dmarc = context_with_attachments
                .headers
                .get("authentication-results")
                .map(|a| a.contains("dmarc=pass"))
                .unwrap_or(false);
            if !has_dmarc {
                image_score += 25; // Extra penalty for image spam from unauthenticated sender
            }
            total_score += image_score;
            scoring_rules.push(format!(
                "Image Spam: OCR detected spam content in image (+{})",
                image_score
            ));
        }

        // Check for Google Calendar invites (skip mass-recipient penalty)
        let is_google_calendar = context_with_attachments.headers.iter().any(|(k, v)| {
            let kl = k.to_lowercase();
            (kl == "sender"
                && v.to_lowercase()
                    .contains("calendar-notification@google.com"))
                || (kl == "message-id" && v.contains("calendar-") && v.contains("@google.com"))
        }) || {
            // Fallback: "Invitation:" subject + DKIM from google.com
            let inv_subj = context_with_attachments
                .subject
                .as_deref()
                .is_some_and(|s| s.starts_with("Invitation"));
            let google_dkim = context_with_attachments.headers.iter().any(|(k, v)| {
                k.to_lowercase().contains("authentication-results")
                    && v.contains("dkim=pass")
                    && v.contains("google.com")
            });
            inv_subj && google_dkim
        };

        // Check for mass-recipient To: header (10+ addresses = spam indicator)
        if !is_google_calendar {
            if let Some(to_header) = context_with_attachments.headers.get("to") {
                let addr_count = to_header.matches('@').count();
                if addr_count >= 10 {
                    let mass_score = 50;
                    total_score += mass_score;
                    scoring_rules.push(format!(
                        "Mass Recipient: {} addresses in To: header (+{})",
                        addr_count, mass_score
                    ));
                }
            }
        }

        // Calendar adjustment moved to after all scoring

        // Check for income/money-making scam content
        {
            let content = format!(
                "{} {}",
                context_with_attachments.subject.as_deref().unwrap_or(""),
                context_with_attachments.body.as_deref().unwrap_or("")
            )
            .to_lowercase();
            let income_patterns = [
                "income system",
                "generate extra income",
                "make money online",
                "earn money from home",
                "passive income",
                "income opportunity",
                "cash system",
                "profit system",
                "money-making",
                "extra income online",
            ];
            let urgency_patterns = [
                "no experience required",
                "no prior experience",
                "spots may be limited",
                "limited spots",
                "act now",
                "don't miss",
                "quietly trending",
                "quietly gaining",
            ];
            let has_income = income_patterns.iter().any(|p| content.contains(p));
            let has_urgency = urgency_patterns.iter().any(|p| content.contains(p));
            if has_income && has_urgency {
                total_score += 60;
                scoring_rules.push(
                    "Income Scam: Money-making scheme with urgency tactics (+60)".to_string(),
                );
            } else if has_income {
                total_score += 30;
                scoring_rules.push("Income Scam: Money-making scheme detected (+30)".to_string());
            }
        }

        // Check for product sales spam
        let product_spam_score = self.get_product_sales_spam_score(&context_with_attachments);
        if product_spam_score > 0 {
            total_score += product_spam_score;
            scoring_rules.push(format!(
                "Product Sales Spam: Suspicious product sales detected (+{})",
                product_spam_score
            ));
        }

        // Check for personal domain business claims
        let personal_domain_score = self.get_personal_domain_score(&context_with_attachments);
        if personal_domain_score > 0 {
            total_score += personal_domain_score;
            scoring_rules.push(format!(
                "Personal Domain Suspicion: Personal domain making business claims (+{})",
                personal_domain_score
            ));
        }

        // Check for fake order confirmations from consumer email
        {
            let sender = context_with_attachments
                .from_header
                .as_deref()
                .unwrap_or("")
                .to_lowercase();
            let subject = context_with_attachments
                .subject
                .as_deref()
                .unwrap_or("")
                .to_lowercase();
            let consumer_domains = [
                "gmail.com",
                "hotmail.com",
                "outlook.com",
                "yahoo.com",
                "live.com",
                "aol.com",
            ];
            let is_consumer = consumer_domains.iter().any(|d| sender.contains(d));
            let is_order = subject.contains("order confirmation")
                || subject.contains("order #")
                || subject.contains("invoice #")
                || subject.contains("payment confirmation");
            if is_consumer && is_order {
                total_score += 55;
                scoring_rules
                    .push("Fake Order: Order confirmation from consumer email (+55)".to_string());
            }
        }

        // 2FA/MFA verification code detection — suppress false positives on legitimate auth emails
        {
            let subject = context_with_attachments
                .subject
                .as_deref()
                .unwrap_or("")
                .to_lowercase();
            let is_verification = subject.contains("verification code")
                || subject.contains("security code")
                || subject.contains("one-time code")
                || subject.contains("sign-in code")
                || subject.contains("login code")
                || subject.contains("2fa")
                || subject.contains("mfa")
                || subject.contains("otp")
                || (subject.contains("verify") && subject.contains("account"))
                || (subject.contains("confirm") && subject.contains("login"));
            let has_dkim = context_with_attachments
                .headers
                .get("authentication-results")
                .map(|v| v.contains("dkim=pass"))
                .unwrap_or(false);
            if is_verification && has_dkim {
                total_score -= 80;
                scoring_rules.push(
                    "2FA/MFA Detection: Verification code from authenticated sender (-80)"
                        .to_string(),
                );
            }
        }

        // Apply business context adjustments to reduce false positives
        let business_adjustment = self.get_business_context_adjustment(&context_with_attachments);
        if business_adjustment != 0 {
            total_score += business_adjustment;
            scoring_rules.push(format!(
                "Business Context Adjustment: Legitimate business patterns ({})",
                if business_adjustment > 0 {
                    format!("+{}", business_adjustment)
                } else {
                    business_adjustment.to_string()
                }
            ));
        }

        // Encoding evasion analysis (DKIM verification was populated at the start of evaluate)
        let evasion_score = self.get_evasion_score(&context_with_attachments);
        if evasion_score > 0 {
            total_score += evasion_score;
            scoring_rules.push(format!(
                "Encoding Evasion Analysis: Evasion techniques detected (+{})",
                evasion_score
            ));
            log::info!("Encoding evasion detected - score: +{}", evasion_score);
        }

        // Advanced feature-based analysis
        let feature_analysis = self.feature_analysis(&context_with_attachments);
        total_score += feature_analysis.total_score;
        for feature_score in &feature_analysis.scores {
            if feature_score.score != 0 {
                scoring_rules.push(format!(
                    "Feature Analysis: {} (+{}, confidence: {:.1}%)",
                    feature_score.feature_name,
                    feature_score.score,
                    feature_score.confidence * 100.0
                ));

                // Add evidence as additional headers for debugging
                for evidence in &feature_score.evidence {
                    // Generate hash for feature evidence (similar to module hash)
                    let mut hasher = std::collections::hash_map::DefaultHasher::new();
                    use std::hash::{Hash, Hasher};
                    format!("{}:{}", feature_score.feature_name, evidence).hash(&mut hasher);
                    let evidence_hash = format!("{:x}", hasher.finish())
                        .chars()
                        .take(8)
                        .collect::<String>();

                    headers_to_add.push((
                        "X-FOFF-Feature-Evidence".to_string(),
                        format!(
                            "{}: {} ({}) [{}]",
                            feature_score.feature_name,
                            evidence,
                            get_hostname(),
                            evidence_hash
                        ),
                    ));
                }
            }
        }
        log::info!(
            "Feature analysis completed - total feature score: {}",
            feature_analysis.total_score
        );

        // Skip most spam analysis for legitimate order confirmations from established businesses
        if self.is_legitimate_order_confirmation(&context_with_attachments) {
            log::info!("Legitimate order confirmation detected - applying minimal scoring");

            // Apply strong negative score for legitimate order confirmations
            total_score -= 100;
            scoring_rules.push(
                "Order Confirmation: Legitimate business order confirmation (-100)".to_string(),
            );

            log::info!(
                "Order confirmation scoring complete - total: {}, rules: {:?}",
                total_score,
                scoring_rules
            );

            // Get thresholds from TOML config or use defaults
            let reject_threshold = self
                .toml_config
                .as_ref()
                .and_then(|c| c.heuristics.as_ref())
                .map(|h| h.reject_threshold)
                .unwrap_or(350);
            let spam_threshold = self
                .toml_config
                .as_ref()
                .and_then(|c| c.heuristics.as_ref())
                .map(|h| h.spam_threshold)
                .unwrap_or(50);

            // Determine final action based on adjusted score
            let final_action = if total_score >= reject_threshold {
                self.heuristic_reject.clone()
            } else if total_score >= spam_threshold {
                self.heuristic_spam.clone()
            } else {
                Action::Accept
            };

            return (final_action, scoring_rules, headers_to_add);
        }

        // Advanced invoice fraud analysis
        let invoice_analysis = self.analyze_invoice_fraud(&context_with_attachments);
        if invoice_analysis.is_fake_invoice {
            let invoice_score = (invoice_analysis.confidence_score * 100.0) as i32;
            total_score += invoice_score;
            scoring_rules.push(format!(
                "Invoice Fraud Analysis: Fake invoice detected (confidence: {:.1}%, +{})",
                invoice_analysis.confidence_score * 100.0,
                invoice_score
            ));
            log::warn!(
                "Fake invoice detected - confidence: {:.1}%, patterns: {:?}",
                invoice_analysis.confidence_score * 100.0,
                invoice_analysis.detected_patterns
            );
        }

        // Check for user-forwarded emails and skip YAML rules if detected
        if context
            .forwarding_info
            .as_ref()
            .map(|f| f.forwarding_type == ForwardingType::UserInitiated)
            .unwrap_or(false)
        {
            log::info!(
                "User-forwarded email detected - skipping all YAML rules for trusted forwarding"
            );

            // Get thresholds from TOML config or use defaults
            let reject_threshold = self
                .toml_config
                .as_ref()
                .and_then(|c| c.heuristics.as_ref())
                .map(|h| h.reject_threshold)
                .unwrap_or(350);
            let spam_threshold = self
                .toml_config
                .as_ref()
                .and_then(|c| c.heuristics.as_ref())
                .map(|h| h.spam_threshold)
                .unwrap_or(50);

            // Still run feature analysis but skip threat detection rules
            let feature_results = self.feature_analysis(&context_with_attachments);
            let feature_score: i32 = feature_results.scores.iter().map(|s| s.score).sum();

            log::info!(
                "Feature analysis score for forwarded email: {}",
                feature_score
            );

            // Apply user forwarding trust bonus
            let forwarding_adjustment = if let Some(forwarding_info) = &context.forwarding_info {
                if let Some(forwarding_user) = &forwarding_info.forwarding_user {
                    if self.is_trusted_internal_user(forwarding_user) {
                        log::info!("Trusted internal user forwarding bonus: -100");
                        -100
                    } else {
                        log::info!("General user forwarding bonus: -75");
                        -75
                    }
                } else {
                    -75
                }
            } else {
                -75
            };

            let final_score = feature_score + forwarding_adjustment;
            log::info!(
                "Final score for user-forwarded email: {} (features: {}, forwarding: {})",
                final_score,
                feature_score,
                forwarding_adjustment
            );

            // Determine action based on final score
            let final_action = if final_score >= reject_threshold {
                Action::Reject {
                    message: format!("Forwarded email rejected (score: {})", final_score),
                }
            } else if final_score >= spam_threshold {
                self.heuristic_spam.clone()
            } else {
                Action::Accept
            };

            let headers_to_add = vec![
                (
                    "X-FOFF-Score".to_string(),
                    format!(
                        "{} - foff-milter v{} ({})",
                        final_score,
                        env!("CARGO_PKG_VERSION"),
                        get_hostname()
                    ),
                ),
                ("X-FOFF-User-Forwarded".to_string(), "YES".to_string()),
            ];

            return (
                final_action,
                vec!["User forwarding detected - YAML rules skipped".to_string()],
                headers_to_add,
            );
        }

        // Process modules first if modular system is enabled
        if !self.modules.is_empty() {
            log::info!("Processing {} modules", self.modules.len());

            // Check if sender has verified DMARC-passing authentication
            // DMARC pass means: the domain has a published policy, AND the email
            // complies with it (DKIM/SPF aligned with From domain). This proves
            // the domain owner authorized this email. Spammers on throwaway domains
            // won't have DMARC policies. This is the gold standard for sender verification.
            // Exception: consumer email providers (gmail, hotmail, etc.) - anyone can
            // create an account, so DMARC pass doesn't imply organizational trust.
            let is_authenticated_sender = {
                let auth_results = context_with_attachments
                    .headers
                    .iter()
                    .filter(|(k, _)| k.to_lowercase() == "authentication-results")
                    .map(|(_, v)| v.to_lowercase())
                    .collect::<Vec<_>>()
                    .join(" ");
                let dmarc_pass = auth_results.contains("dmarc=pass");
                // Only trust strong DMARC policies (reject/quarantine), not p=NONE
                let has_strong_dmarc = dmarc_pass
                    && (auth_results.contains("p=reject") || auth_results.contains("p=quarantine"));
                let from_domain = context_with_attachments
                    .from_header
                    .as_deref()
                    .and_then(|f| f.split('@').nth(1))
                    .unwrap_or("")
                    .trim_end_matches('>')
                    .to_lowercase();
                let from_user = context_with_attachments
                    .from_header
                    .as_deref()
                    .and_then(|f| {
                        let email = if let Some(start) = f.find('<') {
                            &f[start + 1..]
                        } else {
                            f
                        };
                        email.split('@').next()
                    })
                    .unwrap_or("");
                // Gibberish usernames (many mixed-case transitions) indicate spam
                let case_transitions = from_user
                    .as_bytes()
                    .windows(2)
                    .filter(|w| {
                        (w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
                            || (w[0].is_ascii_uppercase() && w[1].is_ascii_lowercase())
                    })
                    .count();
                let has_structure =
                    from_user.contains('-') || from_user.contains('_') || from_user.contains('.');
                let is_gibberish_user =
                    (from_user.len() > 30 && !has_structure) || case_transitions > 5;
                let is_consumer_email = self.domain_registry.is_consumer_email(&from_domain);
                dmarc_pass && has_strong_dmarc && !is_consumer_email && !is_gibberish_user
            };

            // Also trust DKIM-aligned senders via recognized ESPs
            // ESPs enforce anti-spam policies, so DKIM aligned + ESP = legitimate
            // But only if feature analysis doesn't already flag it as suspicious
            let is_esp_authenticated = if !is_authenticated_sender {
                use crate::features::FeatureTag;
                let all_tags: Vec<&FeatureTag> = feature_analysis
                    .scores
                    .iter()
                    .flat_map(|s| s.tags.iter())
                    .collect();

                let dkim_aligned = all_tags.contains(&&FeatureTag::DkimAligned)
                    || all_tags.contains(&&FeatureTag::DkimMisalignedLegitimateEsp)
                    || (all_tags.contains(&&FeatureTag::DkimPassed)
                        && all_tags
                            .iter()
                            .any(|t| matches!(t, FeatureTag::TrustedEsp(_))));
                let has_esp = all_tags
                    .iter()
                    .any(|t| matches!(t, FeatureTag::TrustedEsp(_)))
                    || all_tags.contains(&&FeatureTag::LegitimateFinancial);
                let no_brand_impersonation = !all_tags
                    .iter()
                    .any(|t| matches!(t, FeatureTag::BrandImpersonation(_)));
                dkim_aligned && has_esp && no_brand_impersonation
            } else {
                false
            };

            // An established domain (years old) signing its own mail sends real bills and
            // receipts, and many receiving MTAs don't record DMARC at all. Only the rules
            // keyed purely on ordinary billing wording are skipped for it: spammers do
            // use aged domains, so everything else still applies.
            let is_established_sender = !is_authenticated_sender
                && !is_esp_authenticated
                && (crate::features::is_authenticated_established_sender(
                    &context_with_attachments,
                ) || crate::features::is_aged_aligned_sender(&context_with_attachments))
                && !feature_analysis.scores.iter().any(|s| {
                    s.tags
                        .iter()
                        .any(|t| matches!(t, crate::features::FeatureTag::BrandImpersonation(_)))
                });

            let suppress_rules = is_authenticated_sender || is_esp_authenticated;
            if suppress_rules {
                log::info!(
                    "Verified sender detected (dmarc={}, esp={}) - phishing/content rules will be suppressed",
                    is_authenticated_sender, is_esp_authenticated
                );
            } else if is_established_sender {
                log::info!(
                    "Established authenticated sender - billing-wording rules will be suppressed"
                );
            }

            // Process whitelist modules first to ensure they're always checked
            for module in &self.modules {
                if module.name.to_lowercase().contains("whitelist") {
                    log::info!("Processing whitelist module: {}", module.name);

                    for (rule_index, rule) in module.rules.iter().enumerate() {
                        // Skip disabled rules
                        if !rule.enabled {
                            log::debug!(
                                "Module '{}' Rule {} '{}' is disabled, skipping",
                                module.name,
                                rule_index + 1,
                                rule.name
                            );
                            continue;
                        }

                        // Skip certain rules for legitimate businesses
                        if is_legitimate_business
                            && self.should_exempt_rule_for_business(&module.name, &rule.name)
                        {
                            log::info!(
                                "Module '{}' Rule '{}' skipped for legitimate business",
                                module.name,
                                rule.name
                            );
                            continue;
                        }

                        let matches = self
                            .evaluate_criteria(&rule.criteria, &context_with_attachments)
                            .await;
                        log::info!(
                            "Module '{}' Rule {} '{}' evaluation result: {}",
                            module.name,
                            rule_index + 1,
                            rule.name,
                            matches
                        );

                        if matches {
                            matched_rules.push(format!("{}: {}", module.name, rule.name));

                            // Accumulate score if present
                            if let Some(mut score) = rule.score {
                                // Apply legitimate business discount
                                if is_legitimate_business {
                                    score = (score as f32 * 0.3) as i32; // 70% reduction
                                }

                                total_score += score;
                                let score_display = if is_legitimate_business {
                                    format!(
                                        "{}: {} (+{}, business discount)",
                                        module.name, rule.name, score
                                    )
                                } else {
                                    format!("{}: {} (+{})", module.name, rule.name, score)
                                };
                                scoring_rules.push(score_display);
                                log::info!(
                                    "Module '{}' Rule '{}' matched, score: +{}, total: {}{}",
                                    module.name,
                                    rule.name,
                                    score,
                                    total_score,
                                    if is_legitimate_business {
                                        " (business discount applied)"
                                    } else {
                                        ""
                                    }
                                );
                            }

                            // Add rule-specific header (consolidated format)
                            headers_to_add.push((
                                "X-FOFF-Rule-Matched".to_string(),
                                format!(
                                    "{}: {} ({}) [{}]",
                                    module.name,
                                    rule.name,
                                    get_hostname(),
                                    module.hash
                                ),
                            ));
                        }
                    }
                }
            }

            // Process all other modules
            for module in &self.modules {
                if !module.name.to_lowercase().contains("whitelist") {
                    log::info!("Processing module: {}", module.name);

                    for (rule_index, rule) in module.rules.iter().enumerate() {
                        // Skip disabled rules
                        if !rule.enabled {
                            log::debug!(
                                "Module '{}' Rule {} '{}' is disabled, skipping",
                                module.name,
                                rule_index + 1,
                                rule.name
                            );
                            continue;
                        }

                        // Skip certain rules for legitimate businesses
                        if is_legitimate_business
                            && self.should_exempt_rule_for_business(&module.name, &rule.name)
                        {
                            log::info!(
                                "Module '{}' Rule '{}' skipped for legitimate business",
                                module.name,
                                rule.name
                            );
                            continue;
                        }

                        // Skip positive-scoring phishing/content rules for verified senders,
                        // and billing-wording rules for established senders
                        if rule.score.unwrap_or(0) > 0
                            && ((suppress_rules
                                && (module.name.contains("Phishing")
                                    || module.name.contains("Content Threats")
                                    || module.name.contains("Brand Protection")))
                                || (is_established_sender
                                    && BILLING_WORDING_RULES.contains(&rule.name.as_str())))
                        {
                            log::info!(
                                "Module '{}' Rule '{}' skipped for verified sender",
                                module.name,
                                rule.name
                            );
                            continue;
                        }

                        // Do not grant large trust bonuses to mail that carries
                        // high-confidence spam-content signals (insurance/solar investment
                        // pitches, or health-supplement VSL/affiliate marketing). Legitimate
                        // ESPs and DKIM are abused to launder this graymail; the "known
                        // legitimate mailing service" (-80) and "Perfect Authentication"
                        // (-30) bonuses otherwise cancel the content score and let it
                        // through. Generalizes across ESP-infrastructure and
                        // perfect-authentication trust rules.
                        let has_health_vsl_content = ca_result.evidence.iter().any(|e| {
                            e.contains("Health-supplement VSL/affiliate marketing")
                                || e.contains("Financial-promotion VSL")
                        });
                        // A domain registered within the last year signing its own mail
                        // proves nothing: that's the throwaway-domain phishing setup.
                        let young_sender_domain = context_with_attachments
                            .sender_domain_age_days
                            .is_some_and(|age| age < crate::features::YOUNG_DOMAIN_MAX_AGE_DAYS);
                        if rule.score.unwrap_or(0) < 0
                            && (module.name.contains("ESP Infrastructure")
                                || rule.name.contains("Perfect Authentication"))
                            && (insurance_spam_score > 0
                                || solar_spam_score > 0
                                || has_health_vsl_content
                                || young_sender_domain
                                || anomaly_score > 0)
                        {
                            log::info!(
                                "Module '{}' Rule '{}' trust bonus withheld: spam content, young domain or delivery anomaly (insurance={}, solar={}, health_vsl={}, young_domain={}, anomaly={})",
                                module.name,
                                rule.name,
                                insurance_spam_score,
                                solar_spam_score,
                                has_health_vsl_content,
                                young_sender_domain,
                                anomaly_score
                            );
                            continue;
                        }

                        let matches = self
                            .evaluate_criteria(&rule.criteria, &context_with_attachments)
                            .await;
                        log::info!(
                            "Module '{}' Rule {} '{}' evaluation result: {}",
                            module.name,
                            rule_index + 1,
                            rule.name,
                            matches
                        );

                        if matches {
                            matched_rules.push(format!("{}: {}", module.name, rule.name));

                            // Accumulate score if present
                            if let Some(mut score) = rule.score {
                                // Apply legitimate business discount
                                if is_legitimate_business {
                                    score = (score as f32 * 0.3) as i32; // 70% reduction
                                }

                                total_score += score;
                                let score_display = if is_legitimate_business {
                                    format!(
                                        "{}: {} (+{}, business discount)",
                                        module.name, rule.name, score
                                    )
                                } else {
                                    format!("{}: {} (+{})", module.name, rule.name, score)
                                };
                                scoring_rules.push(score_display);
                                log::info!(
                                    "Module '{}' Rule '{}' matched, score: +{}, total: {}{}",
                                    module.name,
                                    rule.name,
                                    score,
                                    total_score,
                                    if is_legitimate_business {
                                        " (business discount applied)"
                                    } else {
                                        ""
                                    }
                                );
                            } else {
                                // In the new architecture, individual module actions are ignored
                                // All decision-making is handled by the heuristic system based on scores
                                log::info!(
                                "Module '{}' Rule '{}' matched, individual action ignored (heuristic system handles decisions)",
                                module.name,
                                rule.name
                            );
                            }

                            // Add rule-specific header (consolidated format)
                            headers_to_add.push((
                                "X-FOFF-Rule-Matched".to_string(),
                                format!(
                                    "{}: {} ({}) [{}]",
                                    module.name,
                                    rule.name,
                                    get_hostname(),
                                    module.hash
                                ),
                            ));
                        }
                    }
                }
            }

            // Apply heuristic scoring if we have scoring rules
            if !scoring_rules.is_empty() {
                // Apply dynamic trust adjustment
                total_score += trust_adjustment;
                if trust_adjustment != 0 {
                    scoring_rules.push(format!(
                        "Dynamic Trust Analysis: Trust adjustment ({:+})",
                        trust_adjustment
                    ));
                }

                // Business context adjustment already applied above - skip duplicate

                // Apply seasonal behavioral adjustment
                total_score += seasonal_adjustment;
                if seasonal_adjustment != 0 {
                    scoring_rules.push(format!(
                        "Seasonal Behavioral Analysis: Seasonal adjustment ({:+})",
                        seasonal_adjustment
                    ));
                }

                // Apply user forwarding adjustment
                total_score += user_forwarding_adjustment;
                if user_forwarding_adjustment != 0 {
                    scoring_rules.push(format!(
                        "User Forwarding Analysis: Forwarding adjustment ({:+})",
                        user_forwarding_adjustment
                    ));
                }

                // Reduce score for Google Calendar invites
                if is_google_calendar && total_score > 0 {
                    let reduction = (total_score / 2).min(50);
                    total_score -= reduction;
                    if reduction > 0 {
                        scoring_rules.push(format!(
                            "Google Calendar: Calendar invite adjustment (-{})",
                            reduction
                        ));
                    }
                }

                log::info!(
                    "Heuristic evaluation: total_score={}, rules: [{}]",
                    total_score,
                    scoring_rules.join(", ")
                );

                // Add score header
                headers_to_add.push((
                    "X-FOFF-Score".to_string(),
                    format!(
                        "{} - foff-milter v{} ({})",
                        total_score,
                        self.config.version,
                        get_hostname()
                    ),
                ));

                // Add trust analysis header for debugging
                if trust_score.total_trust != 0 {
                    headers_to_add.push((
                        "X-FOFF-Trust-Analysis".to_string(),
                        format!(
                            "auth={}, infra={}, behavior={}, content={}, total={}, adj={}",
                            trust_score.authentication_score,
                            trust_score.infrastructure_score,
                            trust_score.behavioral_score,
                            trust_score.content_score,
                            trust_score.total_trust,
                            trust_adjustment
                        ),
                    ));
                }

                // Add business context analysis header for debugging
                if business_score.total_business_score != 0 {
                    headers_to_add.push((
                        "X-FOFF-Business-Analysis".to_string(),
                        format!(
                            "comm={}, legit={}, industry={}, compliance={}, total={}, adj={}",
                            business_score.professional_communication,
                            business_score.business_legitimacy,
                            business_score.industry_recognition,
                            business_score.compliance_indicators,
                            business_score.total_business_score,
                            business_adjustment
                        ),
                    ));
                }

                // Add seasonal behavioral analysis header for debugging
                if seasonal_score.total_seasonal_score != 0 {
                    headers_to_add.push((
                        "X-FOFF-Seasonal-Analysis".to_string(),
                        format!(
                            "seasonal={}, consistency={}, patterns={}, timing={}, total={}, adj={}",
                            seasonal_score.seasonal_context,
                            seasonal_score.behavioral_consistency,
                            seasonal_score.sending_patterns,
                            seasonal_score.content_timing,
                            seasonal_score.total_seasonal_score,
                            seasonal_adjustment
                        ),
                    ));
                }

                // Reverse mailing list bonus if brand impersonation was detected by YAML rules
                if matched_rules
                    .iter()
                    .any(|r| r.contains("Known brand from suspicious domain"))
                    && scoring_rules
                        .iter()
                        .any(|r| r.contains("Legitimate mailing list"))
                {
                    total_score += 200;
                    scoring_rules.push(
                        "Mailing List Override: Brand impersonation detected (+200)".to_string(),
                    );
                    log::info!("Mailing list bonus reversed due to brand impersonation");
                }

                // Determine action based on thresholds
                let reject_threshold = self
                    .toml_config
                    .as_ref()
                    .and_then(|c| c.heuristics.as_ref())
                    .map(|h| h.reject_threshold)
                    .unwrap_or(350);
                let spam_threshold = self
                    .toml_config
                    .as_ref()
                    .and_then(|c| c.heuristics.as_ref())
                    .map(|h| h.spam_threshold)
                    .unwrap_or(50);

                if total_score >= reject_threshold {
                    final_action = &self.heuristic_reject;
                    log::info!(
                        "Heuristic result: REJECT (score {} >= {})",
                        total_score,
                        reject_threshold
                    );
                } else if total_score >= spam_threshold {
                    final_action = &self.heuristic_spam;
                    log::info!(
                        "Heuristic result: TAG AS SPAM (score {} >= {})",
                        total_score,
                        spam_threshold
                    );
                } else {
                    log::info!(
                        "Heuristic result: ACCEPT (score {} < {})",
                        total_score,
                        spam_threshold
                    );
                }
            }

            // If modules processed, return early
            if !matched_rules.is_empty() {
                log::info!(
                    "Matched {} module rules: [{}], final action: {:?}",
                    matched_rules.len(),
                    matched_rules.join(", "),
                    final_action
                );
                // Convert REJECT to TAG if setting is enabled
                let (converted_action, mut conversion_headers) =
                    if let Some(ref toml_config) = self.toml_config {
                        if toml_config.system.as_ref().is_none_or(|s| s.reject_to_tag) {
                            if let Action::Reject { message } = final_action {
                                let headers = vec![
                                    (
                                        "X-FOFF-Reject-Converted".to_string(),
                                        format!("WOULD-REJECT: {}", message),
                                    ),
                                    ("X-Spam-Flag".to_string(), "YES".to_string()),
                                ];
                                (self.heuristic_spam.clone(), headers)
                            } else {
                                (final_action.clone(), vec![])
                            }
                        } else {
                            (final_action.clone(), vec![])
                        }
                    } else {
                        (final_action.clone(), vec![])
                    };
                headers_to_add.append(&mut conversion_headers);
                return (converted_action, matched_rules, headers_to_add);
            }
        }

        // Process heuristic rules if no modules or no module matches
        for (rule_index, rule) in self.config.rules.iter().enumerate() {
            // Skip disabled rules
            if !rule.enabled {
                log::debug!(
                    "Rule {} '{}' is disabled, skipping",
                    rule_index + 1,
                    rule.name
                );
                continue;
            }

            let matches = self.evaluate_criteria(&rule.criteria, &context).await;
            log::info!(
                "Rule {} '{}' evaluation result: {}",
                rule_index + 1,
                rule.name,
                matches
            );

            // Add explicit debugging to catch the bug
            if matches {
                log::info!("Rule {} '{}' matched", rule_index + 1, rule.name);
                matched_rules.push(rule.name.clone());

                // In the new architecture, individual actions are ignored
                // All decision-making is handled by the heuristic system
                if let Some(action) = &rule.action {
                    log::info!(
                        "Rule {} '{}' has action {:?}, but individual actions are ignored in favor of heuristic system",
                        rule_index + 1,
                        rule.name,
                        action
                    );
                } else {
                    log::info!(
                        "Rule {} '{}' is score-only (no individual action)",
                        rule_index + 1,
                        rule.name
                    );
                }
            }
        }

        if matched_rules.is_empty() {
            log::debug!(
                "No rules matched, using default action: {:?}",
                self.config.default_action
            );
            // Add analysis header when no rules match
            headers_to_add.push((
                "X-FOFF-Score".to_string(),
                format!(
                    "{} - analyzed by foff-milter v{} on {}",
                    total_score,
                    self.config.version,
                    get_hostname()
                ),
            ));
        } else {
            log::info!(
                "Matched {} rules: {:?}, final action: {:?}",
                matched_rules.len(),
                matched_rules,
                final_action
            );
            // Add analysis header when rules match (if not already added by whitelist)
            if !headers_to_add
                .iter()
                .any(|(name, _)| name == "X-FOFF-Score" || name == "X-FOFF-Whitelist")
            {
                headers_to_add.push((
                    "X-FOFF-Score".to_string(),
                    format!(
                        "{} - foff-milter v{} ({}) - matched: {}",
                        total_score,
                        self.config.version,
                        get_hostname(),
                        matched_rules.join(", ")
                    ),
                ));
            }
        }

        // Apply selective reject based on hop detection and configuration
        let (final_action, headers_to_add) = if let Some(ref toml_config) = self.toml_config {
            // Check if reject_to_tag is enabled OR if this is not the first hop OR if user forwarding
            let should_convert_reject = toml_config.system.as_ref().is_none_or(|s| s.reject_to_tag)
                || !context_with_attachments.is_first_hop
                || context_with_attachments
                    .forwarding_info
                    .as_ref()
                    .map(|f| f.forwarding_type == ForwardingType::UserInitiated)
                    .unwrap_or(false);

            if should_convert_reject {
                if let Action::Reject { message } = final_action {
                    // Add both the conversion header and the standard spam flag
                    let mut headers = headers_to_add;
                    let reason = if context_with_attachments
                        .forwarding_info
                        .as_ref()
                        .map(|f| f.forwarding_type == ForwardingType::UserInitiated)
                        .unwrap_or(false)
                    {
                        "USER-FORWARDED-REJECT-TO-TAG"
                    } else if !context_with_attachments.is_first_hop {
                        "FORWARDED-EMAIL-REJECT-TO-TAG"
                    } else {
                        "WOULD-REJECT"
                    };
                    headers.push((
                        "X-FOFF-Reject-Converted".to_string(),
                        format!("{}: {}", reason, message),
                    ));
                    headers.push(("X-Spam-Flag".to_string(), "YES".to_string()));
                    (self.heuristic_spam.clone(), headers)
                } else {
                    (final_action.clone(), headers_to_add)
                }
            } else {
                (final_action.clone(), headers_to_add)
            }
        } else {
            // No TOML config - apply hop-based logic including user forwarding
            if !context_with_attachments.is_first_hop
                || context_with_attachments
                    .forwarding_info
                    .as_ref()
                    .map(|f| f.forwarding_type == ForwardingType::UserInitiated)
                    .unwrap_or(false)
            {
                if let Action::Reject { message } = final_action {
                    let mut headers = headers_to_add;
                    let reason = if context_with_attachments
                        .forwarding_info
                        .as_ref()
                        .map(|f| f.forwarding_type == ForwardingType::UserInitiated)
                        .unwrap_or(false)
                    {
                        "USER-FORWARDED-REJECT-TO-TAG"
                    } else {
                        "FORWARDED-EMAIL-REJECT-TO-TAG"
                    };
                    headers.push((
                        "X-FOFF-Reject-Converted".to_string(),
                        format!("{}: {}", reason, message),
                    ));
                    headers.push(("X-Spam-Flag".to_string(), "YES".to_string()));
                    (self.heuristic_spam.clone(), headers)
                } else {
                    (final_action.clone(), headers_to_add)
                }
            } else {
                (final_action.clone(), headers_to_add)
            }
        };

        (final_action, matched_rules, headers_to_add)
    }

    /// Get all matched rules (for processing all rules)
    pub async fn evaluate_all(&self, context: &MailContext) -> (Vec<&str>, &Action) {
        let mut matched_rule_names = Vec::new();
        let final_action = &self.config.default_action;

        // Process ALL rules and collect matches
        for rule in &self.config.rules {
            // Skip disabled rules
            if !rule.enabled {
                log::debug!("Rule '{}' is disabled, skipping", rule.name);
                continue;
            }

            let matches = self.evaluate_criteria(&rule.criteria, context).await;
            log::info!("Rule '{}' evaluation result: {}", rule.name, matches);
            if matches {
                matched_rule_names.push(rule.name.as_str());

                if let Some(action) = &rule.action {
                    log::info!("Rule '{}' matched, action: {:?}", rule.name, action);
                } else {
                    log::info!("Rule '{}' matched (score-only rule)", rule.name);
                }

                // In the new architecture, individual actions are ignored
                // All decision-making is handled by the heuristic system
                log::info!(
                    "Individual rule actions ignored - heuristic system handles all decisions"
                );
            }
        }

        if matched_rule_names.is_empty() {
            log::debug!(
                "No rules matched, using default action: {:?}",
                self.config.default_action
            );
        } else {
            log::info!(
                "Matched {} rules, final action: {:?}",
                matched_rule_names.len(),
                final_action
            );
        }

        (matched_rule_names, final_action)
    }

    /// Get unsubscribe links for a mail context, with caching within the same evaluation
    fn get_unsubscribe_links(&self, context: &MailContext) -> Vec<String> {
        // Create a simple hash of the context to use as cache key
        // This prevents re-extracting links for the same email during evaluation
        let message_id = context
            .headers
            .get("message-id")
            .map(|s| s.as_str())
            .unwrap_or("no-id");
        let body_len = context.body.as_ref().map(|b| b.len()).unwrap_or(0);
        let context_key = format!("{message_id:?}{body_len:?}");

        // For now, we'll extract links each time but log when we're doing duplicate work
        let links = self.extract_unsubscribe_links(context);

        if !links.is_empty() {
            let links_len = links.len();
            log::debug!(
                "Extracted {links_len} unique unsubscribe links for email {context_key}: {links:?}"
            );
        }

        links
    }

    /// Extract unsubscribe links from email body and headers
    fn extract_unsubscribe_links(&self, context: &MailContext) -> Vec<String> {
        let mut links = Vec::new();

        // Check List-Unsubscribe header (RFC 2369) - case insensitive
        let list_unsubscribe = context
            .headers
            .get("list-unsubscribe")
            .or_else(|| self.get_header_case_insensitive(&context.headers, "List-Unsubscribe"));
        if let Some(list_unsubscribe) = list_unsubscribe {
            // Extract URLs from List-Unsubscribe header: <url1>, <url2>
            // Support both HTTP and mailto links
            let url_regex = crate::static_regex!(r"<((?:https?|mailto)://[^>]+|mailto:[^>]+)>");
            for cap in url_regex.captures_iter(list_unsubscribe) {
                if let Some(url) = cap.get(1) {
                    links.push(url.as_str().to_string());
                }
            }
        }

        // Check email body for unsubscribe links
        if let Some(body) = &context.body {
            // Look for unsubscribe links based on anchor text (more reliable than URL content)
            let anchor_text_patterns = [
                // Match <a href="URL">...unsubscribe...</a> patterns
                r#"(?i)<a[^>]*href=["'](https?://[^"']+)["'][^>]*>[^<]*unsubscribe[^<]*</a>"#,
                r#"(?i)<a[^>]*href=["'](https?://[^"']+)["'][^>]*>[^<]*opt[_\s-]*out[^<]*</a>"#,
                r#"(?i)<a[^>]*href=["'](https?://[^"']+)["'][^>]*>[^<]*remove[^<]*</a>"#,
                r#"(?i)<a[^>]*href=["'](https?://[^"']+)["'][^>]*>[^<]*stop[^<]*</a>"#,
                r#"(?i)<a[^>]*href=["'](mailto:[^"']+)["'][^>]*>[^<]*unsubscribe[^<]*</a>"#,
                r#"(?i)<a[^>]*href=["'](mailto:[^"']+)["'][^>]*>[^<]*opt[_\s-]*out[^<]*</a>"#,
                r#"(?i)<a[^>]*href=["'](mailto:[^"']+)["'][^>]*>[^<]*remove[^<]*</a>"#,
                r#"(?i)<a[^>]*href=["'](mailto:[^"']+)["'][^>]*>[^<]*stop[^<]*</a>"#,
            ];

            // Also keep some URL-based patterns for backwards compatibility
            let url_based_patterns = [
                r#"(?i)href=["'](https?://[^"']*unsubscribe[^"']*)["']"#,
                r#"(?i)href=["'](https?://[^"']*opt[_-]?out[^"']*)["']"#,
                r#"(?i)href=["'](https?://[^"']*remove[^"']*)["']"#,
                r#"(?i)href=["'](mailto:[^"']*unsubscribe[^"']*)["']"#,
                r#"(?i)href=["'](mailto:[^"']*opt[_-]?out[^"']*)["']"#,
                r#"(?i)href=["'](mailto:[^"']*remove[^"']*)["']"#,
                r#"(?i)(https?://[^\s<>"']*unsubscribe[^\s<>"']*)"#,
                r#"(?i)(https?://[^\s<>"']*opt[_-]?out[^\s<>"']*)"#,
                r#"(?i)(mailto:[^\s<>"']*unsubscribe[^\s<>"']*)"#,
                r#"(?i)(mailto:[^\s<>"']*opt[_-]?out[^\s<>"']*)"#,
            ];

            // Process anchor text patterns first (higher priority)
            for pattern in &anchor_text_patterns {
                if let Ok(regex) = crate::cached_regex(pattern) {
                    for cap in regex.captures_iter(body) {
                        if let Some(url) = cap.get(1) {
                            links.push(url.as_str().to_string());
                        }
                    }
                }
            }

            // Process URL-based patterns for backwards compatibility
            for pattern in &url_based_patterns {
                if let Ok(regex) = crate::cached_regex(pattern) {
                    for cap in regex.captures_iter(body) {
                        if let Some(url) = cap.get(1) {
                            links.push(url.as_str().to_string());
                        }
                    }
                }
            }
        }

        // Remove duplicates and return
        links.sort();
        links.dedup();
        links
    }

    /// Follow redirect chain and analyze for phishing indicators
    async fn analyze_redirect_chain(
        &self,
        url: &str,
        max_redirects: u32,
        timeout_seconds: u64,
        suspicious_patterns: &Option<Vec<String>>,
    ) -> (bool, Vec<String>) {
        let mut redirect_chain = Vec::new();
        let mut current_url = url.to_string();
        let mut redirect_count = 0;

        let client = match reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_seconds))
            .user_agent("FOFF-Milter/1.0")
            .redirect(reqwest::redirect::Policy::none()) // Handle redirects manually
            .build()
        {
            Ok(client) => client,
            Err(e) => {
                log::debug!("Failed to create HTTP client: {e}");
                return (false, redirect_chain);
            }
        };

        while redirect_count < max_redirects {
            redirect_chain.push(current_url.clone());

            // Check current URL against suspicious patterns
            if let Some(patterns) = suspicious_patterns {
                for pattern in patterns {
                    if let Some(regex) = self.compiled_patterns.get(pattern) {
                        if regex.is_match(&current_url) {
                            log::info!(
                                "Suspicious redirect pattern matched '{pattern}': {current_url}"
                            );
                            return (true, redirect_chain);
                        }
                    }
                }
            }

            // Make HEAD request to follow redirect
            match client.head(&current_url).send().await {
                Ok(response) => {
                    let status = response.status();

                    if status.is_redirection() {
                        if let Some(location) = response.headers().get("location") {
                            if let Ok(location_str) = location.to_str() {
                                // Handle relative URLs
                                current_url = if location_str.starts_with("http") {
                                    location_str.to_string()
                                } else {
                                    // Resolve relative URL
                                    if let Ok(base_url) = Url::parse(&current_url) {
                                        if let Ok(resolved) = base_url.join(location_str) {
                                            resolved.to_string()
                                        } else {
                                            break;
                                        }
                                    } else {
                                        break;
                                    }
                                };

                                redirect_count += 1;
                                log::debug!(
                                    "Following redirect {}: {} -> {}",
                                    redirect_count,
                                    redirect_chain.last().unwrap(),
                                    current_url
                                );
                            } else {
                                break;
                            }
                        } else {
                            break;
                        }
                    } else {
                        // Final destination reached
                        if current_url != url {
                            redirect_chain.push(current_url.clone());
                        }
                        break;
                    }
                }
                Err(e) => {
                    log::debug!("HTTP request failed for {current_url}: {e}");
                    break;
                }
            }
        }

        // Check if we hit the redirect limit - this alone is not suspicious
        // Only flag as suspicious if we also found suspicious patterns
        if redirect_count >= max_redirects {
            log::debug!("Redirect limit reached: {redirect_count} redirects for {url} (not inherently suspicious)");
        }

        // Check final destination for suspicious patterns
        if let Some(final_url) = redirect_chain.last() {
            if let Some(patterns) = suspicious_patterns {
                for pattern in patterns {
                    if let Some(regex) = self.compiled_patterns.get(pattern) {
                        if regex.is_match(final_url) {
                            log::info!(
                                "Final destination matches suspicious pattern '{pattern}': {final_url}"
                            );
                            return (true, redirect_chain);
                        }
                    }
                }
            }
        }

        (false, redirect_chain)
    }

    /// Check if email body contains image content (img tags, image links, etc.)
    fn has_image_content(&self, body: &str) -> bool {
        // Check for HTML img tags
        if body.contains("<img") || body.contains("<IMG") {
            return true;
        }

        // Check for MIME image content types
        if body.contains("Content-Type: image/") {
            return true;
        }

        // Check for image file extensions in links
        let image_extensions = [".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".svg"];
        for ext in &image_extensions {
            if body.to_lowercase().contains(ext) {
                return true;
            }
        }

        // Check for data: image URLs
        if body.contains("data:image/") {
            return true;
        }

        // Check for common image hosting domains
        let image_hosts = ["imgur.com", "flickr.com", "photobucket.com", "tinypic.com"];
        for host in &image_hosts {
            if body.contains(host) {
                return true;
            }
        }

        false
    }

    /// Count the number of images in the email body
    fn count_images(&self, body: &str) -> usize {
        let mut count = 0;

        // Count img tags
        count += body.matches("<img").count();
        count += body.matches("<IMG").count();

        // Count image file links
        let image_extensions = [".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp"];
        for ext in &image_extensions {
            count += body.to_lowercase().matches(ext).count();
        }

        count
    }

    /// Extract text content from email body, removing HTML tags and image references
    fn extract_text_content(&self, body: &str, ignore_whitespace: bool) -> String {
        let mut text = body.to_string();

        // Remove MIME boundaries and headers
        let boundary_regex = crate::static_regex!(r"--[a-zA-Z0-9]+(--)?\n?");
        text = boundary_regex.replace_all(&text, "\n").to_string();

        // Remove Content-Type headers and other MIME headers (more flexible matching)
        let mime_header_regex = crate::static_regex!(
            r"(?i)(content-type|content-transfer-encoding|content-disposition|mime-version):[^\n]*"
        );
        text = mime_header_regex.replace_all(&text, "").to_string();

        // Remove base64 encoded content (long strings of base64 characters)
        let base64_regex = crate::static_regex!(r"[A-Za-z0-9+/]{50,}={0,2}");
        text = base64_regex.replace_all(&text, " ").to_string();

        // Remove HTML tags
        let tag_regex = crate::static_regex!(r"<[^>]*>");
        text = tag_regex.replace_all(&text, " ").to_string();

        // Remove URLs (they're not meaningful text content)
        let url_regex = crate::static_regex!(r"https?://[^\s<>]+");
        text = url_regex.replace_all(&text, " ").to_string();

        // Remove email addresses
        let email_regex = &*RE_EMAIL_ADDR;
        text = email_regex.replace_all(&text, " ").to_string();

        // Remove common email artifacts
        text = text.replace("&nbsp;", " ");
        text = text.replace("&amp;", "&");
        text = text.replace("&lt;", "<");
        text = text.replace("&gt;", ">");
        text = text.replace("&quot;", "\"");

        if ignore_whitespace {
            // Remove all whitespace and newlines
            text = text.chars().filter(|c| !c.is_whitespace()).collect();
        } else {
            // Just normalize whitespace
            let ws_regex = crate::static_regex!(r"\s+");
            text = ws_regex.replace_all(&text, " ").to_string();
            text = text.trim().to_string();
        }

        text
    }

    /// Check if email has large image attachments based on MIME structure
    fn has_large_image_attachment(&self, body: &str) -> bool {
        // Look for MIME boundaries and image content types
        if body.contains("Content-Type: image/") {
            // Check for large base64 encoded content (rough heuristic)
            // Base64 encoding increases size by ~33%, so 200KB becomes ~266KB
            // Look for long base64 strings that might indicate large images
            let base64_pattern = crate::static_regex!(r"[A-Za-z0-9+/]{1000,}");
            if base64_pattern.is_match(body) {
                log::debug!("Found large base64 content, likely image attachment");
                return true;
            }

            // Check for Content-Transfer-Encoding: base64 with substantial content
            if body.contains("Content-Transfer-Encoding: base64") {
                // Count lines after base64 declaration - large images have many lines
                let lines_after_base64 = body
                    .split("Content-Transfer-Encoding: base64")
                    .nth(1)
                    .map(|content| content.lines().take(100).count())
                    .unwrap_or(0);

                if lines_after_base64 > 20 {
                    log::debug!(
                        "Found base64 content with {lines_after_base64} lines, likely large image"
                    );
                    return true;
                }
            }
        }

        // Check for image file extensions in MIME headers
        let image_types = [
            "image/gif",
            "image/jpeg",
            "image/png",
            "image/bmp",
            "image/webp",
        ];
        for img_type in &image_types {
            if body.contains(img_type) {
                // If we find image MIME types, check if there's substantial content
                if body.len() > 50000 {
                    // 50KB+ suggests large image content
                    log::debug!(
                        "Found {} with large body size ({}), likely large image attachment",
                        img_type,
                        body.len()
                    );
                    return true;
                }
            }
        }

        false
    }

    /// Check if text content looks like decoy text (common patterns in image-based phishing)
    fn is_likely_decoy_text(&self, text: &str) -> bool {
        let text_lower = text.to_lowercase();

        // Common decoy patterns in image-based phishing
        let decoy_patterns = [
            // Random addresses/locations
            r"\d+\s+[a-z]+\s+(street|st|avenue|ave|road|rd|drive|dr|lane|ln|way|blvd|boulevard)",
            // Random phone numbers
            r"\(\d{3}\)\s*\d{3}-\d{4}",
            // Random zip codes
            r"\b\d{5}(-\d{4})?\b",
            // Generic business text
            r"(customer service|support|help desk|contact us)",
            // Random names
            r"(john|jane|mike|sarah|david|lisa)\s+(smith|johnson|williams|brown|jones)",
        ];

        for pattern in &decoy_patterns {
            if let Ok(regex) = crate::cached_regex(pattern) {
                if regex.is_match(&text_lower) {
                    log::debug!("Found decoy text pattern: {pattern}");
                    return true;
                }
            }
        }

        // Check for very short, generic text that's likely decoy
        if text.len() < 100 {
            let generic_words = ["address", "phone", "contact", "info", "details", "location"];
            let word_count = generic_words
                .iter()
                .filter(|&word| text_lower.contains(word))
                .count();

            if word_count >= 2 {
                log::debug!("Found multiple generic words in short text, likely decoy");
                return true;
            }
        }

        // Check for text that's mostly numbers/addresses (like street addresses)
        let digit_ratio =
            text.chars().filter(|c| c.is_ascii_digit()).count() as f32 / text.len() as f32;
        if digit_ratio > 0.3 && text.len() < 200 {
            log::debug!("High digit ratio ({digit_ratio:.2}) in short text, likely decoy address");
            return true;
        }

        false
    }

    /// Check if email has suspicious attachments based on type and size
    fn has_suspicious_attachments(
        &self,
        body: &str,
        types: &[String],
        min_size: usize,
        check_disposition: bool,
    ) -> bool {
        // Check for Content-Type headers indicating attachments
        for attachment_type in types {
            let content_type_patterns = match attachment_type.as_str() {
                "pdf" => vec!["application/pdf", "application/x-pdf"],
                "doc" => vec!["application/msword", "application/vnd.ms-word"],
                "docx" => {
                    vec!["application/vnd.openxmlformats-officedocument.wordprocessingml.document"]
                }
                "xls" => vec!["application/vnd.ms-excel", "application/excel"],
                "xlsx" => vec!["application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"],
                "zip" => vec!["application/zip", "application/x-zip-compressed"],
                "rar" => vec![
                    "application/x-rar-compressed",
                    "application/vnd.rar",
                    "application/x-rar",
                ],
                "exe" => vec!["application/x-msdownload", "application/octet-stream"],
                "ics" => vec!["text/calendar", "application/ics"],
                "vcf" => vec!["text/vcard", "text/x-vcard"],
                _ => vec![],
            };

            for pattern in content_type_patterns {
                if body.contains(pattern) {
                    log::debug!("Found suspicious attachment type: {pattern}");

                    // Check if attachment meets minimum size requirement
                    // For now, use total body size as a proxy for attachment size
                    if body.len() >= min_size {
                        log::debug!(
                            "Email body size ({}) meets minimum requirement ({})",
                            body.len(),
                            min_size
                        );
                        return true;
                    }
                }
            }
        }

        // Check for Content-Disposition: attachment headers if enabled
        if check_disposition && body.contains("Content-Disposition: attachment") {
            log::debug!("Found Content-Disposition: attachment header");

            // Look for filename extensions - ONLY flag if it matches our suspicious types
            for attachment_type in types {
                let filename_pattern = format!("filename=\".*\\.{attachment_type}\"");
                if body
                    .to_lowercase()
                    .contains(&filename_pattern.to_lowercase())
                {
                    log::debug!(
                        "Found attachment with suspicious filename extension: {attachment_type}"
                    );

                    // Check size requirement for filename-based detection too
                    if body.len() >= min_size {
                        log::debug!(
                            "Email body size ({}) meets minimum requirement ({})",
                            body.len(),
                            min_size
                        );
                        return true;
                    }
                }
            }

            // REMOVED: The fallback that was catching legitimate attachments
            // We now ONLY flag attachments that match the specified suspicious_types
            log::debug!("Found attachment disposition but no matching suspicious types");
        }

        false
    }

    /// Check if a URL contains an IP address instead of a domain name
    fn contains_ip_address(
        &self,
        url: &str,
        check_ipv4: bool,
        check_ipv6: bool,
        allow_private: bool,
    ) -> bool {
        // Extract the host part from the URL
        let host = if let Some(host) = self.extract_host_from_url(url) {
            host
        } else {
            log::debug!("Could not extract host from URL: {url}");
            return false;
        };

        log::debug!("Extracted host from URL '{url}': '{host}'");

        // Check for IPv4 addresses
        if check_ipv4 && self.is_ipv4_address(&host) {
            if !allow_private && self.is_private_ipv4(&host) {
                log::debug!("Found private IPv4 address (allowed: {allow_private}): {host}");
                return false;
            }
            log::debug!("Found IPv4 address in unsubscribe link: {host}");
            return true;
        }

        // Check for IPv6 addresses
        if check_ipv6 && self.is_ipv6_address(&host) {
            if !allow_private && self.is_private_ipv6(&host) {
                log::debug!("Found private IPv6 address (allowed: {allow_private}): {host}");
                return false;
            }
            log::debug!("Found IPv6 address in unsubscribe link: {host}");
            return true;
        }

        false
    }

    /// Extract host from URL (handles http://, https://, and bare domains)
    /// Detects when the body's call-to-action links point to a domain that is
    /// unrelated to the sender/From organization — a language-agnostic phishing
    /// invariant. Returns `true` only when the message actually links somewhere
    /// *and* none of those links share the sender's registrable domain, and at
    /// least one link lands on a throwaway-looking host (random hex/numeric
    /// labels). This keeps legitimate multi-domain marketing mail (e.g. ESP
    /// click-trackers on a cousin domain) from tripping while catching the
    /// classic "vague pretext + link to an unrelated random domain" pattern.
    fn has_unrelated_cta_link_domain(&self, context: &MailContext) -> bool {
        // Legitimate ESP senders (DKIM aligned) always link through
        // click-tracking/CDN domains that differ from the From domain, so this
        // phishing heuristic must never apply to them.
        if self.is_dkim_aligned_esp_sender(context) {
            return false;
        }

        let sender_domain = context
            .from_header
            .as_deref()
            .and_then(extract_email_from_header)
            .and_then(|e| extract_domain_from_email(&e))
            .or_else(|| {
                context
                    .sender
                    .as_deref()
                    .and_then(extract_domain_from_email)
            })
            .unwrap_or_default()
            .to_lowercase();
        if sender_domain.is_empty() {
            return false;
        }

        let body = match context.body.as_deref() {
            Some(b) if !b.is_empty() => b,
            _ => return false,
        };

        let mut link_hosts: Vec<String> = Vec::new();
        for m in RE_URL.find_iter(body) {
            // Unsubscribe/opt-out links don't demonstrate that the call to action stays on
            // the sender's domain: spammers add a self-hosted unsubscribe link precisely so
            // the message looks "self-consistent" while the real CTA points elsewhere.
            let url_lower = m.as_str().to_lowercase();
            if url_lower.contains("unsubscribe")
                || url_lower.contains("opt-out")
                || url_lower.contains("optout")
            {
                continue;
            }
            if let Some(host) = self.extract_host_from_url(m.as_str()) {
                let host = host.trim_end_matches('.').to_lowercase();
                if !host.is_empty() && !self.is_ipv4_address(&host) {
                    link_hosts.push(host);
                }
            }
        }
        if link_hosts.is_empty() {
            return false;
        }

        // If any link is back to the sender's own organization, treat the mail
        // as self-consistent and do not flag. "Same organization" means either
        // the same registrable domain OR the same brand label (second-level
        // label), so a brand's campaign domain on a different TLD (e.g.
        // `asus.click` for a sender on `asus.com`) is not treated as unrelated.
        let sender_sld = DomainUtils::registrable_domain(&sender_domain)
            .split('.')
            .next()
            .unwrap_or("")
            .to_string();
        let any_aligned = link_hosts.iter().any(|h| {
            DomainUtils::same_registrable_domain(h, &sender_domain)
                || (!sender_sld.is_empty()
                    && DomainUtils::registrable_domain(h).split('.').next() == Some(&sender_sld))
        });
        if any_aligned {
            return false;
        }

        // Require at least one link whose *registrable* domain is throwaway-
        // looking and is not recognized link infrastructure. Keying on the
        // registrable domain (not an arbitrary subdomain label) avoids flagging
        // ESP tracking hosts like `u1187755.ct.sendgrid.net`.
        link_hosts.iter().any(|h| {
            let reg = DomainUtils::registrable_domain(h);
            if reg.is_empty() || is_known_link_infra(&reg) {
                return false;
            }
            // Second-level label (registrable name without its TLD).
            let sld = reg.split('.').next().unwrap_or("");
            let len = sld.len();
            let all_hex = len >= 6 && sld.chars().all(|c| c.is_ascii_hexdigit());
            let mostly_digits =
                len >= 5 && sld.chars().filter(|c| c.is_ascii_digit()).count() * 2 >= len;
            // Abuse-prone / throwaway TLDs. A CTA link to an unrelated domain on
            // one of these is itself throwaway-looking — e.g. a credential phish
            // that claims to be a brand but links to `willowengine.live`.
            const RISKY_TLDS: &[&str] = &[
                ".live", ".shop", ".click", ".link", ".space", ".tk", ".ml", ".ga", ".cf", ".gq",
                ".top", ".xyz", ".rest", ".cfd", ".sbs", ".icu", ".monster", ".quest", ".fit",
                ".beauty", ".boats",
            ];
            let risky_tld = RISKY_TLDS.iter().any(|t| reg.ends_with(t));
            // A random-hex subdomain label (e.g. `6fd5cfea.vn-bet8s.net`) on an unrelated,
            // unrecognized domain is a per-campaign throwaway host. Recognized ESP tracking
            // infrastructure (`u1187755.ct.sendgrid.net`) was already excluded above via
            // KNOWN_LINK_INFRA, so this does not affect legitimate click tracking.
            let hex_subdomain = h
                .strip_suffix(reg.as_str())
                .map(|sub| sub.trim_end_matches('.'))
                .map(|sub| {
                    sub.split('.').any(|label| {
                        label.len() >= 8
                            && label.chars().all(|c| c.is_ascii_hexdigit())
                            && label.chars().any(|c| c.is_ascii_digit())
                            && label.chars().any(|c| c.is_ascii_alphabetic())
                    })
                })
                .unwrap_or(false);
            all_hex || mostly_digits || risky_tld || hex_subdomain
        })
    }

    /// Score a mailbox-credential phish: the message refers to the recipient's own
    /// mailbox, asks them to verify or update their credentials, and links to a site
    /// unrelated to both the sender and the recipient. A link carrying the
    /// recipient's address (plain or base64, how phishing kits pre-fill the login
    /// form) adds to the score. DKIM-aligned ESP senders are exempt; their account
    /// notices are handled by the other checks.
    ///
    /// Returns the score and a description of what matched.
    fn credential_phishing_score(&self, context: &MailContext) -> (i32, String) {
        lazy_static! {
            static ref MAILBOX_REF: Regex = Regex::new(r"(?i)\b(your\s+(mailbox|e-?mail\s+account|webmail|e-?mail\s+password)|mailbox\s+(quota|storage|is\s+(almost\s+)?full|error|verification|has\s+been|will\s+be)|webmail)\b").unwrap();
            // Mailbox-trouble pretexts that stand in for an explicit credential request:
            // "failed to sync messages", "review these messages", "messages will be removed"
            static ref MAILBOX_PROBLEM: Regex = Regex::new(r"(?i)\b(failed\s+to\s+(sync|receive|deliver)|(sync|delivery)\s+(failed|failure|error|problem)|(review|release|restore|retrieve|recover)\s+(these\s+|your\s+|the\s+)?(pending\s+|held\s+|blocked\s+|undelivered\s+|quarantined\s+)?(messages|e-?mails)|(messages|e-?mails)\b[^.\n]{0,60}\b(will\s+be|are\s+being)\s+(removed|deleted|purged|discarded)|server\s+error\s+on\s+your\s+mailbox|(held|blocked|quarantined)\s+(messages|e-?mails))\b").unwrap();
            static ref CREDENTIAL_CTA: Regex = Regex::new(r"(?i)\b(verify|validate|re-?validate|confirm|re-?activate|re-?authenticate|update|upgrade|unlock|restore)\b[^.\n]{0,40}\b(credentials?|password|account|mailbox|e-?mail|login|identity)\b|\b(credentials?|password)\b[^.\n]{0,40}\b(verify|validate|confirm|expir\w*)").unwrap();
        }

        if self.is_dkim_aligned_esp_sender(context) {
            return (0, String::new());
        }
        let body = context.body.as_deref().unwrap_or("");
        let subject = context.subject.as_deref().unwrap_or("");
        let text = format!("{} {}", subject, RE_HTML_TAGS.replace_all(body, " "));

        if !CREDENTIAL_CTA.is_match(&text) && !MAILBOX_PROBLEM.is_match(&text) {
            return (0, String::new());
        }

        // The recipient's own addresses: To header and envelope recipients
        let mut recipients: Vec<String> = Vec::new();
        if let Some(to) = context.headers.get("to") {
            recipients.extend(
                RE_EMAIL_ADDR
                    .find_iter(to)
                    .map(|m| m.as_str().to_lowercase()),
            );
        }
        for r in &context.recipients {
            recipients.extend(
                RE_EMAIL_ADDR
                    .find_iter(r)
                    .map(|m| m.as_str().to_lowercase()),
            );
        }
        recipients.sort();
        recipients.dedup();
        let recipient_domains: Vec<String> = recipients
            .iter()
            .filter_map(|r| r.split('@').nth(1))
            .map(DomainUtils::registrable_domain)
            .collect();

        let sender_domain = crate::features::from_registrable_domain(context).unwrap_or_default();

        // Clickable links to a site unrelated to both sides, and whether one embeds the
        // recipient. In HTML only `<a href>` targets count: images, tracking pixels,
        // fonts and stylesheets are not something the reader is asked to follow.
        let hrefs: Vec<&str> =
            crate::static_regex!(r#"(?i)<a\b[^>]*?\bhref\s*=\s*["']?(https?://[^"'\s>]+)"#)
                .captures_iter(body)
                .filter_map(|c| c.get(1).map(|m| m.as_str()))
                .collect();
        let links: Vec<&str> = if hrefs.is_empty() && !body.contains("<a") {
            RE_URL.find_iter(body).map(|m| m.as_str()).collect()
        } else {
            hrefs
        };
        let mut unrelated_link = false;
        let mut address_in_link = false;
        for url in links {
            let Some(host) = self.extract_host_from_url(url) else {
                continue;
            };
            let reg = DomainUtils::registrable_domain(&host.to_lowercase());
            if reg.is_empty()
                || is_known_link_infra(&reg)
                || (!sender_domain.is_empty() && reg == sender_domain)
                || recipient_domains.contains(&reg)
            {
                continue;
            }
            unrelated_link = true;
            let url_lower = url.to_lowercase();
            if recipients.iter().any(|r| {
                let encoded = BASE64_STANDARD.encode(r);
                url_lower.contains(r.as_str()) || url.contains(encoded.trim_end_matches('='))
            }) {
                address_in_link = true;
            }
        }
        if !unrelated_link {
            return (0, String::new());
        }

        // A signature naming the recipient's own domain as the sender ("example.org
        // Administrator") from someone outside that domain
        let signature_text = text.replace("&nbsp;", " ").replace("&#160;", " ");
        let admin_signature = recipient_domains.iter().any(|domain| {
            *domain != sender_domain
                && Regex::new(&format!(
                    r"(?i)\b{}\W{{0,3}}(administrator|admin|support|help\s*desk|it\s+(team|department|support)|(mail|email)\s+(team|server|admin\w*)|webmaster|postmaster)\b",
                    regex::escape(domain)
                ))
                .is_ok_and(|re| re.is_match(&signature_text))
        });

        // Explicit mailbox wording, not merely the recipient's address: marketing footers
        // routinely say "This email was sent to <address>".
        if !MAILBOX_REF.is_match(&text) && !address_in_link && !admin_signature {
            return (0, String::new());
        }

        let mut score = 70;
        let mut reason = "mailbox credential request linking to an unrelated site".to_string();
        if address_in_link {
            score += 40;
            reason.push_str(", link embeds the recipient's address");
        }
        if admin_signature {
            score += 30;
            reason.push_str(", signed as the recipient's own domain administrator");
        }
        (score, reason)
    }

    /// Delivery signs that real senders don't produce, whatever the content says:
    /// - a clickable link to a page in cloud object storage (phishing pages are hosted
    ///   in storage buckets; legitimate senders link to their own sites),
    /// - a consumer free-mail sender with a List-Unsubscribe header on an unrelated
    ///   domain (personal accounts don't send list mail),
    /// - an impossible MIME structure: `multipart/form-data` as a message, or
    ///   `multipart/signed` without a signature part.
    ///
    /// Returns the total score and a description per finding.
    fn delivery_anomaly_score(&self, context: &MailContext) -> (i32, Vec<String>) {
        const OBJECT_STORAGE: &[&str] = &[
            "digitaloceanspaces.com",
            "s3.amazonaws.com",
            "storage.googleapis.com",
            "firebasestorage.googleapis.com",
            "blob.core.windows.net",
            "web.core.windows.net",
            "r2.dev",
            "r2.cloudflarestorage.com",
            "backblazeb2.com",
            "wasabisys.com",
            "linodeobjects.com",
        ];
        let mut score = 0;
        let mut findings = Vec::new();
        let body = context.body.as_deref().unwrap_or("");
        let from_domain = crate::features::from_registrable_domain(context).unwrap_or_default();

        // Cloud storage links (S3 also uses s3.<region>.amazonaws.com and s3-<region>)
        let in_storage = |host: &str| {
            OBJECT_STORAGE
                .iter()
                .any(|s| host == *s || host.ends_with(&format!(".{s}")))
                || (host.ends_with(".amazonaws.com")
                    && host.split('.').any(|l| l == "s3" || l.starts_with("s3-")))
        };
        let storage_page = crate::static_regex!(
            r#"(?i)<a\b[^>]*?\bhref\s*=\s*["']?(https?://([^/"'\s>:]+)[^"'\s>]*)"#
        )
        .captures_iter(body)
        .filter_map(|c| Some((c.get(1)?.as_str(), c.get(2)?.as_str().to_lowercase())))
        .find(|(_, host)| {
            in_storage(host) && !DomainUtils::same_registrable_domain(host, &from_domain)
        });
        if let Some((url, host)) = storage_page {
            let path = url.split(['?', '#']).next().unwrap_or("").to_lowercase();
            if path.ends_with(".html") || path.ends_with(".htm") || path.ends_with(".php") {
                score += 90;
                findings.push(format!(
                    "link to a web page hosted in cloud storage ({host})"
                ));
            } else {
                score += 40;
                findings.push(format!("link into cloud storage ({host})"));
            }
        }

        // Free-mail sender with someone else's List-Unsubscribe
        let from_host = context
            .from_header
            .as_deref()
            .and_then(extract_email_from_header)
            .and_then(|e| extract_domain_from_email(&e))
            .unwrap_or_default()
            .to_lowercase();
        if self.domain_registry.is_consumer_email(&from_host)
            && !context.headers.contains_key("list-id")
        {
            let unsubscribe_hosts: Vec<String> = context
                .headers
                .get("list-unsubscribe")
                .map(|v| {
                    crate::static_regex!(r"https?://([^/>\s:]+)")
                        .captures_iter(v)
                        .map(|c| c[1].to_lowercase())
                        .collect()
                })
                .unwrap_or_default();
            if let Some(host) = unsubscribe_hosts
                .iter()
                .find(|h| !DomainUtils::same_registrable_domain(h, &from_host))
            {
                score += 50;
                findings.push(format!(
                    "personal {from_host} sender with a List-Unsubscribe on {host}"
                ));
            }
        }

        // An ad that is just a picture: a line or two of text around an image, from a sender
        // with no verified standing. Inline `cid:` images count; tracking pixels do not.
        let image = crate::static_regex!(r"(?i)<img\b[^>]*>");
        let one_pixel =
            crate::static_regex!(r#"(?i)\b(?:width|height)\s*=\s*["']?1(?:px)?["'\s>/]"#);
        if image
            .find_iter(body)
            .any(|m| !one_pixel.is_match(m.as_str()))
            && !crate::features::is_authenticated_established_sender(context)
        {
            let boilerplate = crate::static_regex!(
                r"(?i)unsubscribe|opt[\s-]*out|view\s+(?:this\s+)?(?:email|message|in)|privacy|click\s+here|\u{a9}|all rights reserved"
            );
            let text = crate::features::visible_text(body);
            let message_chars: usize = text
                .split(['.', '!', '?', '\n'])
                .filter(|sentence| !boilerplate.is_match(sentence))
                .map(|sentence| sentence.chars().filter(|c| c.is_alphanumeric()).count())
                .sum();
            if message_chars < 80 {
                score += 40;
                findings.push("image-led message with almost no text".to_string());
            }
        }

        // A mail-merge placeholder left unfilled in a link ("[[-Email-]]", "{{email}}",
        // "%%EMAIL%%"): the URL was pasted from a template, not generated for this message
        let placeholder = crate::static_regex!(
            r"\[\[-?[A-Za-z_]+-?\]\]|\{\{\s*[A-Za-z_ ]+\s*\}\}|%%[A-Za-z_]+%%|\$\{[A-Za-z_]+\}"
        );
        if RE_URL.find_iter(body).any(|m| {
            let url = m.as_str();
            placeholder.is_match(url)
                || urlencoding::decode(url).is_ok_and(|decoded| placeholder.is_match(&decoded))
        }) {
            score += 25;
            findings.push("link contains an unfilled template placeholder".to_string());
        }

        // An empty probe: list-mail headers on a message with no subject and no content
        // (spammers send these to check which addresses are live)
        let has_list_headers = context.headers.contains_key("list-unsubscribe")
            || context.headers.contains_key("list-id");
        let subject_empty = context
            .subject
            .as_deref()
            .is_none_or(|s| s.trim().is_empty());
        let body_chars = RE_HTML_TAGS
            .replace_all(body, " ")
            .chars()
            .filter(|c| c.is_alphanumeric())
            .count();
        let h = |name: &str| context.headers.contains_key(name);
        let is_reply_or_auto = h("in-reply-to")
            || h("references")
            || h("auto-submitted")
            || h("precedence")
            || context
                .headers
                .get("content-type")
                .is_some_and(|c| c.to_lowercase().starts_with("multipart/report"));
        let own_mail = context.smtp_authenticated || from_domain == "baddomain.com";
        if subject_empty && context.attachments.is_empty() && !own_mail {
            if has_list_headers && body_chars < 10 {
                score += 60;
                findings.push("list mail with no subject and no content".to_string());
            } else if !has_list_headers && body_chars <= 3 && !is_reply_or_auto {
                score += 60;
                findings.push("message with no subject and no content".to_string());
            }
        }

        // MIME structures no mail client produces
        let content_type = context
            .headers
            .get("content-type")
            .map(|c| c.to_lowercase())
            .unwrap_or_default();
        if content_type.starts_with("multipart/form-data") {
            score += 60;
            findings.push("message body is multipart/form-data".to_string());
        } else if content_type.starts_with("multipart/signed") {
            let raw = context
                .raw_body
                .as_deref()
                .or(context.body.as_deref())
                .unwrap_or("");
            let header = context
                .headers
                .get("content-type")
                .map(String::as_str)
                .unwrap_or("");
            let message = format!("Content-Type: {header}\r\n\r\n{raw}");
            let has_signature = mail_parser::MessageParser::default()
                .parse(message.as_bytes())
                .is_some_and(|m| {
                    m.parts().any(|p| {
                        p.content_type().is_some_and(|ct| {
                            ct.ctype().eq_ignore_ascii_case("application")
                                && ct
                                    .subtype()
                                    .is_some_and(|s| s.to_lowercase().contains("signature"))
                        })
                    })
                });
            if !has_signature {
                score += 60;
                findings.push("multipart/signed message without a signature".to_string());
            }
        }
        (score, findings)
    }

    /// True if the sender presents a valid DKIM-aligned signature on a
    /// recognized ESP (via the trusted_esp field, the domain registry, or an
    /// Authentication-Results `dkim=pass header.d=<aligned domain>`).
    fn is_dkim_aligned_esp_sender(&self, context: &MailContext) -> bool {
        let sender_domain = context
            .from_header
            .as_deref()
            .and_then(extract_email_from_header)
            .and_then(|e| extract_domain_from_email(&e))
            .unwrap_or_default()
            .to_lowercase();
        if sender_domain.is_empty() {
            return false;
        }

        let dkim_aligned = context
            .dkim_verification
            .as_ref()
            .map(|d| {
                d.signature_valid
                    && matches!(
                        d.domain_alignment,
                        crate::dkim_verification::DomainAlignment::Aligned
                    )
            })
            .unwrap_or(false)
            || context
                .headers
                .get("authentication-results")
                .map(|ar| {
                    let ar_l = ar.to_lowercase();
                    ar_l.contains("dkim=pass")
                        && ar_l.split("header.d=").skip(1).any(|rest| {
                            let d: String = rest
                                .chars()
                                .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
                                .collect();
                            !d.is_empty()
                                && DomainUtils::same_registrable_domain(&d, &sender_domain)
                        })
                })
                .unwrap_or(false);

        let on_esp = context.trusted_esp.is_some()
            || context
                .domain_registry
                .as_ref()
                .map(|r| r.is_esp(&sender_domain))
                .unwrap_or(false)
            || context.headers.iter().any(|(k, v)| {
                let kl = k.to_lowercase();
                kl.starts_with("x-mc-user")
                    || kl == "x-campaign"
                    || kl.starts_with("x-mailchimp")
                    || kl.starts_with("x-sg-")
                    || kl == "x-sendgrid-message-id"
                    || kl.starts_with("x-mailjet")
                    || kl.starts_with("x-csa-")
                    || (kl == "x-mailer" && v.to_lowercase().contains("mailchimp"))
            });

        dkim_aligned && on_esp
    }

    fn extract_host_from_url(&self, url: &str) -> Option<String> {
        // Handle URLs with protocol
        if url.starts_with("http://") || url.starts_with("https://") {
            if let Ok(parsed_url) = url::Url::parse(url) {
                return parsed_url.host_str().map(|s| s.to_string());
            }
        }

        // Handle URLs without protocol
        let test_url = format!("http://{url}");
        if let Ok(parsed_url) = url::Url::parse(&test_url) {
            return parsed_url.host_str().map(|s| s.to_string());
        }

        // Fallback: extract host manually
        let cleaned = url
            .trim_start_matches("http://")
            .trim_start_matches("https://");
        let host_part = cleaned
            .split('/')
            .next()?
            .split('?')
            .next()?
            .split('#')
            .next()?;

        // Remove port if present
        let host = host_part.split(':').next()?;

        if !host.is_empty() {
            Some(host.to_string())
        } else {
            None
        }
    }

    /// Check if a string is a valid IPv4 address
    fn is_ipv4_address(&self, host: &str) -> bool {
        use std::net::Ipv4Addr;
        host.parse::<Ipv4Addr>().is_ok()
    }

    /// Check if a string is a valid IPv6 address
    fn is_ipv6_address(&self, host: &str) -> bool {
        use std::net::Ipv6Addr;
        // Remove brackets if present (common in URLs)
        let cleaned = host.trim_start_matches('[').trim_end_matches(']');
        cleaned.parse::<Ipv6Addr>().is_ok()
    }

    /// Check if an IPv4 address is private/local
    fn is_private_ipv4(&self, host: &str) -> bool {
        use std::net::Ipv4Addr;
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            ip.is_private() || ip.is_loopback() || ip.is_link_local()
        } else {
            false
        }
    }

    /// Check if an IPv6 address is private/local
    fn is_private_ipv6(&self, host: &str) -> bool {
        use std::net::Ipv6Addr;
        let cleaned = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = cleaned.parse::<Ipv6Addr>() {
            ip.is_loopback() || ip.is_multicast() ||
            // Check for private IPv6 ranges (fc00::/7 and fe80::/10)
            (ip.segments()[0] & 0xfe00) == 0xfc00 || // fc00::/7 (unique local)
            (ip.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 (link local)
        } else {
            false
        }
    }

    /// Extract text content excluding attachment data
    fn extract_text_content_excluding_attachments(
        &self,
        body: &str,
        ignore_whitespace: bool,
    ) -> String {
        let mut text = body.to_string();

        // Remove entire attachment sections (between MIME boundaries)
        let boundary_regex = crate::static_regex!(r"--[a-zA-Z0-9]+\r?\n");
        let parts: Vec<&str> = boundary_regex.split(&text).collect();

        let mut clean_text = String::new();
        for part in parts {
            // Skip parts that contain attachment content types
            if part.contains("Content-Type: application/")
                || part.contains("Content-Disposition: attachment")
                || part.contains("Content-Transfer-Encoding: base64")
            {
                continue;
            }

            // Only include text/plain or text/html parts
            if part.contains("Content-Type: text/")
                || (!part.contains("Content-Type:") && !part.trim().is_empty())
            {
                clean_text.push_str(part);
                clean_text.push(' ');
            }
        }

        text = clean_text;

        // Remove remaining MIME headers
        let mime_header_regex = crate::static_regex!(
            r"(?i)(content-type|content-transfer-encoding|content-disposition|mime-version):[^\n]*"
        );
        text = mime_header_regex.replace_all(&text, "").to_string();

        // Remove HTML tags
        let tag_regex = crate::static_regex!(r"<[^>]*>");
        text = tag_regex.replace_all(&text, " ").to_string();

        // Remove URLs
        let url_regex = crate::static_regex!(r"https?://[^\s<>]+");
        text = url_regex.replace_all(&text, " ").to_string();

        // Remove email addresses
        let email_regex = &*RE_EMAIL_ADDR;
        text = email_regex.replace_all(&text, " ").to_string();

        // Remove common email artifacts
        text = text.replace("&nbsp;", " ");
        text = text.replace("&amp;", "&");
        text = text.replace("&lt;", "<");
        text = text.replace("&gt;", ">");
        text = text.replace("&quot;", "\"");

        if ignore_whitespace {
            // Remove all whitespace and newlines
            text = text.chars().filter(|c| !c.is_whitespace()).collect();
        } else {
            // Just normalize whitespace
            let ws_regex = crate::static_regex!(r"\s+");
            text = ws_regex.replace_all(&text, " ").to_string();
            text = text.trim().to_string();
        }

        text
    }

    /// Extract meaningful text content for empty content detection
    /// More aggressive than attachment exclusion - removes signatures, footers, and minimal content
    fn extract_meaningful_text_content(
        &self,
        body: &str,
        ignore_whitespace: bool,
        ignore_signatures: bool,
        ignore_html_tags: bool,
    ) -> String {
        let mut text = body.to_string();

        // Remove MIME boundaries and headers first
        let boundary_regex = crate::static_regex!(r"--[a-zA-Z0-9]+\r?\n");
        let parts: Vec<&str> = boundary_regex.split(&text).collect();

        let mut clean_text = String::new();
        for part in parts {
            // Skip attachment parts
            if part.contains("Content-Type: application/")
                || part.contains("Content-Disposition: attachment")
                || part.contains("Content-Transfer-Encoding: base64")
            {
                continue;
            }

            // Only include text parts
            if part.contains("Content-Type: text/")
                || (!part.contains("Content-Type:") && !part.trim().is_empty())
            {
                clean_text.push_str(part);
                clean_text.push(' ');
            }
        }

        text = clean_text;

        // Remove MIME headers
        let mime_header_regex = crate::static_regex!(
            r"(?i)(content-type|content-transfer-encoding|content-disposition|mime-version|message-id|date|from|to|subject|return-path|received|dkim-signature|authentication-results):[^\n]*"
        );
        text = mime_header_regex.replace_all(&text, "").to_string();

        // Remove HTML tags if requested
        if ignore_html_tags {
            let tag_regex = crate::static_regex!(r"<[^>]*>");
            text = tag_regex.replace_all(&text, " ").to_string();
        }

        // Remove common email signatures and footers if requested
        if ignore_signatures {
            // Remove common signature patterns
            let sig_patterns = [
                r"(?i)--\s*\n.*$",      // Standard signature delimiter
                r"(?i)best regards.*$", // Common closings
                r"(?i)sincerely.*$",
                r"(?i)thanks.*$",
                r"(?i)sent from my.*$",                 // Mobile signatures
                r"(?i)this email was sent.*$",          // Auto-generated footers
                r"(?i)unsubscribe.*$",                  // Unsubscribe footers
                r"(?i)privacy policy.*$",               // Legal footers
                r"(?i)confidential.*$",                 // Confidentiality notices
                r"(?i)please consider.*environment.*$", // Environmental notices
            ];

            for pattern in &sig_patterns {
                if let Ok(regex) = crate::cached_regex(pattern) {
                    text = regex.replace_all(&text, "").to_string();
                }
            }
        }

        // Remove URLs (often just tracking/unsubscribe links in empty emails)
        let url_regex = crate::static_regex!(r"https?://[^\s<>]+");
        text = url_regex.replace_all(&text, " ").to_string();

        // Remove email addresses
        let email_regex = &*RE_EMAIL_ADDR;
        text = email_regex.replace_all(&text, " ").to_string();

        // Remove common empty content patterns
        let empty_patterns = [
            r"(?i)^\s*$",                  // Just whitespace
            r"(?i)^\s*\.\s*$",             // Just a period
            r"(?i)^\s*-+\s*$",             // Just dashes
            r"(?i)^\s*=+\s*$",             // Just equals signs
            r"(?i)^\s*_+\s*$",             // Just underscores
            r"(?i)^\s*\*+\s*$",            // Just asterisks
            r"(?i)^\s*(test|testing)\s*$", // Just "test"
            r"(?i)^\s*hello\s*$",          // Just "hello"
            r"(?i)^\s*hi\s*$",             // Just "hi"
        ];

        for pattern in &empty_patterns {
            if let Ok(regex) = crate::cached_regex(pattern) {
                text = regex.replace_all(&text, "").to_string();
            }
        }

        // Remove HTML entities
        text = text.replace("&nbsp;", " ");
        text = text.replace("&amp;", "&");
        text = text.replace("&lt;", "<");
        text = text.replace("&gt;", ">");
        text = text.replace("&quot;", "\"");
        text = text.replace("&#39;", "'");

        // Remove common punctuation-only content
        let punct_regex = crate::static_regex!(r"^[[:punct:]\s]*$");
        if punct_regex.is_match(&text) {
            text = String::new();
        }

        if ignore_whitespace {
            // Remove all whitespace and newlines
            text = text.chars().filter(|c| !c.is_whitespace()).collect();
        } else {
            // Just normalize whitespace
            let ws_regex = crate::static_regex!(r"\s+");
            text = ws_regex.replace_all(&text, " ").to_string();
            text = text.trim().to_string();
        }

        text
    }

    /// Validate an unsubscribe link
    async fn validate_unsubscribe_link(
        &self,
        url: &str,
        timeout_seconds: u64,
        check_dns: bool,
        check_http: bool,
    ) -> bool {
        log::debug!("Validating unsubscribe link: {url}");

        // Check cache first
        if let Some(cached_result) = Self::get_cached_validation(url) {
            return cached_result;
        }

        // Clean expired cache entries periodically (every 10th validation)
        if rand::random::<u8>().is_multiple_of(10) {
            Self::clean_validation_cache();
        }

        let result = self
            .validate_unsubscribe_link_uncached(url, timeout_seconds, check_dns, check_http)
            .await;

        // Cache the result
        Self::cache_validation_result(url, result);

        result
    }

    /// Internal validation function without caching
    async fn validate_unsubscribe_link_uncached(
        &self,
        url: &str,
        timeout_seconds: u64,
        check_dns: bool,
        check_http: bool,
    ) -> bool {
        log::debug!("Performing uncached validation for: {url}");

        // Handle mailto URLs differently
        if url.starts_with("mailto:") {
            return self
                .validate_mailto_link(url, timeout_seconds, check_dns)
                .await;
        }

        // Parse HTTP/HTTPS URL
        let parsed_url = match Url::parse(url) {
            Ok(url) => url,
            Err(e) => {
                log::debug!("Invalid URL format: {e}");
                return false;
            }
        };

        // Get hostname
        let hostname = match parsed_url.host_str() {
            Some(host) => host,
            None => {
                log::debug!("No hostname in URL");
                return false;
            }
        };

        // DNS validation
        if check_dns && !self.validate_domain_dns(hostname, timeout_seconds).await {
            return false;
        }

        // HTTP validation
        if check_http {
            log::debug!("Checking HTTP accessibility for: {url}");
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(timeout_seconds))
                .user_agent("FOFF-Milter/1.0")
                .build();

            let client = match client {
                Ok(client) => client,
                Err(e) => {
                    log::debug!("Failed to create HTTP client: {e}");
                    return false;
                }
            };

            // Use HEAD request to avoid downloading content
            match client.head(url).send().await {
                Ok(response) => {
                    let status = response.status();
                    log::debug!("HTTP HEAD response: {status} for {url}");

                    // Consider 2xx, 3xx, and even 405 (Method Not Allowed) as valid
                    // Some servers don't support HEAD but the URL might still be valid
                    if status.is_success() || status.is_redirection() || status == 405 {
                        return true;
                    } else {
                        log::debug!("HTTP validation failed with status: {status}");
                        return false;
                    }
                }
                Err(e) => {
                    log::debug!("HTTP request failed: {e}");
                    return false;
                }
            }
        }

        // If we're not checking HTTP, DNS success is enough
        true
    }

    fn evaluate_criteria<'a>(
        &'a self,
        criteria: &'a Criteria,
        context: &'a MailContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            match criteria {
                Criteria::MailerPattern { pattern } => {
                    if let Some(mailer) = &context.mailer {
                        if let Some(regex) = self.compiled_patterns.get(pattern) {
                            return regex.is_match(mailer);
                        }
                    }
                    false
                }
                Criteria::SenderPattern { pattern } => {
                    if let Some(regex) = self.compiled_patterns.get(pattern) {
                        // Use unified envelope sender evaluation for consistency across modes
                        let effective_sender = context.get_effective_envelope_sender();

                        // Check effective envelope sender first
                        if let Some(sender) = &effective_sender {
                            log::info!("SenderPattern: Checking effective envelope sender '{}' against pattern '{}'", sender, pattern);
                            if regex.is_match(sender) {
                                log::info!(
                                    "SenderPattern: MATCHED effective envelope sender '{}'",
                                    sender
                                );
                                return true;
                            } else {
                                log::info!(
                                    "SenderPattern: NO MATCH for effective envelope sender '{}'",
                                    sender
                                );
                            }
                        } else {
                            log::warn!("SenderPattern: No effective envelope sender available!");
                        }

                        // Fallback: check From header email address
                        if let Some(from_header) = &context.from_header {
                            if let Some(email) = extract_email_from_header(from_header) {
                                log::debug!(
                                    "SenderPattern checking From header email: '{}' against pattern: '{}'",
                                    email,
                                    pattern
                                );
                                if regex.is_match(&email) {
                                    log::debug!(
                                        "SenderPattern matched From header email: '{}'",
                                        email
                                    );
                                    return true;
                                }
                            }
                        }

                        log::debug!("SenderPattern no match for pattern: '{}'", pattern);
                    }
                    false
                }
                Criteria::RecipientPattern { pattern } => {
                    if let Some(regex) = self.compiled_patterns.get(pattern) {
                        return context
                            .recipients
                            .iter()
                            .any(|recipient| regex.is_match(recipient));
                    }
                    false
                }
                Criteria::SubjectPattern { pattern } => {
                    // Use normalized subject only - no fallback to raw content
                    let subject_text = if let Some(normalized) = &context.normalized {
                        &normalized.subject.normalized
                    } else {
                        // If normalization not available, pattern matching cannot proceed
                        log::warn!(
                            "SubjectPattern evaluation attempted without normalized content"
                        );
                        return false;
                    };

                    if let Some(regex) = self.compiled_patterns.get(pattern) {
                        return regex.is_match(subject_text);
                    }
                    false
                }
                Criteria::BodyPattern { pattern } => {
                    if let Some(regex) = self.compiled_patterns.get(pattern) {
                        // Use normalized body only - no fallback to raw content
                        let body_text = if let Some(normalized) = &context.normalized {
                            &normalized.body_text.normalized
                        } else {
                            log::warn!(
                                "BodyPattern evaluation attempted without normalized content"
                            );
                            return false;
                        };

                        // Strip HTML tags for rule matching to avoid false positives
                        // on CSS, tracking URLs, and template code

                        let stripped = RE_HTML_TAGS.replace_all(body_text, " ");

                        // Check stripped body text
                        if regex.is_match(&stripped) {
                            return true;
                        }

                        // Also check extracted media text
                        if !context.extracted_media_text.is_empty()
                            && regex.is_match(&context.extracted_media_text)
                        {
                            return true;
                        }
                    }
                    false
                }
                Criteria::MediaTextPattern { pattern } => {
                    if !context.extracted_media_text.is_empty() {
                        if let Some(regex) = self.compiled_patterns.get(pattern) {
                            return regex.is_match(&context.extracted_media_text);
                        }
                    }
                    false
                }
                Criteria::CombinedTextPattern { pattern } => {
                    if let Some(regex) = self.compiled_patterns.get(pattern) {
                        // Use normalized body only - no fallback to raw content
                        let body_text = if let Some(normalized) = &context.normalized {
                            &normalized.body_text.normalized
                        } else {
                            log::warn!("CombinedTextPattern evaluation attempted without normalized content");
                            return false;
                        };

                        // Strip HTML tags for rule matching

                        let stripped = RE_HTML_TAGS.replace_all(body_text, " ");

                        if regex.is_match(&stripped) {
                            return true;
                        }

                        // Check extracted media text
                        if !context.extracted_media_text.is_empty()
                            && regex.is_match(&context.extracted_media_text)
                        {
                            return true;
                        }
                    }
                    false
                }
                Criteria::MaliciousAttachment { .. } => {
                    // Check if any attachments contain executable files
                    context
                        .attachments
                        .iter()
                        .any(|attachment| attachment.contains_executables)
                }
                Criteria::HeaderPattern { header, pattern } => {
                    // Special handling for authentication patterns - check for forwarding
                    if header.to_lowercase() == "authentication-results"
                        && pattern.contains("dkim=pass")
                    {
                        // Check for forwarding headers - forwarded emails don't get DKIM credit
                        if context.headers.contains_key("x-forwarded-encrypted")
                            || context.headers.contains_key("x-google-smtp-source")
                        {
                            return false; // Forwarded email - no DKIM credit
                        }
                    }

                    if let Some(header_value) =
                        self.get_header_case_insensitive(&context.headers, header)
                    {
                        // DEBUG: Log exact header value for authentication-results
                        if header == "authentication-results" {
                            log::info!(
                                "DEBUG: authentication-results header value: '{}'",
                                header_value
                            );
                            log::debug!("pattern to match: '{}'", pattern);
                        }

                        if let Some(regex) = self.compiled_patterns.get(pattern) {
                            // Decode MIME headers before pattern matching
                            let decoded_value = crate::milter::decode_mime_header(header_value);
                            let matches = regex.is_match(&decoded_value);

                            // DEBUG: Log pattern matching result for authentication-results
                            if header == "authentication-results" {
                                log::debug!("decoded value: '{}'", decoded_value);
                                log::debug!("regex match result: {}", matches);
                            }

                            return matches;
                        }
                    } else if header == "authentication-results" {
                        log::debug!("authentication-results header NOT FOUND in context");
                        log::info!(
                            "DEBUG: available headers: {:?}",
                            context.headers.keys().collect::<Vec<_>>()
                        );
                    }
                    false
                }
                Criteria::HeaderContains { header, text } => {
                    if let Some(header_value) =
                        self.get_header_case_insensitive(&context.headers, header)
                    {
                        let decoded_value = crate::milter::decode_mime_header(header_value);
                        decoded_value.to_lowercase().contains(&text.to_lowercase())
                    } else {
                        false
                    }
                }
                Criteria::SubjectContainsLanguage { language } => {
                    if let Some(subject) = &context.subject {
                        return LanguageDetector::contains_language(subject, language);
                    }
                    false
                }
                Criteria::HeaderContainsLanguage { header, language } => {
                    if let Some(header_value) =
                        self.get_header_case_insensitive(&context.headers, header)
                    {
                        // Decode MIME headers before language detection
                        let decoded_value = crate::milter::decode_mime_header(header_value);
                        return LanguageDetector::contains_language(&decoded_value, language);
                    }
                    false
                }
                Criteria::UnsubscribeLinkValidation {
                    timeout_seconds,
                    check_dns,
                    check_http,
                } => {
                    let timeout = timeout_seconds.unwrap_or(5); // Default 5 second timeout
                    let dns_check = check_dns.unwrap_or(true); // Default: check DNS
                    let http_check = check_http.unwrap_or(false); // Default: don't check HTTP (faster)

                    log::debug!(
                        "Checking unsubscribe link validation (timeout: {timeout}s, DNS: {dns_check}, HTTP: {http_check})"
                    );

                    let links = self.get_unsubscribe_links(context);
                    log::info!(
                        "UnsubscribeLinkValidation: extracted {} links: {:?}",
                        links.len(),
                        links
                    );

                    if links.is_empty() {
                        log::info!("UnsubscribeLinkValidation: No unsubscribe links found - returning false (no match)");
                        return false; // No unsubscribe links found - not suspicious
                    }

                    log::debug!("Found {} unsubscribe links: {:?}", links.len(), links);

                    // Check if ANY unsubscribe link is invalid
                    let mut validated_count = 0;
                    let mut cached_count = 0;

                    for link in &links {
                        // Check if we have a cached result first
                        let was_cached = Self::get_cached_validation(link).is_some();
                        if was_cached {
                            cached_count += 1;
                        }

                        if !self
                            .validate_unsubscribe_link(link, timeout, dns_check, http_check)
                            .await
                        {
                            log::info!("UnsubscribeLinkValidation: Invalid unsubscribe link detected: {link} - returning true (MATCH)");
                            return true; // Found invalid link - matches criteria
                        }
                        validated_count += 1;
                    }

                    if cached_count > 0 {
                        log::debug!("UnsubscribeLinkValidation: Used {cached_count} cached results out of {validated_count} total validations");
                    }

                    log::info!("UnsubscribeLinkValidation: All unsubscribe links are valid - returning false (no match)");
                    false // All links are valid
                }
                Criteria::UnsubscribeLinkPattern { pattern } => {
                    log::debug!("Checking unsubscribe link pattern: {pattern}");

                    let links = self.get_unsubscribe_links(context);

                    if links.is_empty() {
                        log::debug!("No unsubscribe links found for pattern matching");
                        return false;
                    }

                    log::debug!("Found {} unsubscribe links: {:?}", links.len(), links);

                    if let Some(regex) = self.compiled_patterns.get(pattern) {
                        // Check if ANY unsubscribe link matches the pattern
                        for link in &links {
                            if regex.is_match(link) {
                                log::info!("Unsubscribe link matches pattern '{pattern}': {link}");
                                return true;
                            }
                        }
                    }

                    log::debug!("No unsubscribe links match pattern: {pattern}");
                    false
                }
                Criteria::UnsubscribeLinkIPAddress {
                    check_ipv4,
                    check_ipv6,
                    allow_private_ips,
                } => {
                    log::debug!("Checking for unsubscribe links with IP addresses");

                    let links = self.get_unsubscribe_links(context);

                    if links.is_empty() {
                        log::debug!("No unsubscribe links found for IP address check");
                        return false;
                    }

                    let check_ipv4_enabled = check_ipv4.unwrap_or(true);
                    let check_ipv6_enabled = check_ipv6.unwrap_or(true);
                    let allow_private = allow_private_ips.unwrap_or(false);

                    log::debug!(
                        "Found {} unsubscribe links to check for IP addresses",
                        links.len()
                    );

                    for link in &links {
                        if self.contains_ip_address(
                            link,
                            check_ipv4_enabled,
                            check_ipv6_enabled,
                            allow_private,
                        ) {
                            log::info!("Unsubscribe link contains IP address: {link}");
                            return true;
                        }
                    }

                    log::debug!("No unsubscribe links contain IP addresses");
                    false
                }
                Criteria::UnsubscribeMailtoOnly { allow_mixed } => {
                    log::debug!("Checking for mailto-only unsubscribe links");

                    let links = self.get_unsubscribe_links(context);

                    if links.is_empty() {
                        log::debug!("No unsubscribe links found for mailto-only check");
                        return false;
                    }

                    let allow_mixed_links = allow_mixed.unwrap_or(false);
                    let mut mailto_count = 0;
                    let mut http_count = 0;

                    for link in &links {
                        if link.starts_with("mailto:") {
                            mailto_count += 1;
                        } else if link.starts_with("http://") || link.starts_with("https://") {
                            http_count += 1;
                        }
                    }

                    log::debug!("Found {mailto_count} mailto links and {http_count} HTTP links out of {} total", links.len());

                    if allow_mixed_links {
                        // Only flag if ALL links are mailto
                        if mailto_count > 0 && http_count == 0 {
                            log::info!("All unsubscribe links are mailto-only: {links:?}");
                            return true;
                        }
                    } else {
                        // Flag if ANY mailto links are present (default behavior)
                        if mailto_count > 0 {
                            log::info!("Found {mailto_count} mailto unsubscribe links: {links:?}");
                            return true;
                        }
                    }

                    false
                }
                Criteria::PhishingSenderSpoofing { trusted_domains } => {
                    log::debug!("Checking for sender spoofing");

                    // Get the From header display name and actual sender email
                    let from_header_raw =
                        self.get_header_case_insensitive(&context.headers, "from");
                    let actual_sender = context.from_header.as_ref().or(context.sender.as_ref());

                    if let (Some(from_raw), Some(sender_email)) = (from_header_raw, actual_sender) {
                        // Extract display name from "Display Name <email@domain.com>" format
                        if let Some(display_start) = from_raw.find('"') {
                            if let Some(display_end) = from_raw[display_start + 1..].find('"') {
                                let display_name =
                                    &from_raw[display_start + 1..display_start + 1 + display_end];

                                // Check if display name claims to be from a trusted domain
                                for trusted_domain in trusted_domains {
                                    if display_name
                                        .to_lowercase()
                                        .contains(&trusted_domain.to_lowercase())
                                    {
                                        // Extract domain from actual sender email
                                        if let Some(at_pos) = sender_email.find('@') {
                                            let sender_domain = &sender_email[at_pos + 1..];

                                            // Check if sender domain matches the claimed domain
                                            if !sender_domain
                                                .to_lowercase()
                                                .contains(&trusted_domain.to_lowercase())
                                            {
                                                log::info!("Phishing spoofing detected: Display name claims '{trusted_domain}' but sender is from '{sender_domain}'");
                                                return true;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    false
                }
                Criteria::FeatureAnalysis {
                    feature_name,
                    min_score,
                    max_score,
                    evidence_pattern,
                    invert,
                } => {
                    log::debug!("Checking feature analysis for: {}", feature_name);

                    // Get feature analysis results from context
                    let feature_results = self.feature_analysis(context);

                    // Find the matching feature
                    if let Some(feature_score) = feature_results
                        .scores
                        .iter()
                        .find(|f| f.feature_name == *feature_name)
                    {
                        let mut matches = true;

                        // Check score thresholds
                        if let Some(min) = min_score {
                            if feature_score.score < *min {
                                matches = false;
                            }
                        }
                        if let Some(max) = max_score {
                            if feature_score.score > *max {
                                matches = false;
                            }
                        }

                        // Check evidence pattern
                        if let Some(pattern) = evidence_pattern {
                            if let Ok(regex) = crate::cached_regex(pattern) {
                                let evidence_text = feature_score.evidence.join(" ");
                                if !regex.is_match(&evidence_text) {
                                    matches = false;
                                }
                            }
                        }

                        // Apply inversion if requested
                        if invert.unwrap_or(false) {
                            matches = !matches;
                        }

                        matches
                    } else {
                        // Feature not found - return false (or true if inverted)
                        invert.unwrap_or(false)
                    }
                }
                Criteria::PhishingSuspiciousLinks {
                    check_url_shorteners,
                    check_suspicious_tlds,
                    check_ip_addresses,
                    suspicious_patterns,
                    allow_sender_domain,
                    allow_email_infrastructure,
                    email_infrastructure_domains,
                } => {
                    log::debug!("Checking for suspicious links in email body");

                    let check_shorteners = check_url_shorteners.unwrap_or(true);
                    let check_tlds = check_suspicious_tlds.unwrap_or(true);
                    let check_ips = check_ip_addresses.unwrap_or(true);
                    let allow_sender = allow_sender_domain.unwrap_or(false);
                    let allow_infra = allow_email_infrastructure.unwrap_or(false);

                    // Get sender domain for whitelist checking
                    let sender_domain = if allow_sender {
                        extract_sender_domain(context)
                    } else {
                        None
                    };

                    if let Some(body) = &context.body {
                        // Extract all URLs from email body and deduplicate
                        let url_regex = crate::static_regex!(r"https?://[^\s<>]+");
                        let ip_regex = crate::static_regex!(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}");

                        let mut urls = HashSet::new();
                        for url_match in url_regex.find_iter(body) {
                            urls.insert(url_match.as_str().to_string());
                        }

                        for url in &urls {
                            if let Ok(parsed_url) = Url::parse(url) {
                                if let Some(host) = parsed_url.host_str() {
                                    // Check whitelist first - skip if domain is whitelisted
                                    let mut is_whitelisted = false;

                                    // Check sender domain whitelist
                                    if let Some(ref sender_domain) = sender_domain {
                                        if host.ends_with(sender_domain) {
                                            log::debug!(
                                                "URL {} whitelisted (sender domain: {})",
                                                url,
                                                sender_domain
                                            );
                                            is_whitelisted = true;
                                        }
                                    }

                                    // Check email infrastructure whitelist
                                    if !is_whitelisted && allow_infra {
                                        if let Some(ref infra_domains) =
                                            email_infrastructure_domains
                                        {
                                            for infra_domain in infra_domains {
                                                if host.ends_with(infra_domain) {
                                                    log::debug!("URL {} whitelisted (infrastructure domain: {})", url, infra_domain);
                                                    is_whitelisted = true;
                                                    break;
                                                }
                                            }
                                        }
                                    }

                                    // Skip suspicious checks if whitelisted
                                    if is_whitelisted {
                                        continue;
                                    }

                                    // Check for URL shorteners
                                    if check_shorteners {
                                        let shortener_domains = [
                                            "bit.ly",
                                            "tinyurl.com",
                                            "t.co",
                                            "goo.gl",
                                            "ow.ly",
                                            "short.link",
                                            "tiny.cc",
                                            "is.gd",
                                            "buff.ly",
                                            "soo.gd",
                                        ];

                                        for shortener in &shortener_domains {
                                            if host.to_lowercase().contains(shortener) {
                                                log::info!(
                                                    "Suspicious URL shortener detected: {url}"
                                                );
                                                return true;
                                            }
                                        }
                                    }

                                    // Check for suspicious TLDs
                                    if check_tlds {
                                        let suspicious_tlds = [
                                            ".tk",
                                            ".ml",
                                            ".ga",
                                            ".cf",
                                            ".click",
                                            ".download",
                                            ".zip",
                                            ".review",
                                            ".country",
                                            ".kim",
                                            ".work",
                                        ];

                                        for tld in &suspicious_tlds {
                                            if host.to_lowercase().ends_with(tld) {
                                                log::info!("Suspicious TLD detected: {url}");
                                                return true;
                                            }
                                        }
                                    }

                                    // Check for IP addresses instead of domains
                                    if check_ips && ip_regex.is_match(host) {
                                        log::info!("Suspicious IP address URL detected: {url}");
                                        return true;
                                    }

                                    // Check custom suspicious patterns
                                    if let Some(patterns) = suspicious_patterns {
                                        for pattern in patterns {
                                            if let Some(regex) = self.compiled_patterns.get(pattern)
                                            {
                                                if regex.is_match(url) {
                                                    log::info!(
                                                        "URL matches suspicious pattern '{pattern}': {url}"
                                                    );
                                                    return true;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    false
                }
                Criteria::PhishingDomainMismatch { allow_subdomains } => {
                    log::debug!("Checking for domain mismatch between sender and reply-to");

                    let allow_subs = allow_subdomains.unwrap_or(true);
                    let reply_to = self
                        .get_header_case_insensitive(&context.headers, "reply-to")
                        .or_else(|| self.get_header_case_insensitive(&context.headers, "Reply-To"));
                    let sender_email = context.from_header.as_ref().or(context.sender.as_ref());

                    if let (Some(reply_to_raw), Some(sender)) = (reply_to, sender_email) {
                        // Extract email from reply-to header
                        if let Some(reply_to_email) = extract_email_from_header(reply_to_raw) {
                            // Extract domains
                            let sender_domain = sender.split('@').nth(1);
                            let reply_domain = reply_to_email.split('@').nth(1);

                            if let (Some(s_domain), Some(r_domain)) = (sender_domain, reply_domain)
                            {
                                let s_domain = s_domain.to_lowercase();
                                let r_domain = r_domain.to_lowercase();

                                // Extract receiving server domains from Received headers to exclude them
                                let mut receiving_domains = std::collections::HashSet::new();
                                let received_regex = crate::static_regex!(r"by\s+([^\s;]+)");
                                for (header_name, header_value) in &context.headers {
                                    if header_name.to_lowercase() == "received" {
                                        // Parse "by hostname" from Received headers
                                        if let Some(by_match) =
                                            received_regex.captures(header_value)
                                        {
                                            if let Some(hostname) = by_match.get(1) {
                                                let hostname = hostname.as_str().to_lowercase();
                                                // Extract domain from hostname
                                                if let Some(domain_start) = hostname.find('.') {
                                                    let domain = &hostname[domain_start + 1..];
                                                    receiving_domains.insert(domain.to_string());
                                                }
                                                receiving_domains.insert(hostname);
                                            }
                                        }
                                    }
                                }

                                // Check if either domain is a receiving server domain
                                let is_receiving_domain = |domain: &str| {
                                    receiving_domains.iter().any(|rd| {
                                        domain == rd || domain.ends_with(&format!(".{}", rd))
                                    })
                                };

                                if is_receiving_domain(&s_domain) || is_receiving_domain(&r_domain)
                                {
                                    log::debug!("Skipping mismatch check - domain is receiving server: sender '{s_domain}' vs reply-to '{r_domain}'");
                                    return false;
                                }

                                if s_domain != r_domain {
                                    if allow_subs {
                                        // Check if one is a subdomain of the other
                                        if !self.is_subdomain_of(&s_domain, &r_domain)
                                            && !self.is_subdomain_of(&r_domain, &s_domain)
                                        {
                                            log::info!("Domain mismatch detected: sender '{s_domain}' vs reply-to '{r_domain}'");
                                            return true;
                                        }
                                    } else {
                                        log::info!("Domain mismatch detected: sender '{s_domain}' vs reply-to '{r_domain}'");
                                        return true;
                                    }
                                }
                            }
                        }
                    }

                    false
                }
                Criteria::PhishingLinkRedirection {
                    max_redirects,
                    timeout_seconds,
                    suspicious_redirect_patterns,
                    check_final_destination,
                } => {
                    log::debug!("Checking for suspicious link redirections");

                    let max_hops = max_redirects.unwrap_or(10);
                    let timeout = timeout_seconds.unwrap_or(10);
                    let check_final = check_final_destination.unwrap_or(true);

                    if let Some(body) = &context.body {
                        // Extract all URLs from email body and deduplicate
                        let url_regex = crate::static_regex!(r"https?://[^\s<>]+");
                        let ip_regex = crate::static_regex!(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}");

                        let mut urls = HashSet::new();
                        for url_match in url_regex.find_iter(body) {
                            urls.insert(url_match.as_str().to_string());
                        }

                        for url in &urls {
                            // Check if this is a tracking/redirect URL
                            if url.contains("sendgrid.net")
                                || url.contains("click")
                                || url.contains("track")
                            {
                                log::debug!("Analyzing redirect chain for: {url}");

                                let (is_suspicious, redirect_chain) = self
                                    .analyze_redirect_chain(
                                        url,
                                        max_hops,
                                        timeout,
                                        suspicious_redirect_patterns,
                                    )
                                    .await;

                                if is_suspicious {
                                    log::info!(
                                        "Suspicious redirect chain detected: {redirect_chain:?}"
                                    );
                                    return true;
                                }

                                // Check final destination if enabled
                                if check_final && redirect_chain.len() > 1 {
                                    if let Some(final_url) = redirect_chain.last() {
                                        // Check for suspicious final destinations
                                        if let Ok(parsed_url) = Url::parse(final_url) {
                                            if let Some(host) = parsed_url.host_str() {
                                                // Check for suspicious TLDs in final destination
                                                let suspicious_tlds = [
                                                    ".tk",
                                                    ".ml",
                                                    ".ga",
                                                    ".cf",
                                                    ".click",
                                                    ".download",
                                                    ".zip",
                                                    ".review",
                                                    ".country",
                                                    ".kim",
                                                    ".work",
                                                ];

                                                for tld in &suspicious_tlds {
                                                    if host.to_lowercase().ends_with(tld) {
                                                        log::info!("Redirect leads to suspicious TLD: {url} -> {final_url}");
                                                        return true;
                                                    }
                                                }

                                                // Check for IP addresses in final destination
                                                if ip_regex.is_match(host) {
                                                    log::info!(
                                                        "Redirect leads to IP address: {url} -> {final_url}"
                                                    );
                                                    return true;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    false
                }
                Criteria::ImageOnlyEmail {
                    max_text_length,
                    ignore_whitespace,
                    check_attachments,
                } => {
                    log::debug!("Checking for image-only email content");

                    let max_text = max_text_length.unwrap_or(50); // Default: allow up to 50 chars of text
                    let ignore_ws = ignore_whitespace.unwrap_or(true); // Default: ignore whitespace
                    let check_attach = check_attachments.unwrap_or(true); // Default: check attachments

                    if let Some(body) = &context.body {
                        // Check for MIME structure indicating large image attachments
                        let has_large_image_attachment = self.has_large_image_attachment(body);

                        // Check if email contains images (inline or attached)
                        let has_images = self.has_image_content(body) || has_large_image_attachment;

                        if !has_images {
                            log::debug!("No image content found in email");
                            return false;
                        }

                        // Extract text content (remove HTML tags and image references)
                        let text_content = self.extract_text_content(body, ignore_ws);

                        log::debug!(
                            "Extracted text content length: {} (max allowed: {})",
                            text_content.len(),
                            max_text
                        );
                        log::debug!(
                            "Text content: '{}'...",
                            text_content.chars().take(100).collect::<String>()
                        );

                        // Enhanced detection for image-heavy emails with minimal text
                        if check_attach && has_large_image_attachment {
                            // For emails with large image attachments, be more lenient with text
                            // but still flag if text is clearly minimal compared to image content
                            let adjusted_max_text = std::cmp::max(max_text, 200); // Allow up to 200 chars for decoy text

                            if text_content.len() <= adjusted_max_text {
                                // Check if the text content looks like decoy content
                                if self.is_likely_decoy_text(&text_content) {
                                    log::info!(
                                        "Image-heavy email with decoy text detected: {} chars of text, large image attachment present",
                                        text_content.len()
                                    );
                                    return true;
                                }
                            }
                        }

                        // Original logic: Check if text content is minimal
                        if text_content.len() <= max_text {
                            log::info!(
                                "Image-only email detected: {} chars of text, {} images found",
                                text_content.len(),
                                self.count_images(body)
                            );
                            return true;
                        }
                    }

                    false
                }
                Criteria::PhishingFreeEmailReplyTo {
                    free_email_domains,
                    allow_same_domain,
                } => {
                    log::debug!("Checking for free email reply-to vs different from domain");

                    let allow_same = allow_same_domain.unwrap_or(false);
                    let default_free_domains = vec![
                        "gmail.com".to_string(),
                        "yahoo.com".to_string(),
                        "hotmail.com".to_string(),
                        "outlook.com".to_string(),
                        "aol.com".to_string(),
                        "icloud.com".to_string(),
                        "protonmail.com".to_string(),
                        "mail.com".to_string(),
                        "yandex.com".to_string(),
                        "zoho.com".to_string(),
                    ];
                    let free_domains = free_email_domains.as_ref().unwrap_or(&default_free_domains);

                    let reply_to = self
                        .get_header_case_insensitive(&context.headers, "reply-to")
                        .or_else(|| self.get_header_case_insensitive(&context.headers, "Reply-To"));
                    let from_email = context.from_header.as_ref().or(context.sender.as_ref());

                    if let (Some(reply_to_raw), Some(from_email)) = (reply_to, from_email) {
                        // Extract email from reply-to header
                        if let Some(reply_to_email) = extract_email_from_header(reply_to_raw) {
                            // Extract domains
                            let from_domain = from_email.split('@').nth(1);
                            let reply_domain = reply_to_email.split('@').nth(1);

                            if let (Some(f_domain), Some(r_domain)) = (from_domain, reply_domain) {
                                let f_domain = f_domain.to_lowercase();
                                let r_domain = r_domain.to_lowercase();

                                // Check if reply-to is from a free email service
                                let is_free_email = free_domains.iter().any(|domain| {
                                    let domain_lower = domain.to_lowercase();
                                    r_domain == domain_lower
                                        || r_domain.ends_with(&format!(".{domain_lower}"))
                                });

                                if is_free_email {
                                    // Check if from domain is different
                                    if f_domain != r_domain {
                                        if !allow_same {
                                            log::info!("Free email reply-to detected: from '{f_domain}' but reply-to '{r_domain}'");
                                            return true;
                                        } else {
                                            // Check if they're not the same organization
                                            let f_base = f_domain
                                                .split('.')
                                                .next_back()
                                                .unwrap_or(&f_domain);
                                            let r_base = r_domain
                                                .split('.')
                                                .next_back()
                                                .unwrap_or(&r_domain);
                                            if f_base != r_base {
                                                log::info!("Free email reply-to detected: from '{f_domain}' but reply-to '{r_domain}'");
                                                return true;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    false
                }
                Criteria::ReplyToValidation {
                    timeout_seconds,
                    check_mx_record,
                } => {
                    log::debug!("Checking reply-to address DNS resolution");

                    let timeout = timeout_seconds.unwrap_or(5); // Default 5 second timeout
                    let check_mx = check_mx_record.unwrap_or(true); // Default: check MX records

                    let reply_to = self
                        .get_header_case_insensitive(&context.headers, "reply-to")
                        .or_else(|| self.get_header_case_insensitive(&context.headers, "Reply-To"));

                    if let Some(reply_to_raw) = reply_to {
                        // Extract email from reply-to header
                        if let Some(reply_to_email) = extract_email_from_header(reply_to_raw) {
                            // Extract domain from email
                            if let Some(domain) = reply_to_email.split('@').nth(1) {
                                log::debug!("Validating reply-to domain: {domain}");

                                // Check DNS resolution
                                let resolver = match self.dns_resolver().await {
                                    Some(resolver) => resolver,
                                    None => {
                                        log::warn!("No DNS resolver to check {domain}");
                                        return true; // Treat resolver failure as suspicious
                                    }
                                };

                                // Check A/AAAA records first
                                let lookup_future = resolver.lookup_ip(domain);
                                let timeout_future = tokio::time::timeout(
                                    Duration::from_secs(timeout),
                                    lookup_future,
                                );

                                let has_a_records = match timeout_future.await {
                                    Ok(Ok(response)) => {
                                        if let Some(ip) = response.iter().next() {
                                            log::debug!("Found IP for {domain}: {ip}");
                                            true
                                        } else {
                                            false
                                        }
                                    }
                                    Ok(Err(e)) => {
                                        log::debug!("A/AAAA lookup failed for {domain}: {e}");
                                        false
                                    }
                                    Err(_) => {
                                        log::debug!("A/AAAA lookup timed out for {domain}");
                                        false
                                    }
                                };

                                // Check MX records if enabled
                                let has_mx_records = if check_mx {
                                    use hickory_resolver::proto::rr::RecordType;
                                    let mx_future = resolver.lookup(domain, RecordType::MX);
                                    let mx_timeout_future = tokio::time::timeout(
                                        Duration::from_secs(timeout),
                                        mx_future,
                                    );

                                    match mx_timeout_future.await {
                                        Ok(Ok(response)) => {
                                            let has_mx = !response.answers().is_empty();
                                            if has_mx {
                                                log::debug!("Found MX records for {domain}");
                                            } else {
                                                log::debug!("No MX records found for {domain}");
                                            }
                                            has_mx
                                        }
                                        Ok(Err(e)) => {
                                            log::debug!("MX lookup failed for {domain}: {e}");
                                            false
                                        }
                                        Err(_) => {
                                            log::debug!("MX lookup timed out for {domain}");
                                            false
                                        }
                                    }
                                } else {
                                    true // Skip MX check if disabled
                                };

                                // Return true if validation fails (suspicious)
                                if !has_a_records && !has_mx_records {
                                    log::info!("Reply-to domain validation failed: {domain} has no A/AAAA or MX records");
                                    return true;
                                }

                                log::debug!("Reply-to domain validation passed for: {domain}");
                            }
                        }
                    }

                    false // No reply-to header or validation passed
                }
                Criteria::DomainAge {
                    max_age_days,
                    check_sender,
                    check_reply_to,
                    check_from_header,
                    timeout_seconds,
                    use_mock_data,
                } => {
                    log::debug!("Checking domain age (max_age_days: {max_age_days})");

                    let timeout = timeout_seconds.unwrap_or(10);
                    let use_mock = use_mock_data.unwrap_or(false);
                    let check_sender_flag = check_sender.unwrap_or(true);
                    let check_reply_to_flag = check_reply_to.unwrap_or(false);
                    let check_from_header_flag = check_from_header.unwrap_or(false);

                    // Share the engine's cache; mock data gets a separate one
                    let checker = if use_mock {
                        DomainAgeChecker::new(timeout, true)
                    } else {
                        self.domain_age_checker.with_timeout(timeout)
                    };
                    let mut domains_to_check = Vec::new();

                    // Collect domains to check based on configuration
                    if check_sender_flag {
                        if let Some(sender) = &context.sender {
                            if let Some(domain) = DomainAgeChecker::extract_domain(sender) {
                                domains_to_check.push(("sender", domain));
                            }
                        }
                    }

                    if check_from_header_flag {
                        if let Some(from_header) = &context.from_header {
                            if let Some(domain) = DomainAgeChecker::extract_domain(from_header) {
                                domains_to_check.push(("from_header", domain));
                            }
                        }
                    }

                    if check_reply_to_flag {
                        let reply_to = self
                            .get_header_case_insensitive(&context.headers, "reply-to")
                            .or_else(|| {
                                self.get_header_case_insensitive(&context.headers, "Reply-To")
                            });

                        if let Some(reply_to_raw) = reply_to {
                            if let Some(reply_to_email) = extract_email_from_header(reply_to_raw) {
                                if let Some(domain) =
                                    DomainAgeChecker::extract_domain(&reply_to_email)
                                {
                                    domains_to_check.push(("reply_to", domain));
                                }
                            }
                        }
                    }

                    log::debug!("Checking {} domains for age", domains_to_check.len());

                    // Check each domain - return true if ANY domain is young
                    for (source, domain) in domains_to_check {
                        // First check if domain exists to avoid expensive WHOIS lookups on non-existent domains
                        if !self.domain_exists(&domain).await {
                            log::debug!(
                                "Domain {domain} from {source} does not exist, skipping age check"
                            );
                            continue;
                        }

                        match checker.is_domain_young(&domain, *max_age_days).await {
                            Ok(is_young) => {
                                if is_young {
                                    log::info!(
                                        "Young domain detected: {domain} from {source} (≤ {max_age_days} days old)"
                                    );
                                    return true;
                                }
                                log::debug!(
                                    "Domain {domain} from {source} is older than {max_age_days} days"
                                );
                            }
                            Err(e) => {
                                log::warn!(
                                    "Failed to check age for domain {domain} from {source}: {e}"
                                );
                                // Continue checking other domains rather than failing
                            }
                        }
                    }

                    false // No young domains found
                }
                Criteria::InvalidUnsubscribeHeaders => {
                    log::debug!("Checking for invalid unsubscribe header combinations");

                    // Check if List-Unsubscribe-Post exists
                    let has_unsubscribe_post = self
                        .get_header_case_insensitive(&context.headers, "list-unsubscribe-post")
                        .or_else(|| {
                            self.get_header_case_insensitive(
                                &context.headers,
                                "List-Unsubscribe-Post",
                            )
                        })
                        .is_some();

                    // Check if List-Unsubscribe exists
                    let has_unsubscribe = self
                        .get_header_case_insensitive(&context.headers, "list-unsubscribe")
                        .or_else(|| {
                            self.get_header_case_insensitive(&context.headers, "List-Unsubscribe")
                        })
                        .is_some();

                    // RFC violation: List-Unsubscribe-Post without List-Unsubscribe
                    if has_unsubscribe_post && !has_unsubscribe {
                        log::info!("Invalid unsubscribe headers detected: List-Unsubscribe-Post present but List-Unsubscribe missing (RFC violation)");
                        return true;
                    }

                    // Also check for the specific spam pattern: List-Unsubscribe-Post: List-Unsubscribe=One-Click
                    if let Some(post_header) = self
                        .get_header_case_insensitive(&context.headers, "list-unsubscribe-post")
                        .or_else(|| {
                            self.get_header_case_insensitive(
                                &context.headers,
                                "List-Unsubscribe-Post",
                            )
                        })
                    {
                        if post_header.contains("List-Unsubscribe=One-Click") && !has_unsubscribe {
                            log::info!("Spam pattern detected: One-Click unsubscribe claim without actual unsubscribe mechanism");
                            return true;
                        }
                    }

                    false // Valid unsubscribe headers or no unsubscribe headers
                }
                Criteria::AttachmentOnlyEmail {
                    max_text_length,
                    ignore_whitespace,
                    suspicious_types,
                    min_attachment_size,
                    check_disposition,
                } => {
                    log::debug!("Checking for attachment-only email content");

                    let max_text = max_text_length.unwrap_or(100); // Default: allow up to 100 chars of text
                    let ignore_ws = ignore_whitespace.unwrap_or(true); // Default: ignore whitespace
                    let min_size = min_attachment_size.unwrap_or(10240); // Default: 10KB minimum
                    let check_disp = check_disposition.unwrap_or(true); // Default: check disposition headers
                    let default_types = vec![
                        "pdf".to_string(),
                        "doc".to_string(),
                        "docx".to_string(),
                        "xls".to_string(),
                        "xlsx".to_string(),
                    ];
                    let types = suspicious_types.as_ref().unwrap_or(&default_types);

                    if let Some(body) = &context.body {
                        // Check if email has suspicious attachments
                        let has_suspicious_attachments =
                            self.has_suspicious_attachments(body, types, min_size, check_disp);

                        if !has_suspicious_attachments {
                            log::debug!("No suspicious attachments found in email");
                            return false;
                        }

                        // Extract text content (remove attachments and MIME structure)
                        let text_content =
                            self.extract_text_content_excluding_attachments(body, ignore_ws);

                        log::debug!(
                            "Extracted text content length: {} (max allowed: {})",
                            text_content.len(),
                            max_text
                        );
                        log::debug!(
                            "Text content: '{}'...",
                            text_content.chars().take(100).collect::<String>()
                        );

                        // Check if text content is minimal
                        if text_content.len() <= max_text {
                            log::info!(
                                "Attachment-only email detected: {} chars of text, suspicious attachments found",
                                text_content.len()
                            );
                            return true;
                        }
                    }

                    false
                }
                Criteria::EmptyContentEmail {
                    max_text_length,
                    ignore_whitespace,
                    ignore_signatures,
                    require_empty_subject,
                    min_subject_length,
                    ignore_html_tags,
                } => {
                    log::debug!("Checking for empty content email");

                    let max_text = max_text_length.unwrap_or(10); // Default: allow up to 10 chars
                    let ignore_ws = ignore_whitespace.unwrap_or(true); // Default: ignore whitespace
                    let ignore_sigs = ignore_signatures.unwrap_or(true); // Default: ignore signatures
                    let require_empty_subj = require_empty_subject.unwrap_or(false); // Default: either empty subject OR body
                    let min_subj_len = min_subject_length.unwrap_or(3); // Default: subject needs 3+ chars to not be empty
                    let ignore_html = ignore_html_tags.unwrap_or(true); // Default: ignore HTML tags

                    // Check subject emptiness
                    let subject_empty = if let Some(subject) = &context.subject {
                        let cleaned_subject = if ignore_ws { subject.trim() } else { subject };
                        cleaned_subject.len() < min_subj_len
                    } else {
                        true // No subject = empty
                    };

                    // Check body emptiness
                    let body_empty = if let Some(body) = &context.body {
                        let text_content = self.extract_meaningful_text_content(
                            body,
                            ignore_ws,
                            ignore_sigs,
                            ignore_html,
                        );

                        log::debug!(
                            "Extracted meaningful text content length: {} (max allowed: {})",
                            text_content.len(),
                            max_text
                        );
                        log::debug!(
                            "Text content preview: '{}'",
                            text_content.chars().take(50).collect::<String>()
                        );

                        text_content.len() <= max_text
                    } else {
                        true // No body = empty
                    };

                    // Determine if email is empty based on requirements
                    let is_empty = if require_empty_subj {
                        subject_empty && body_empty // Both must be empty
                    } else {
                        subject_empty || body_empty // Either can be empty
                    };

                    if is_empty {
                        log::info!(
                            "Empty content email detected: subject_empty={subject_empty}, body_empty={body_empty}, require_both={require_empty_subj}"
                        );
                        return true;
                    }

                    false
                }
                Criteria::EmailServiceAbuse {
                    legitimate_services,
                    brand_keywords,
                    free_email_domains,
                    check_reply_to_mismatch,
                    check_brand_impersonation,
                    check_suspicious_subjects,
                } => {
                    log::debug!("Checking for email service abuse");

                    // Default legitimate email services
                    let default_services = vec![
                        "sendgrid.net",
                        "mailchimp.com",
                        "constantcontact.com",
                        "mailgun.net",
                        "amazonses.com",
                        "sparkpostmail.com",
                        "mandrill.com",
                        "postmarkapp.com",
                    ];
                    let services = if let Some(custom_services) = legitimate_services {
                        custom_services
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                    } else {
                        default_services
                    };

                    // Default brand keywords for impersonation detection
                    let default_brands = vec![
                        "ebay",
                        "paypal",
                        "amazon",
                        "microsoft",
                        "apple",
                        "google",
                        "facebook",
                        "netflix",
                        "spotify",
                        "adobe",
                        "dropbox",
                        "linkedin",
                        "twitter",
                        "instagram",
                        "whatsapp",
                        "bank",
                        "visa",
                        "mastercard",
                        "wells.fargo",
                        "chase",
                        "citibank",
                        "bofa",
                        "usbank",
                    ];
                    let brands = if let Some(custom_brands) = brand_keywords {
                        custom_brands.iter().map(|s| s.as_str()).collect::<Vec<_>>()
                    } else {
                        default_brands
                    };

                    // Default free email domains
                    let default_free_domains = vec![
                        "gmail.com",
                        "outlook.com",
                        "yahoo.com",
                        "hotmail.com",
                        "aol.com",
                        "protonmail.com",
                        "zoho.com",
                        "zohomail.com",
                        "icloud.com",
                    ];
                    let free_domains = if let Some(custom_domains) = free_email_domains {
                        custom_domains
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                    } else {
                        default_free_domains
                    };

                    let check_reply_mismatch = check_reply_to_mismatch.unwrap_or(true);
                    let check_brand_imp = check_brand_impersonation.unwrap_or(true);
                    let check_suspicious_subj = check_suspicious_subjects.unwrap_or(true);

                    // Step 1: Check if email is sent via legitimate email service
                    let mut uses_email_service = false;

                    // Check sender domain
                    if let Some(sender) = &context.sender {
                        for service in &services {
                            if sender.contains(service) {
                                uses_email_service = true;
                                log::debug!("Detected email service in sender: {service}");
                                break;
                            }
                        }
                    }

                    // Check Received headers for email service infrastructure
                    if !uses_email_service {
                        for (header_name, header_value) in &context.headers {
                            if header_name.to_lowercase() == "received" {
                                for service in &services {
                                    if header_value.to_lowercase().contains(service) {
                                        uses_email_service = true;
                                        log::debug!(
                                            "Detected email service in Received header: {service}"
                                        );
                                        break;
                                    }
                                }
                                if uses_email_service {
                                    break;
                                }
                            }
                        }
                    }

                    // Check X-Mailer or similar headers
                    if !uses_email_service {
                        if let Some(mailer) = &context.mailer {
                            for service in &services {
                                if mailer.to_lowercase().contains(service) {
                                    uses_email_service = true;
                                    log::debug!("Detected email service in mailer: {service}");
                                    break;
                                }
                            }
                        }
                    }

                    if !uses_email_service {
                        log::debug!("No legitimate email service detected");
                        return false;
                    }

                    let mut abuse_indicators = 0;

                    // Step 2: Check for brand impersonation in From header
                    if check_brand_imp {
                        if let Some(from_header) =
                            self.get_header_case_insensitive(&context.headers, "from")
                        {
                            let from_lower = from_header.to_lowercase();
                            for brand in &brands {
                                // Check for exact brand name or "my" prefix (myeBay, myPayPal, etc.)
                                if from_lower.contains(brand)
                                    || from_lower.contains(&format!("my{brand}"))
                                {
                                    abuse_indicators += 1;
                                    log::debug!(
                                        "Brand impersonation detected: {brand} in From header"
                                    );
                                    break;
                                }
                            }
                        }
                    }

                    // Step 3: Check for reply-to mismatch with free email domains
                    if check_reply_mismatch {
                        if let Some(reply_to) =
                            self.get_header_case_insensitive(&context.headers, "reply-to")
                        {
                            let reply_lower = reply_to.to_lowercase();
                            for free_domain in &free_domains {
                                if reply_lower.contains(free_domain) {
                                    abuse_indicators += 1;
                                    log::debug!("Free email reply-to detected: {free_domain}");
                                    break;
                                }
                            }
                        }
                    }

                    // Step 4: Check for suspicious subject patterns
                    if check_suspicious_subj {
                        if let Some(subject) = &context.subject {
                            let subject_lower = subject.to_lowercase();
                            let suspicious_patterns = [
                                "received.*message",
                                "new.*message",
                                "inbox.*message",
                                "notification",
                                "alert",
                                "verify",
                                "confirm",
                                "suspended",
                                "locked",
                                "expired",
                                "urgent",
                                "immediate",
                                "action required",
                                "final notice",
                                "you received",
                                "new inbox",
                            ];

                            for pattern in &suspicious_patterns {
                                if subject_lower.contains(pattern) {
                                    abuse_indicators += 1;
                                    log::debug!("Suspicious subject pattern detected: {pattern}");
                                    break;
                                }
                            }
                        }
                    }

                    // Require at least 2 abuse indicators for a match
                    let is_abuse = abuse_indicators >= 2;

                    if is_abuse {
                        log::info!(
                            "Email service abuse detected: {abuse_indicators} indicators found (service detected, brand_impersonation={check_brand_imp}, reply_mismatch={check_reply_mismatch}, suspicious_subject={check_suspicious_subj})"
                        );
                    }

                    is_abuse
                }
                Criteria::GoogleGroupsAbuse {
                    suspicious_domains,
                    reward_keywords,
                    suspicious_sender_names,
                    check_domain_reputation,
                    check_reward_subjects,
                    check_suspicious_senders,
                    min_indicators,
                } => {
                    log::debug!("Checking for Google Groups abuse");

                    // First, verify this is actually a Google Groups email
                    let mut is_google_groups = false;

                    // Check for Google Groups indicators
                    for (header_name, header_value) in &context.headers {
                        let header_lower = header_name.to_lowercase();
                        let value_lower = header_value.to_lowercase();

                        if (header_lower == "list-id" && value_lower.contains("groups.google.com"))
                            || (header_lower == "x-google-group-id")
                            || (header_lower == "precedence" && value_lower == "list")
                            || (header_lower == "mailing-list" && value_lower.contains("list "))
                            || (header_lower == "received"
                                && value_lower.contains("groups.google.com"))
                        {
                            is_google_groups = true;
                            log::debug!(
                                "Google Groups infrastructure detected in header: {header_name}"
                            );
                            break;
                        }
                    }

                    if !is_google_groups {
                        log::debug!("No Google Groups infrastructure detected");
                        return false;
                    }

                    // Default suspicious domain patterns
                    let default_suspicious_domains = vec![
                        // Suspicious TLDs
                        "*.tk",
                        "*.ml",
                        "*.ga",
                        "*.cf",
                        "*.top",
                        "*.click",
                        "*.download",
                        "*.loan",
                        "*.racing",
                        "*.review",
                        "*.science",
                        "*.work",
                        "*.party",
                        "*.date",
                        "*.stream",
                        "*.trade",
                        "*.bid",
                        "*.win",
                        "*.cricket",
                        "*.accountant",
                        "*.faith",
                        "*.men",
                        "*.gq",
                        "*.xyz",
                        "*.info",
                        "*.biz",
                        // Random domain patterns
                        "*texas.com",
                        "*texas.net",
                        "*texas.org",
                        // Generic service patterns
                        "service.*",
                        "support.*",
                        "noreply.*",
                        "info.*",
                        "admin.*",
                    ];
                    let domains = if let Some(custom_domains) = suspicious_domains {
                        custom_domains
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                    } else {
                        default_suspicious_domains
                    };

                    // Default reward/prize keywords
                    let default_reward_keywords = vec![
                        "reward",
                        "prize",
                        "winner",
                        "congratulations",
                        "expires",
                        "urgent",
                        "limited time",
                        "act now",
                        "claim now",
                        "free gift",
                        "emergency kit",
                        "car kit",
                        "bonus",
                        "cash",
                        "money",
                        "lottery",
                        "sweepstakes",
                        "selected",
                        "chosen",
                        "exclusive",
                        "special offer",
                    ];
                    let rewards = if let Some(custom_rewards) = reward_keywords {
                        custom_rewards
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                    } else {
                        default_reward_keywords
                    };

                    // Default suspicious sender name patterns
                    let default_suspicious_senders = vec![
                        "confirmation required",
                        "urgent",
                        "important",
                        "admin",
                        "service",
                        "support",
                        "noreply",
                        "notification",
                        "alert",
                        "system",
                        "automated",
                    ];
                    let sender_names = if let Some(custom_senders) = suspicious_sender_names {
                        custom_senders
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                    } else {
                        default_suspicious_senders
                    };

                    let check_domain_rep = check_domain_reputation.unwrap_or(true);
                    let check_reward_subj = check_reward_subjects.unwrap_or(true);
                    let check_suspicious_send = check_suspicious_senders.unwrap_or(true);
                    let min_indicators_required = min_indicators.unwrap_or(2);

                    let mut abuse_indicators = 0;

                    // Check for suspicious domain patterns
                    if check_domain_rep {
                        if let Some(sender) = &context.sender {
                            let sender_lower = sender.to_lowercase();
                            for domain_pattern in &domains {
                                // Convert wildcard patterns to regex-like matching
                                let pattern_check =
                                    if let Some(suffix) = domain_pattern.strip_prefix('*') {
                                        sender_lower.contains(suffix)
                                    } else if let Some(prefix) = domain_pattern.strip_suffix('*') {
                                        sender_lower.contains(prefix)
                                    } else {
                                        sender_lower.contains(domain_pattern)
                                    };

                                if pattern_check {
                                    abuse_indicators += 1;
                                    log::debug!("Suspicious domain pattern detected: {domain_pattern} in {sender}");
                                    break;
                                }
                            }
                        }
                    }

                    // Check for reward/prize subjects
                    if check_reward_subj {
                        if let Some(subject) = &context.subject {
                            let subject_lower = subject.to_lowercase();
                            for reward_keyword in &rewards {
                                if subject_lower.contains(reward_keyword) {
                                    abuse_indicators += 1;
                                    log::debug!("Reward/prize keyword detected: {reward_keyword} in subject");
                                    break;
                                }
                            }
                        }
                    }

                    // Check for suspicious sender names
                    if check_suspicious_send {
                        if let Some(from_header) =
                            self.get_header_case_insensitive(&context.headers, "from")
                        {
                            let from_lower = from_header.to_lowercase();
                            for sender_pattern in &sender_names {
                                if from_lower.contains(sender_pattern) {
                                    abuse_indicators += 1;
                                    log::debug!("Suspicious sender name detected: {sender_pattern} in From header");
                                    break;
                                }
                            }
                        }
                    }

                    // Check if we have enough indicators for abuse
                    let is_abuse = abuse_indicators >= min_indicators_required;

                    if is_abuse {
                        log::info!(
                            "Google Groups abuse detected: {abuse_indicators} indicators found (min required: {min_indicators_required})"
                        );
                    }

                    is_abuse
                }
                Criteria::SenderSpoofingExtortion {
                    extortion_keywords,
                    check_sender_recipient_match,
                    check_external_source,
                    check_missing_authentication,
                    require_extortion_content,
                    min_indicators,
                } => {
                    log::debug!("Checking for sender spoofing extortion");

                    // First, check if this is from a legitimate email service
                    let legitimate_email_services = vec![
                        "sparkpostmail.com",
                        "sendgrid.net",
                        "mailchimp.com",
                        "constantcontact.com",
                        "mailgun.net",
                        "amazonses.com",
                        "mandrill.com",
                        "postmarkapp.com",
                        "mailersend.net",
                        "sendinblue.com",
                        "campaignmonitor.com",
                        "aweber.com",
                        "getresponse.com",
                        "convertkit.com",
                        "activecampaign.com",
                    ];

                    // Check if email is from legitimate email service
                    let mut is_legitimate_service = false;

                    // Check sender domain
                    if let Some(sender) = &context.sender {
                        for service in &legitimate_email_services {
                            if sender.contains(service) {
                                is_legitimate_service = true;
                                log::debug!(
                                    "Legitimate email service detected in sender: {service}"
                                );
                                break;
                            }
                        }
                    }

                    // Check Received headers for email service infrastructure
                    if !is_legitimate_service {
                        for (header_name, header_value) in &context.headers {
                            if header_name.to_lowercase() == "received" {
                                for service in &legitimate_email_services {
                                    if header_value.to_lowercase().contains(service) {
                                        is_legitimate_service = true;
                                        log::debug!("Legitimate email service detected in Received header: {service}");
                                        break;
                                    }
                                }
                                if is_legitimate_service {
                                    break;
                                }
                            }
                        }
                    }

                    // Skip extortion detection for legitimate services
                    if is_legitimate_service {
                        log::debug!("Skipping extortion detection for legitimate email service");
                        return false;
                    }

                    // For emails that might be forwarded/rewritten, require stronger evidence
                    let mut requires_stronger_evidence = false;

                    // Check for Gmail forwarding patterns (common source of false positives)
                    if let Some(sender) = &context.sender {
                        if sender.contains("@gmail.com")
                            && sender.contains("+")
                            && sender.contains("=")
                        {
                            requires_stronger_evidence = true;
                            log::debug!(
                                "Gmail forwarding pattern detected, requiring stronger evidence"
                            );
                        }
                    }

                    // Check for legitimate newsletter/service patterns in subject
                    if let Some(subject) = &context.subject {
                        let subject_lower = subject.to_lowercase();
                        let newsletter_patterns = vec![
                            "newsletter",
                            "digest",
                            "update",
                            "news",
                            "weekly",
                            "daily",
                            "monthly",
                            "subscription",
                            "unsubscribe",
                            "well:",
                            "breaking:",
                            "alert:",
                            "briefing",
                        ];

                        for pattern in &newsletter_patterns {
                            if subject_lower.contains(pattern) {
                                requires_stronger_evidence = true;
                                log::debug!("Newsletter pattern detected in subject: {pattern}");
                                break;
                            }
                        }
                    }

                    // Default extortion keywords
                    let default_extortion_keywords = vec![
                        // Payment/money terms
                        "payment",
                        "pay now",
                        "send money",
                        "transfer funds",
                        "waiting for payment",
                        "payment due",
                        "overdue payment",
                        "final payment",
                        "immediate payment",
                        // Cryptocurrency terms
                        "bitcoin",
                        "btc",
                        "cryptocurrency",
                        "crypto",
                        "wallet",
                        "blockchain",
                        "digital currency",
                        "virtual currency",
                        "crypto wallet",
                        "bitcoin address",
                        // Blackmail/extortion terms
                        "blackmail",
                        "extortion",
                        "compromising",
                        "embarrassing",
                        "adult content",
                        "intimate video",
                        "private video",
                        "webcam",
                        "recording",
                        "footage",
                        "screenshots",
                        "photos",
                        "images",
                        "evidence",
                        "proof",
                        "masturbat",
                        // Threat terms
                        "expose",
                        "reveal",
                        "publish",
                        "share",
                        "distribute",
                        "send to contacts",
                        "family and friends",
                        "social media",
                        "facebook",
                        "instagram",
                        "twitter",
                        // Urgency terms
                        "24 hours",
                        "48 hours",
                        "deadline",
                        "expires",
                        "time limit",
                        "act now",
                        "immediate action",
                        "urgent",
                        "final warning",
                        "last chance",
                    ];
                    let keywords = if let Some(custom_keywords) = extortion_keywords {
                        custom_keywords
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                    } else {
                        default_extortion_keywords
                    };

                    let check_sender_match = check_sender_recipient_match.unwrap_or(true);
                    let check_external = check_external_source.unwrap_or(true);
                    let check_auth = check_missing_authentication.unwrap_or(true);
                    let require_extortion = require_extortion_content.unwrap_or(true);
                    let min_indicators_required = min_indicators.unwrap_or(2);

                    let mut extortion_indicators = 0;

                    // Check if sender and recipient match (spoofing indicator)
                    if check_sender_match {
                        let sender_email = self.extract_email_address(&context.sender);
                        let mut recipient_match = false;

                        // Check against all recipients
                        for recipient in &context.recipients {
                            let recipient_email =
                                self.extract_email_address(&Some(recipient.clone()));
                            if let (Some(sender), Some(recipient)) =
                                (&sender_email, &recipient_email)
                            {
                                if sender == recipient {
                                    recipient_match = true;
                                    log::debug!(
                                        "Sender-recipient match detected: {} -> {}",
                                        sender,
                                        recipient
                                    );
                                    break;
                                }
                            }
                        }

                        // Also check From header against To header
                        if !recipient_match {
                            if let (Some(from_header), Some(to_header)) = (
                                self.get_header_case_insensitive(&context.headers, "from"),
                                self.get_header_case_insensitive(&context.headers, "to"),
                            ) {
                                let from_email = self.extract_email_from_header(from_header);
                                let to_email = self.extract_email_from_header(to_header);
                                if let (Some(from), Some(to)) = (&from_email, &to_email) {
                                    if from == to {
                                        recipient_match = true;
                                        log::debug!(
                                            "From-To header match detected: {} -> {}",
                                            from,
                                            to
                                        );
                                    }
                                }
                            }
                        }

                        if recipient_match {
                            extortion_indicators += 1;
                        }
                    }

                    // Check for extortion content in subject and body
                    if require_extortion {
                        let mut has_extortion_content = false;

                        // Check subject
                        if let Some(subject) = &context.subject {
                            let subject_lower = subject.to_lowercase();
                            for keyword in &keywords {
                                if subject_lower.contains(keyword) {
                                    has_extortion_content = true;
                                    log::debug!("Extortion keyword detected in subject: {keyword}");
                                    break;
                                }
                            }
                        }

                        // Check body if subject didn't match
                        if !has_extortion_content {
                            if let Some(body) = &context.body {
                                let body_lower = body.to_lowercase();
                                for keyword in &keywords {
                                    if body_lower.contains(keyword) {
                                        has_extortion_content = true;
                                        log::debug!(
                                            "Extortion keyword detected in body: {keyword}"
                                        );
                                        break;
                                    }
                                }
                            }
                        }

                        if has_extortion_content {
                            extortion_indicators += 1;
                        }
                    }

                    // Check for external/suspicious source
                    if check_external {
                        let mut is_external_source = false;

                        // Look for direct IP connections in Received headers
                        for (header_name, header_value) in &context.headers {
                            if header_name.to_lowercase() == "received" {
                                // Check for IP addresses in square brackets [x.x.x.x]
                                if header_value.contains("[") && header_value.contains("]") {
                                    // Extract IP pattern
                                    if let Some(start) = header_value.find('[') {
                                        if let Some(end) = header_value.find(']') {
                                            let ip_part = &header_value[start + 1..end];
                                            // Check if it looks like an IP address
                                            if ip_part.matches('.').count() == 3
                                                && ip_part
                                                    .chars()
                                                    .all(|c| c.is_ascii_digit() || c == '.')
                                            {
                                                // Check if it's a private IP range
                                                let is_private = self.is_private_ip(ip_part);
                                                if !is_private {
                                                    is_external_source = true;
                                                    log::debug!(
                                                        "External IP source detected: {ip_part}"
                                                    );
                                                    break;
                                                } else {
                                                    log::debug!("Private IP detected, not flagging as external: {ip_part}");
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if is_external_source {
                            extortion_indicators += 1;
                        }
                    }

                    // Check for missing or failed DKIM authentication using unified API
                    if check_auth {
                        // Check authentication results
                        // Check for missing or failed DKIM authentication using unified API
                        let dkim = context.dkim_verification_readonly();
                        let missing_auth = match dkim.auth_status {
                            crate::dkim_verification::DkimAuthStatus::Pass => false,
                            crate::dkim_verification::DkimAuthStatus::Fail(_)
                            | crate::dkim_verification::DkimAuthStatus::TempError
                            | crate::dkim_verification::DkimAuthStatus::PermError
                            | crate::dkim_verification::DkimAuthStatus::None => {
                                log::debug!(
                                    "Missing/failed DKIM authentication detected: {:?}",
                                    dkim.auth_status
                                );
                                true
                            }
                        };

                        if missing_auth {
                            extortion_indicators += 1;
                        }
                    }

                    // Check if we have enough indicators for extortion
                    let required_indicators = if requires_stronger_evidence {
                        min_indicators_required + 1 // Require one additional indicator
                    } else {
                        min_indicators_required
                    };

                    let is_extortion = extortion_indicators >= required_indicators;

                    if is_extortion {
                        log::info!(
                            "Sender spoofing extortion detected: {extortion_indicators} indicators found (required: {required_indicators}, stronger evidence: {requires_stronger_evidence})"
                        );
                    } else if requires_stronger_evidence
                        && extortion_indicators >= min_indicators_required
                    {
                        log::debug!(
                            "Potential extortion detected but requires stronger evidence: {extortion_indicators} indicators (need {required_indicators})"
                        );
                    }

                    is_extortion
                }
                Criteria::DocuSignAbuse {
                    check_reply_to_mismatch,
                    check_panic_subjects,
                    check_suspicious_encoding,
                    min_indicators,
                } => {
                    log::debug!("Checking for DocuSign infrastructure abuse");

                    // Check if this is actually from DocuSign infrastructure
                    let mut is_docusign_infrastructure = false;

                    // Check sender domain
                    if let Some(sender) = &context.sender {
                        log::debug!("Checking sender: {sender}");
                        if sender.contains("@eumail.docusign.net")
                            || sender.contains("@docusign.net")
                        {
                            is_docusign_infrastructure = true;
                            log::debug!("DocuSign infrastructure detected in sender: {sender}");
                        }
                    }

                    // Check Received headers for DocuSign infrastructure
                    if !is_docusign_infrastructure {
                        for (header_name, header_value) in &context.headers {
                            if header_name.to_lowercase() == "received" {
                                log::debug!("Checking received header: {header_value}");
                                if header_value.contains("docusign.net")
                                    || header_value.contains("eumail.docusign.net")
                                {
                                    is_docusign_infrastructure = true;
                                    log::debug!(
                                        "DocuSign infrastructure detected in Received header"
                                    );
                                    break;
                                }
                            }
                        }
                    }

                    log::debug!("DocuSign infrastructure detected: {is_docusign_infrastructure}");

                    // Skip detection if not from DocuSign infrastructure
                    if !is_docusign_infrastructure {
                        log::debug!(
                            "Not from DocuSign infrastructure, skipping DocuSign abuse detection"
                        );
                        return false;
                    }

                    let check_reply_mismatch = check_reply_to_mismatch.unwrap_or(true);
                    let check_panic = check_panic_subjects.unwrap_or(true);
                    let check_encoding = check_suspicious_encoding.unwrap_or(true);
                    let min_indicators_required = min_indicators.unwrap_or(2) as usize;

                    let mut abuse_indicators = 0;

                    // Check for reply-to domain mismatch
                    if check_reply_mismatch {
                        if let Some(reply_to) =
                            self.get_header_case_insensitive(&context.headers, "reply-to")
                        {
                            log::debug!("Found reply-to header: {reply_to}");
                            let reply_email = self.extract_email_from_header(reply_to);
                            log::debug!("Extracted reply email: {reply_email:?}");
                            if let Some(email) = reply_email {
                                // Check if reply-to is not a DocuSign domain
                                if !email.contains("@docusign.net")
                                    && !email.contains("@eumail.docusign.net")
                                {
                                    log::debug!("Reply-to is not DocuSign domain: {email}");
                                    // Check for suspicious reply-to patterns
                                    let suspicious_patterns = vec![
                                        // Random usernames with numbers
                                        r"^[a-z]+\d+@",
                                        // Suspicious domains
                                        r"@.*\.awesome\d+\.com$",
                                        r"@ysl\.",
                                        // Free email services (common in phishing)
                                        r"@(gmail|outlook|yahoo|hotmail|aol)\.(com|net)$",
                                    ];

                                    for pattern in &suspicious_patterns {
                                        if let Ok(regex) = crate::cached_regex(pattern) {
                                            if regex.is_match(&email) {
                                                abuse_indicators += 1;
                                                log::debug!("Suspicious reply-to pattern detected: {email} matches {pattern}");
                                                break;
                                            }
                                        }
                                    }
                                } else {
                                    log::debug!("Reply-to is DocuSign domain, skipping: {email}");
                                }
                            } else {
                                log::debug!("Could not extract email from reply-to header");
                            }
                        } else {
                            log::debug!("No reply-to header found");
                        }
                    }

                    // Check for panic/urgent subjects
                    if check_panic {
                        if let Some(subject) = &context.subject {
                            let subject_lower = subject.to_lowercase();
                            let panic_keywords = vec![
                                "verify now",
                                "payment suspended",
                                "account suspended",
                                "urgent verification",
                                "immediate action",
                                "verify immediately",
                                "suspended for verification",
                                "security center",
                                "action required",
                                "verify your account",
                                "payment failed",
                                "account locked",
                                "verify payment",
                            ];

                            for keyword in &panic_keywords {
                                if subject_lower.contains(keyword) {
                                    abuse_indicators += 1;
                                    log::debug!("Panic subject keyword detected: {keyword}");
                                    break;
                                }
                            }
                        }
                    }

                    // Check for suspicious base64 encoding in From header
                    if check_encoding {
                        if let Some(from_header) =
                            self.get_header_case_insensitive(&context.headers, "from")
                        {
                            // Check for base64 encoded content with suspicious patterns
                            if from_header.contains("=?utf-8?B?") {
                                // Decode and check for suspicious content
                                let decoded = crate::milter::decode_mime_header(from_header);
                                let decoded_lower = decoded.to_lowercase();

                                // Look for suspicious encoded content
                                let suspicious_encoded = vec![
                                    "remediation unit",
                                    "security center",
                                    "verification unit",
                                    "compliance team",
                                    "fraud prevention",
                                    "account security",
                                ];

                                for pattern in &suspicious_encoded {
                                    if decoded_lower.contains(pattern) {
                                        abuse_indicators += 1;
                                        log::debug!("Suspicious base64 encoded From header detected: {pattern}");
                                        break;
                                    }
                                }

                                // Also check for unusual characters that might indicate obfuscation
                                if decoded.chars().any(|c| !c.is_ascii() && !c.is_whitespace()) {
                                    // Contains non-ASCII characters that might be used for obfuscation
                                    if decoded.len() > 20 {
                                        // Only flag if substantial content
                                        abuse_indicators += 1;
                                        log::debug!("Suspicious non-ASCII characters in encoded From header");
                                    }
                                }
                            }
                        }
                    }

                    let is_abuse = abuse_indicators >= min_indicators_required;

                    if is_abuse {
                        log::info!(
                            "DocuSign infrastructure abuse detected: {abuse_indicators} indicators found (min required: {min_indicators_required})"
                        );
                    } else {
                        log::debug!(
                            "DocuSign abuse indicators insufficient: {abuse_indicators} found (need {min_indicators_required})"
                        );
                    }

                    is_abuse
                }
                Criteria::DkimAnalysis {
                    require_signature,
                    check_domain_mismatch,
                    detect_spoofing,
                    brand_domains,
                    suspicious_domains,
                } => {
                    log::debug!("Checking DKIM analysis");

                    let require_sig = require_signature.unwrap_or(true);
                    let check_mismatch = check_domain_mismatch.unwrap_or(true);
                    let suspicious_list = suspicious_domains
                        .as_ref()
                        .map(|v| v.as_slice())
                        .unwrap_or(&[]);

                    let mut auth_failure_indicators = 0;
                    let dkim = context.dkim_verification_readonly();

                    // Check for DKIM signature presence using unified API
                    let has_domainkey_signature =
                        context.headers.contains_key("domainkey-signature");

                    if require_sig && !dkim.has_signature && !has_domainkey_signature {
                        auth_failure_indicators += 1;
                        log::debug!("No DKIM or DomainKey signatures found");
                    }

                    // Check for domain mismatch in DKIM signature using unified API
                    if check_mismatch && dkim.has_signature {
                        if let crate::dkim_verification::DomainAlignment::Misaligned {
                            dkim_domain,
                            sender_domain,
                        } = &dkim.domain_alignment
                        {
                            auth_failure_indicators += 1;
                            log::debug!(
                                "DKIM domain mismatch: signature={}, sender={}",
                                dkim_domain,
                                sender_domain
                            );
                        }
                    }

                    // Check for suspicious domains in DKIM signature using unified API
                    if !dkim.domains.is_empty() {
                        for dkim_domain in &dkim.domains {
                            for suspicious in suspicious_list {
                                if dkim_domain.contains(suspicious) {
                                    auth_failure_indicators += 1;
                                    log::debug!(
                                        "Suspicious domain in DKIM signature: {}",
                                        dkim_domain
                                    );
                                    break;
                                }
                            }
                        }
                    }

                    // Check for multi-domain DKIM spoofing
                    if detect_spoofing.unwrap_or(false) {
                        if let Some(brands) = brand_domains {
                            if self.detect_multi_domain_spoofing(context, brands).await {
                                auth_failure_indicators += 1;
                                log::debug!("Multi-domain DKIM spoofing detected");
                            }
                        }
                    }

                    let has_auth_failure = auth_failure_indicators > 0;

                    if has_auth_failure {
                        log::debug!(
                            "DKIM authentication failure detected: {} indicators",
                            auth_failure_indicators
                        );
                    }

                    has_auth_failure
                }
                Criteria::LanguageGeographyMismatch {
                    domain_pattern,
                    content_pattern,
                    ..
                } => {
                    log::debug!("Checking language/geography mismatch");

                    // Get sender domain
                    let sender_domain = extract_sender_domain(context).unwrap_or_default();

                    // Check if domain matches the pattern
                    if let Some(domain_regex) = self.compiled_patterns.get(domain_pattern) {
                        if domain_regex.is_match(&sender_domain) {
                            // Check if content matches the language pattern
                            let combined_text = format!(
                                "{} {}",
                                context.subject.as_deref().unwrap_or(""),
                                context.body.as_deref().unwrap_or("")
                            );
                            if let Some(content_regex) = self.compiled_patterns.get(content_pattern)
                            {
                                let is_match = content_regex.is_match(&combined_text);
                                log::debug!(
                                    "Language/geography mismatch check: domain={}, match={}",
                                    sender_domain,
                                    is_match
                                );
                                return is_match;
                            }
                        }
                    }
                    false
                }
                Criteria::MixedScriptDetection {
                    suspicious_combinations,
                    threshold,
                } => {
                    log::debug!("Checking mixed script detection");

                    let combined_text = format!(
                        "{} {}",
                        context.subject.as_deref().unwrap_or(""),
                        context.body.as_deref().unwrap_or("")
                    );
                    let mut detected_combinations = 0;

                    let has_latin = combined_text.chars().any(|c| c.is_ascii_alphabetic());
                    let has_cyrillic = combined_text
                        .chars()
                        .any(|c| matches!(c, '\u{0400}'..='\u{04FF}'));
                    let has_arabic = combined_text
                        .chars()
                        .any(|c| matches!(c, '\u{0600}'..='\u{06FF}'));
                    let has_cjk = combined_text.chars().any(|c| matches!(c, '\u{4E00}'..='\u{9FFF}' | '\u{3040}'..='\u{309F}' | '\u{30A0}'..='\u{30FF}' | '\u{AC00}'..='\u{D7AF}'));

                    for combination in suspicious_combinations {
                        match combination.as_str() {
                            "latin_cyrillic" if has_latin && has_cyrillic => {
                                detected_combinations += 1
                            }
                            "latin_arabic" if has_latin && has_arabic => detected_combinations += 1,
                            "latin_cjk_excessive" if has_latin && has_cjk => {
                                let latin_count = combined_text
                                    .chars()
                                    .filter(|c| c.is_ascii_alphabetic())
                                    .count();
                                let cjk_count = combined_text.chars().filter(|c| matches!(*c, '\u{4E00}'..='\u{9FFF}' | '\u{3040}'..='\u{309F}' | '\u{30A0}'..='\u{30FF}' | '\u{AC00}'..='\u{D7AF}')).count();
                                if latin_count > 10 && cjk_count > 10 {
                                    detected_combinations += 1;
                                }
                            }
                            _ => {}
                        }
                    }

                    let is_suspicious = detected_combinations >= *threshold;
                    log::debug!(
                        "Mixed script detection: combinations={}, threshold={}, suspicious={}",
                        detected_combinations,
                        threshold,
                        is_suspicious
                    );
                    is_suspicious
                }
                Criteria::BrandImpersonation {
                    brand_name: _,
                    subject_patterns,
                    sender_patterns,
                    body_patterns,
                    legitimate_domains,
                    require_auth_failure,
                    suspicious_tlds: _,
                } => {
                    // Check if brand is mentioned in subject, sender, or body
                    let mut brand_mentioned = false;

                    // Check subject patterns
                    if let Some(patterns) = subject_patterns {
                        if let Some(subject) = &context.subject {
                            for pattern in patterns {
                                if let Some(regex) = self.compiled_patterns.get(pattern) {
                                    if regex.is_match(subject) {
                                        brand_mentioned = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    // Check sender patterns
                    if !brand_mentioned {
                        if let Some(patterns) = sender_patterns {
                            // Check envelope sender
                            if let Some(sender) = &context.sender {
                                for pattern in patterns {
                                    if let Some(regex) = self.compiled_patterns.get(pattern) {
                                        if regex.is_match(sender) {
                                            brand_mentioned = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            // Also check From header (includes display name)
                            if !brand_mentioned {
                                if let Some(from_header) = &context.from_header {
                                    for pattern in patterns {
                                        if let Some(regex) = self.compiled_patterns.get(pattern) {
                                            if regex.is_match(from_header) {
                                                brand_mentioned = true;
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Check body patterns
                    if !brand_mentioned {
                        if let Some(patterns) = body_patterns {
                            if let Some(body) = &context.body {
                                for pattern in patterns {
                                    if let Some(regex) = self.compiled_patterns.get(pattern) {
                                        if regex.is_match(body) {
                                            brand_mentioned = true;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if !brand_mentioned {
                        return false;
                    }

                    // Check if sender is from legitimate domain
                    let mut is_legitimate = false;

                    // Check envelope sender domain
                    if let Some(sender) = &context.sender {
                        if let Some(domain) = sender.split('@').nth(1) {
                            for legitimate_domain in legitimate_domains {
                                if domain.eq_ignore_ascii_case(legitimate_domain) {
                                    is_legitimate = true;
                                    break;
                                }
                            }
                        }
                    }

                    // Also check From header email domain
                    if !is_legitimate {
                        if let Some(from_header) = &context.from_header {
                            // Extract email from "Display Name <email@domain.com>" format
                            let email = if from_header.contains('<') && from_header.contains('>') {
                                from_header
                                    .split('<')
                                    .nth(1)
                                    .and_then(|s| s.split('>').next())
                                    .unwrap_or(from_header)
                            } else {
                                from_header
                            };

                            if let Some(domain) = email.split('@').nth(1) {
                                for legitimate_domain in legitimate_domains {
                                    if domain.eq_ignore_ascii_case(legitimate_domain) {
                                        is_legitimate = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    if is_legitimate {
                        return false; // Legitimate sender
                    }

                    // Check authentication failure if required
                    if require_auth_failure.unwrap_or(false) {
                        let auth_failed = context
                            .headers
                            .get("authentication-results")
                            .map(|auth| {
                                auth.contains("spf=fail")
                                    || auth.contains("dkim=fail")
                                    || auth.contains("dmarc=fail")
                            })
                            .unwrap_or(false);
                        if !auth_failed {
                            return false;
                        }
                    }

                    true
                }
                Criteria::EmailInfrastructure {
                    infrastructure_type: _,
                    domains,
                    tld_patterns,
                    check_sender,
                    check_reply_to,
                    require_auth_failure,
                    exclude_legitimate: _,
                } => {
                    let mut infrastructure_detected = false;

                    // Check sender domain if enabled
                    if check_sender.unwrap_or(true) {
                        if let Some(sender) = &context.sender {
                            if let Some(sender_domain) = sender.split('@').nth(1) {
                                // Check specific domains
                                if let Some(domain_list) = domains {
                                    for domain in domain_list {
                                        if sender_domain.eq_ignore_ascii_case(domain) {
                                            infrastructure_detected = true;
                                            break;
                                        }
                                    }
                                }

                                // Check TLD patterns
                                if !infrastructure_detected {
                                    if let Some(patterns) = tld_patterns {
                                        for pattern in patterns {
                                            if let Some(regex) = self.compiled_patterns.get(pattern)
                                            {
                                                if regex.is_match(sender) {
                                                    infrastructure_detected = true;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Check reply-to domain if enabled
                    if !infrastructure_detected && check_reply_to.unwrap_or(false) {
                        if let Some(reply_to) =
                            self.get_header_case_insensitive(&context.headers, "reply-to")
                        {
                            if let Some(reply_domain) = reply_to.split('@').nth(1) {
                                // Check specific domains
                                if let Some(domain_list) = domains {
                                    for domain in domain_list {
                                        if reply_domain.eq_ignore_ascii_case(domain) {
                                            infrastructure_detected = true;
                                            break;
                                        }
                                    }
                                }

                                // Check TLD patterns
                                if !infrastructure_detected {
                                    if let Some(patterns) = tld_patterns {
                                        for pattern in patterns {
                                            if let Some(regex) = self.compiled_patterns.get(pattern)
                                            {
                                                if regex.is_match(reply_to) {
                                                    infrastructure_detected = true;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if !infrastructure_detected {
                        return false;
                    }

                    // Check authentication failure if required
                    if require_auth_failure.unwrap_or(false) {
                        let auth_failed = context
                            .headers
                            .get("authentication-results")
                            .map(|auth| {
                                auth.contains("spf=fail")
                                    || auth.contains("dkim=fail")
                                    || auth.contains("dmarc=fail")
                            })
                            .unwrap_or(false);
                        if !auth_failed {
                            return false;
                        }
                    }

                    true
                }
                Criteria::FreeEmailProvider {
                    check_sender,
                    check_reply_to,
                } => {
                    let check_sender = check_sender.unwrap_or(true);
                    let check_reply_to = check_reply_to.unwrap_or(false);

                    // Get free email providers from TOML config
                    let free_providers = if let Some(toml_config) = &self.toml_config {
                        if let Some(domain_classifications) = &toml_config.domain_classifications {
                            domain_classifications.free_email_providers.as_ref()
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    if let Some(providers) = free_providers {
                        // Check sender domain
                        if check_sender {
                            if let Some(sender) = &context.sender {
                                if let Some(domain) = sender.split('@').nth(1) {
                                    if providers.iter().any(|p| domain.eq_ignore_ascii_case(p)) {
                                        return true;
                                    }
                                }
                            }
                        }

                        // Check reply-to domain
                        if check_reply_to {
                            if let Some(reply_to) =
                                self.get_header_case_insensitive(&context.headers, "reply-to")
                            {
                                if let Some(domain) = reply_to.split('@').nth(1) {
                                    if providers.iter().any(|p| domain.eq_ignore_ascii_case(p)) {
                                        return true;
                                    }
                                }
                            }
                        }
                    }
                    false
                }
                Criteria::And { criteria } => {
                    for c in criteria {
                        if !self.evaluate_criteria(c, context).await {
                            return false;
                        }
                    }
                    true
                }
                Criteria::Or { criteria } => {
                    for c in criteria {
                        if self.evaluate_criteria(c, context).await {
                            return true;
                        }
                    }
                    false
                }
                Criteria::SenderDomain { domains } => {
                    if let Some(sender) = &context.sender {
                        if let Some(domain) = DomainUtils::extract_domain(sender) {
                            return DomainUtils::matches_domain_list(&domain, domains);
                        }
                    }
                    false
                }
                Criteria::FromDomain { domains } => {
                    if let Some(from_header) = &context.from_header {
                        if let Some(from_email) = self.extract_email_from_header(from_header) {
                            if let Some(domain) = DomainUtils::extract_domain(&from_email) {
                                return DomainUtils::matches_domain_list(&domain, domains);
                            }
                        }
                    }
                    false
                }
                Criteria::ReplyToDomain { domains } => {
                    if let Some(reply_to) =
                        self.get_header_case_insensitive(&context.headers, "reply-to")
                    {
                        if let Some(reply_email) = self.extract_email_from_header(reply_to) {
                            if let Some(domain) = DomainUtils::extract_domain(&reply_email) {
                                return DomainUtils::matches_domain_list(&domain, domains);
                            }
                        }
                    }
                    false
                }
                Criteria::DkimStatus {
                    required_status,
                    check_alignment,
                    min_signatures,
                } => {
                    let dkim = context.dkim_verification_readonly();

                    // Check required status
                    let status_matches = match required_status.to_lowercase().as_str() {
                        "pass" => matches!(
                            dkim.auth_status,
                            crate::dkim_verification::DkimAuthStatus::Pass
                        ),
                        "fail" => matches!(
                            dkim.auth_status,
                            crate::dkim_verification::DkimAuthStatus::Fail(_)
                        ),
                        "none" => matches!(
                            dkim.auth_status,
                            crate::dkim_verification::DkimAuthStatus::None
                        ),
                        "temperror" => matches!(
                            dkim.auth_status,
                            crate::dkim_verification::DkimAuthStatus::TempError
                        ),
                        "permerror" => matches!(
                            dkim.auth_status,
                            crate::dkim_verification::DkimAuthStatus::PermError
                        ),
                        _ => false,
                    };

                    if !status_matches {
                        return false;
                    }

                    // Check minimum signatures
                    if let Some(min_sigs) = min_signatures {
                        if dkim.signature_count < *min_sigs {
                            return false;
                        }
                    }

                    // Check alignment if requested
                    if check_alignment.unwrap_or(false) {
                        matches!(
                            dkim.domain_alignment,
                            crate::dkim_verification::DomainAlignment::Aligned
                        )
                    } else {
                        true
                    }
                }
                Criteria::DkimAlignment {
                    require_alignment,
                    allow_subdomains: _,
                } => {
                    let dkim = context.dkim_verification_readonly();
                    let require_align = require_alignment.unwrap_or(true);

                    match dkim.domain_alignment {
                        crate::dkim_verification::DomainAlignment::Aligned => !require_align,
                        crate::dkim_verification::DomainAlignment::Misaligned { .. } => {
                            require_align
                        }
                        crate::dkim_verification::DomainAlignment::Unknown => false,
                    }
                }
                // Normalized criteria evaluation
                Criteria::NormalizedSubjectContains { text } => {
                    if let Some(normalized) = &context.normalized {
                        return normalized
                            .subject
                            .normalized
                            .to_lowercase()
                            .contains(&text.to_lowercase());
                    }
                    false
                }
                Criteria::NormalizedBodyContains { text } => {
                    if let Some(normalized) = &context.normalized {
                        return normalized
                            .body_text
                            .normalized
                            .to_lowercase()
                            .contains(&text.to_lowercase());
                    }
                    false
                }
                Criteria::NormalizedContentContains { text } => {
                    if let Some(normalized) = &context.normalized {
                        let combined_content = format!(
                            "{} {}",
                            normalized.subject.normalized, normalized.body_text.normalized
                        );
                        return combined_content
                            .to_lowercase()
                            .contains(&text.to_lowercase());
                    }
                    false
                }
                Criteria::EncodingLayers { min_layers } => {
                    if let Some(normalized) = &context.normalized {
                        let total_layers = normalized.subject.encoding_layers.len()
                            + normalized.body_text.encoding_layers.len();
                        return total_layers >= *min_layers as usize;
                    }
                    false
                }
                Criteria::EncodingTypeDetected { encoding } => {
                    if let Some(normalized) = &context.normalized {
                        let check_encoding = |text: &NormalizedText| {
                            text.encoding_layers
                                .iter()
                                .any(|layer| match encoding.as_str() {
                                    "base64" => matches!(
                                        layer.encoding_type,
                                        crate::normalization::EncodingType::Base64
                                    ),
                                    "uuencoding" => matches!(
                                        layer.encoding_type,
                                        crate::normalization::EncodingType::UuEncoding
                                    ),
                                    "html_entities" => matches!(
                                        layer.encoding_type,
                                        crate::normalization::EncodingType::HtmlEntities
                                    ),
                                    "url_encoding" => matches!(
                                        layer.encoding_type,
                                        crate::normalization::EncodingType::UrlEncoding
                                    ),
                                    _ => false,
                                })
                        };
                        return check_encoding(&normalized.subject)
                            || check_encoding(&normalized.body_text);
                    }
                    false
                }
                Criteria::ObfuscationDetected { techniques } => {
                    if let Some(normalized) = &context.normalized {
                        let check_obfuscation = |text: &NormalizedText| {
                            techniques.iter().any(|technique| {
                                text.obfuscation_indicators.iter().any(|indicator| {
                                    match technique.as_str() {
                                        "homoglyphs" => matches!(indicator, crate::normalization::ObfuscationTechnique::UnicodeHomoglyphs),
                                        "zero_width" => matches!(indicator, crate::normalization::ObfuscationTechnique::ZeroWidthCharacters),
                                        "bidi_override" => matches!(indicator, crate::normalization::ObfuscationTechnique::BidirectionalOverride),
                                        "combining" => matches!(indicator, crate::normalization::ObfuscationTechnique::CombiningCharacters),
                                        _ => false,
                                    }
                                })
                            })
                        };
                        return check_obfuscation(&normalized.subject)
                            || check_obfuscation(&normalized.body_text);
                    }
                    false
                }
                Criteria::EvasionScore { min_score } => {
                    let evasion_score = self.get_evasion_score(context);
                    evasion_score >= *min_score
                }
                Criteria::Not { criteria } => {
                    // Return the opposite of the nested criteria evaluation
                    !self.evaluate_criteria(criteria, context).await
                }
            }
        })
    }

    /// Detect multi-domain DKIM spoofing by analyzing authentication results and DKIM signatures
    async fn detect_multi_domain_spoofing(
        &self,
        context: &MailContext,
        brand_domains: &[String],
    ) -> bool {
        // Get all authentication results headers
        let auth_headers: Vec<_> = context
            .headers
            .iter()
            .filter(|(key, _)| key.to_lowercase() == "authentication-results")
            .collect();

        // Check for brand domain DKIM failures
        for (_, auth_value) in &auth_headers {
            if auth_value.contains("dkim=fail") {
                // Extract domain from authentication results
                if let Some(domain) = self.extract_domain_from_auth_results(auth_value) {
                    // Check if it's a brand domain
                    for brand in brand_domains {
                        if domain.to_lowercase() == brand.to_lowercase() {
                            log::debug!("Brand domain DKIM failure detected: {}", domain);
                            return true;
                        }
                    }
                }
            }
        }

        false
    }

    /// Extract domain from authentication results header
    fn extract_domain_from_auth_results(&self, auth_results: &str) -> Option<String> {
        // Look for header.d= parameter in authentication results
        for part in auth_results.split_whitespace() {
            if part.starts_with("header.d=") {
                let domain = part.trim_start_matches("header.d=");
                return Some(domain.to_string());
            }
        }
        None
    }

    /// Detects Gmail forwarding and strips forwarding headers to expose original sender
    fn detect_and_strip_gmail_forwarding(&self, context: &mut MailContext) -> bool {
        log::info!("Starting Gmail forwarding detection...");

        let mut has_google_received = false;
        let mut has_suspicious_sender = false;
        let mut original_sender = String::new();

        // First pass: detect Gmail forwarding pattern
        for (header_name, header_value) in &context.headers {
            let header_lower = header_name.to_lowercase();

            // Check for Google mail servers in Received headers
            if header_lower == "received" && header_value.contains("google.com") {
                has_google_received = true;
                log::info!("Found Google received header");
            }

            // Extract and check the actual sender
            if header_lower == "from" {
                log::info!("Processing From header: {}", header_value);

                // Parse "Display Name" <email@domain> format
                if let Some(start) = header_value.rfind('<') {
                    if let Some(end) = header_value.rfind('>') {
                        original_sender = header_value[start + 1..end].to_string();
                    }
                } else {
                    original_sender = header_value.trim().to_string();
                }

                log::info!("Extracted sender: {}", original_sender);

                // Check if sender is suspicious (onmicrosoft.com, etc.)
                if original_sender.contains(".onmicrosoft.com") {
                    has_suspicious_sender = true;
                    log::info!("Detected suspicious onmicrosoft sender");
                }
            }
        }

        log::info!(
            "Gmail forwarding check: has_google_received={}, has_suspicious_sender={}",
            has_google_received,
            has_suspicious_sender
        );

        // Determine if this is Gmail forwarding of suspicious content
        let is_gmail_forwarded = has_google_received && has_suspicious_sender;

        if is_gmail_forwarded {
            log::info!(
                "DETECTED Gmail forwarding of suspicious sender: {}",
                original_sender
            );

            // Second pass: strip Gmail forwarding headers
            let mut cleaned_headers = HashMap::new();

            for (header_name, header_value) in &context.headers {
                let header_lower = header_name.to_lowercase();

                // Keep essential headers, skip Gmail infrastructure
                let should_keep = match header_lower.as_str() {
                    // Keep core email headers
                    "from" | "to" | "subject" | "date" | "message-id" => true,
                    // Keep content headers
                    "content-type" | "content-transfer-encoding" | "mime-version" => true,
                    // Skip Gmail forwarding infrastructure
                    "received" if header_value.contains("google.com") => false,
                    "return-path" if header_value.contains("google.com") => false,
                    // Skip Google-specific headers
                    h if h.starts_with("x-google") => false,
                    h if h.starts_with("x-gm") => false,
                    // Keep everything else
                    _ => true,
                };

                if should_keep {
                    cleaned_headers.insert(header_name.clone(), header_value.clone());
                }
            }

            // Replace headers with cleaned version
            let removed_count = context.headers.len() - cleaned_headers.len();
            context.headers = cleaned_headers;

            log::info!(
                "STRIPPED {} Gmail forwarding headers, exposing original sender: {}",
                removed_count,
                original_sender
            );
        }

        is_gmail_forwarded
    }

    /// Detects user-initiated forwarding (Fwd: subject, mail client signatures)
    fn detect_user_forwarding(&self, context: &MailContext) -> Option<ForwardingInfo> {
        let mut confidence = 0.0;
        let mut original_sender = None;

        // Check subject for forwarding patterns
        if let Some(subject) = &context.subject {
            let subject_lower = subject.to_lowercase();
            if subject_lower.starts_with("fwd:")
                || subject_lower.starts_with("fw:")
                || subject_lower.starts_with("forward:")
            {
                confidence += 0.8;
                log::info!("User forwarding detected: subject pattern '{}'", subject);
            }
        }

        // Check for mail client signatures
        if let Some(mailer) = context.headers.get("X-Mailer") {
            let mailer_lower = mailer.to_lowercase();
            if mailer_lower.contains("ipad mail")
                || mailer_lower.contains("iphone mail")
                || mailer_lower.contains("outlook")
                || mailer_lower.contains("thunderbird")
            {
                confidence += 0.3;
                log::info!("User forwarding detected: mail client '{}'", mailer);
            }
        }

        // Extract original sender from body content
        if let Some(body) = &context.body {
            if let Some(extracted_sender) = self.extract_original_sender_from_body(body) {
                original_sender = Some(extracted_sender.clone());
                confidence += 0.4;
                log::info!(
                    "User forwarding detected: original sender '{}'",
                    extracted_sender
                );
            }
        }

        // Require minimum confidence threshold
        if confidence >= 0.8 {
            Some(ForwardingInfo {
                forwarding_type: ForwardingType::UserInitiated,
                forwarding_user: context.sender.clone(),
                original_sender,
                confidence,
            })
        } else {
            None
        }
    }

    /// Extract original sender from forwarded email body
    fn extract_original_sender_from_body(&self, body: &str) -> Option<String> {
        // Look for "From:" pattern in forwarded content
        let from_patterns = [
            r"<b>From:</b>\s*([^<\r\n]+?)&lt;([^&\r\n]+?)&gt;",
            r"<b>From:</b>\s*([^<\r\n]+)",
            r"From:\s*([^\r\n]+)",
        ];

        for pattern in &from_patterns {
            if let Ok(re) = crate::cached_regex(pattern) {
                if let Some(captures) = re.captures(body) {
                    let sender = if captures.len() > 2 && captures.get(2).is_some() {
                        // Extract email from "Name <email>" format
                        captures.get(2).map(|m| m.as_str()).unwrap_or("")
                    } else {
                        captures.get(1).map(|m| m.as_str()).unwrap_or("")
                    };

                    let cleaned = sender
                        .trim()
                        .replace("&lt;", "<")
                        .replace("&gt;", ">")
                        .replace("&amp;", "&");

                    // Extract email if in "Name <email>" format
                    if let Some(start) = cleaned.rfind('<') {
                        if let Some(end) = cleaned.rfind('>') {
                            let email = cleaned[start + 1..end].to_string();
                            if email.contains('@') {
                                return Some(email);
                            }
                        }
                    }

                    // Return as-is if it looks like an email
                    if cleaned.contains('@') {
                        return Some(cleaned);
                    }
                }
            }
        }
        None
    }

    /// Check if user is a trusted internal user for forwarding
    fn is_trusted_internal_user(&self, email: &str) -> bool {
        // Extract domain from email
        if let Some(domain) = email.split('@').nth(1) {
            // Check if it's the same domain as our server
            if domain == "baddomain.com" {
                return true;
            }

            // Check against whitelist domains
            if let Some(toml_config) = &self.toml_config {
                if let Some(whitelist) = &toml_config.whitelist {
                    if whitelist.enabled {
                        // Check exact domains
                        if whitelist.domains.contains(&domain.to_string()) {
                            return true;
                        }

                        // Check domain patterns
                        for pattern in &whitelist.domain_patterns {
                            if let Ok(re) = crate::cached_regex(pattern) {
                                if re.is_match(domain) {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }
        false
    }

    /// Detects legitimate mailing list infrastructure
    fn is_legitimate_mailing_list(&self, context: &MailContext) -> bool {
        let mut list_indicators = 0;
        let mut has_list_id = false;
        let mut has_google_groups = false;
        let mut has_transactional_service = false;
        let mut has_crowdfunding_platform = false;

        for (header_name, header_value) in &context.headers {
            let header_lower = header_name.to_lowercase();
            let value_lower = header_value.to_lowercase();

            // Strong indicators (count as 2 points each)
            if header_lower == "list-id" {
                // Validate that List-id contains legitimate mailing list patterns, not just recipient addresses
                let recipient_email = context
                    .recipients
                    .first()
                    .unwrap_or(&String::new())
                    .to_lowercase();
                let recipient_username = recipient_email
                    .split('@')
                    .next()
                    .unwrap_or("")
                    .to_lowercase();

                let is_legitimate_list_id = value_lower.contains("list")
                    || value_lower.contains("newsletter")
                    || value_lower.contains("announce")
                    || value_lower.contains("updates")
                    || value_lower.contains("news")
                    || value_lower.contains("digest")
                    || value_lower.contains("group")
                    || value_lower.contains("community")
                    || value_lower.contains("forum")
                    || value_lower.contains("discussion")
                    || value_lower.contains("mailing")
                    || value_lower.contains("mailman")
                    || value_lower.contains("listserv")
                    || value_lower.contains("majordomo")
                    || value_lower.contains(".groups.")
                    || value_lower.contains("googlegroups")
                    || value_lower.contains("yahoogroups");

                // Reject if List-id is just the recipient's email or username
                let is_fake_list_id =
                    value_lower == recipient_email || value_lower == recipient_username;

                if is_legitimate_list_id && !is_fake_list_id {
                    has_list_id = true;
                    list_indicators += 2;
                    log::warn!("Mailing list: List-id found: {}", header_value);
                } else {
                    log::warn!("Mailing list: REJECTED fake List-id: {}", header_value);
                }
            }

            if header_lower == "x-google-group-id"
                || (header_lower == "list-id" && value_lower.contains("groups.google.com"))
            {
                has_google_groups = true;
                list_indicators += 2;
                log::warn!(
                    "Google Groups indicator: {} = {}",
                    header_name,
                    header_value
                );
            }
            // Legitimate transactional email services
            else if (header_lower == "x-ses-outgoing" && value_lower.contains("amazonses"))
                || (header_lower == "feedback-id" && value_lower.contains("amazonses"))
                || (header_lower == "x-accountcode" && !value_lower.is_empty())
                || (header_lower == "errors-to" && value_lower.contains("govdelivery"))
            {
                has_transactional_service = true;
                list_indicators += 2;
                log::debug!(
                    "Transactional service indicator: {} = {}",
                    header_name,
                    header_value
                );
            }
            // Crowdfunding platforms with DKIM validation
            else if header_lower == "dkim-signature"
                && (value_lower.contains("d=kickstarter.com")
                    || value_lower.contains("d=indiegogo.com")
                    || value_lower.contains("d=gofundme.com"))
            {
                has_crowdfunding_platform = true;
                list_indicators += 2;
                log::debug!(
                    "Crowdfunding platform indicator: {} = {}",
                    header_name,
                    header_value
                );
            }
            // Moderate indicators (count as 1 point each)
            else if header_lower == "list-post"
                || header_lower == "mailing-list"
                || (header_lower == "precedence" && value_lower == "list")
                || header_lower == "list-unsubscribe-post"
            {
                list_indicators += 1;
                log::warn!(
                    "Mailing list: Moderate indicator found: {} = {}",
                    header_name,
                    header_value
                );
            }
        }

        // Require either List-ID, Google Groups, transactional service, or crowdfunding platform, plus at least 2 total indicators
        let has_mailing_list_infrastructure = (has_list_id
            || has_google_groups
            || has_transactional_service
            || has_crowdfunding_platform)
            && list_indicators >= 2;

        log::info!(
            "Mailing list detection: has_list_id={}, has_google_groups={}, list_indicators={}, has_mailing_list_infrastructure={}",
            has_list_id, has_google_groups, list_indicators, has_mailing_list_infrastructure
        );

        // Check for obvious spam content that should not get mailing list override
        let has_spam_content = self.has_obvious_spam_content(context);

        // Check for Unicode obfuscation in mailing list context
        let has_unicode_obfuscation = self.has_unicode_obfuscation_in_headers(context);

        // A self-declared List-ID (not backed by third-party list infrastructure like
        // Google Groups, a transactional ESP, or a crowdfunding platform) is trivially
        // forged: a spammer can add List-ID/List-Unsubscribe headers on their own
        // throwaway domain to claim the large "legitimate mailing list" trust bonus.
        // Genuine self-hosted lists run on real, established domains, not random/gibberish
        // ones. Reject the legitimacy claim when the sender domain looks gibberish and the
        // only list infrastructure is the self-declared List-ID.
        let self_declared_only = has_list_id
            && !has_google_groups
            && !has_transactional_service
            && !has_crowdfunding_platform;
        let gibberish_sender_domain = self.get_gibberish_domain_score(context) > 0;
        // Forged/self-declared list on a throwaway domain: disqualifies legitimacy.
        let is_forged_self_declared_list = self_declared_only && gibberish_sender_domain;

        // Google Groups headers on a group hosted by a young domain: anyone can create one
        // and add recipients, so the headers prove nothing about a list the user chose.
        let young_google_group = has_google_groups
            && !has_transactional_service
            && !has_crowdfunding_platform
            && context
                .list_domain_age_days
                .is_some_and(|age| age < crate::features::ESTABLISHED_DOMAIN_MIN_AGE_DAYS);

        let is_legitimate = has_mailing_list_infrastructure
            && !young_google_group
            && !has_spam_content
            && !has_unicode_obfuscation
            && !self.has_suspicious_unsubscribe_links(context)
            && !self.has_suspicious_sender_tld(context)
            && !is_forged_self_declared_list;

        log::info!(
            "Mailing list legitimacy check: infrastructure={}, spam_content={}, unicode_obfuscation={}, suspicious_unsubscribe={}, is_legitimate={}",
            has_mailing_list_infrastructure, has_spam_content, has_unicode_obfuscation,
            self.has_suspicious_unsubscribe_links(context), is_legitimate
        );

        if has_mailing_list_infrastructure
            && (has_spam_content
                || has_unicode_obfuscation
                || self.has_suspicious_unsubscribe_links(context))
        {
            log::debug!(
                "Mailing list infrastructure detected but contains spam content, Unicode obfuscation, or suspicious unsubscribe links - not applying override"
            );
        } else if is_legitimate {
            log::debug!(
                "Legitimate mailing list detected with {} indicators",
                list_indicators
            );
        }

        is_legitimate
    }

    /// Check for Unicode obfuscation in headers (mailing list spoofing indicator)
    fn has_unicode_obfuscation_in_headers(&self, context: &MailContext) -> bool {
        let subject = context.subject.as_deref().unwrap_or("");
        let from_header = context.from_header.as_deref().unwrap_or("");

        // Check for Mathematical Alphanumeric Symbols (U+1D400-1D7FF) in subject/from
        // These are used to evade text filters: 𝐑𝐞𝐯𝐢𝐞𝐰, 𝙀𝙭𝙥𝙤𝙨𝙚𝙙, etc.
        for ch in subject.chars().chain(from_header.chars()) {
            let cp = ch as u32;
            if (0x1D400..=0x1D7FF).contains(&cp) {
                return true;
            }
            // Also check specific suspicious characters
            if matches!(ch, 'ㆅ' | '✦' | '«' | '»' | 'ɑ') {
                return true;
            }
        }

        // Gibberish .onmicrosoft.com subdomain (abused M365 trial accounts)
        let sender = context.from_header.as_deref().unwrap_or("").to_lowercase();
        if sender.contains(".onmicrosoft.com") {
            if let Some(at_pos) = sender.rfind('@') {
                let domain = &sender[at_pos + 1..];
                let sub = domain.split('.').next().unwrap_or("");
                // Gibberish: 6+ chars, all lowercase alpha, no common words
                if sub.len() >= 6
                    && sub.chars().all(|c| c.is_ascii_lowercase())
                    && !["outlook", "hotmail", "office", "microsoft"]
                        .iter()
                        .any(|w| sub.contains(w))
                {
                    return true;
                }
            }
        }

        // MAILER-DAEMON Return-Path (no real bounce address)
        if let Some(rp) = context.headers.get("return-path") {
            if rp.contains("MAILER-DAEMON") || rp.contains("mailer-daemon") {
                return true;
            }
        }

        false
    }

    /// Analyze email attachments for malicious content
    fn analyze_attachments(&self, context: &mut MailContext) {
        log::debug!("Starting attachment analysis");
        // Prefer raw_body (original MIME) over body (may be normalized)
        let body_ref = context.raw_body.as_ref().or(context.body.as_ref()).cloned();
        if let Some(body) = &body_ref {
            // Look for MIME boundaries and attachment headers
            let lines: Vec<&str> = body.lines().collect();
            let mut i = 0;

            while i < lines.len() {
                let line = lines[i];

                // Look for Content-Type headers indicating attachments
                if line.to_lowercase().starts_with("content-type:") {
                    if let Some(content_type) = self.extract_content_type(line) {
                        log::debug!("Found content type: {}", content_type);
                        if self.is_attachment_content_type(&content_type) {
                            log::debug!("Identified as attachment content type");
                            // Extract filename if present
                            let filename = self.extract_filename_from_headers(&lines, i);
                            log::debug!("Extracted filename: {:?}", filename);

                            // Find the base64 content
                            if let Some(base64_content) = self.extract_base64_content(&lines, i) {
                                log::debug!(
                                    "Found base64 content, length: {}",
                                    base64_content.len()
                                );

                                // Decode base64 for media analysis
                                if let Ok(decoded_content) = BASE64_STANDARD.decode(&base64_content)
                                {
                                    // Perform media analysis (OCR/PDF text extraction)
                                    let media_analysis = self.media_analyzer.analyze_attachment(
                                        &filename.clone().unwrap_or_else(|| "unknown".to_string()),
                                        &decoded_content,
                                    );

                                    if media_analysis.spam_score > 0.0 {
                                        log::warn!(
                                            "Media content analysis detected spam: score={}, patterns={:?}",
                                            media_analysis.spam_score,
                                            media_analysis.detected_patterns
                                        );
                                        context.media_spam_score +=
                                            media_analysis.spam_score as i32;
                                    }

                                    if !media_analysis.extracted_text.is_empty() {
                                        log::debug!(
                                            "Extracted text from media ({}): {}",
                                            filename
                                                .clone()
                                                .unwrap_or_else(|| "unknown".to_string()),
                                            media_analysis
                                                .extracted_text
                                                .chars()
                                                .take(100)
                                                .collect::<String>()
                                        );

                                        // Add extracted text to context for other rules to use
                                        if !context.extracted_media_text.is_empty() {
                                            context.extracted_media_text.push_str("\n\n");
                                        }
                                        context
                                            .extracted_media_text
                                            .push_str(&media_analysis.extracted_text);
                                    }
                                }

                                // Analyze the attachment content for executables
                                if let Ok(found_files) =
                                    AttachmentAnalyzer::analyze_attachment_content(
                                        &content_type,
                                        &base64_content,
                                    )
                                {
                                    let contains_executables =
                                        AttachmentAnalyzer::has_dangerous_files(&found_files);
                                    log::debug!(
                                        "Found files: {:?}, contains executables: {}",
                                        found_files,
                                        contains_executables
                                    );

                                    context.attachments.push(AttachmentInfo {
                                        content_type: content_type.clone(),
                                        filename,
                                        contains_executables,
                                        executable_files: found_files,
                                    });
                                }
                            } else {
                                log::debug!("No base64 content found");
                            }
                        }
                    }
                }
                i += 1;
            }
        }
        log::debug!(
            "Attachment analysis complete, found {} attachments",
            context.attachments.len()
        );

        // Also analyze embedded images in HTML content
        self.analyze_embedded_images(context);
    }

    /// Analyze embedded images in HTML content using OCR
    fn analyze_embedded_images(&self, context: &mut MailContext) {
        if let Some(body) = &context.body {
            // Look for base64 encoded images in HTML (data:image/...)
            let img_regex = crate::static_regex!(r"data:image/[^;]+;base64,([A-Za-z0-9+/=]+)");

            for cap in img_regex.captures_iter(body) {
                if let Some(base64_data) = cap.get(1) {
                    let media_analysis = self
                        .media_analyzer
                        .analyze_embedded_image(base64_data.as_str());

                    if media_analysis.spam_score > 0.0 {
                        log::warn!(
                            "Embedded image analysis detected spam: score={}, patterns={:?}",
                            media_analysis.spam_score,
                            media_analysis.detected_patterns
                        );
                    }

                    if !media_analysis.extracted_text.is_empty() {
                        log::debug!(
                            "Extracted text from embedded image: {}",
                            media_analysis
                                .extracted_text
                                .chars()
                                .take(100)
                                .collect::<String>()
                        );

                        // Add extracted text to context for other rules to use
                        if !context.extracted_media_text.is_empty() {
                            context.extracted_media_text.push_str("\n\n");
                        }
                        context
                            .extracted_media_text
                            .push_str(&media_analysis.extracted_text);
                    }
                }
            }
        }
    }

    fn extract_content_type(&self, line: &str) -> Option<String> {
        if let Some(colon_pos) = line.find(':') {
            let content_type = line[colon_pos + 1..].trim();
            // Extract just the main content type, ignore parameters
            if let Some(semicolon_pos) = content_type.find(';') {
                Some(content_type[..semicolon_pos].trim().to_string())
            } else {
                Some(content_type.to_string())
            }
        } else {
            None
        }
    }

    fn is_attachment_content_type(&self, content_type: &str) -> bool {
        let ct = content_type.to_lowercase();
        ct.contains("application/x-rar-compressed")
            || ct.contains("application/zip")
            || ct.contains("application/x-zip")
            || ct.contains("application/octet-stream")
            || ct.contains("application/pdf")
            || ct.contains("image/")
    }

    fn extract_filename_from_headers(&self, lines: &[&str], start_idx: usize) -> Option<String> {
        // Join continuation lines and look for filename in Content-Type or Content-Disposition
        let mut combined = String::new();
        for line in lines.iter().skip(start_idx).take(8) {
            if line.starts_with('\t') || line.starts_with(' ') {
                combined.push(' ');
                combined.push_str(line.trim());
            } else if !combined.is_empty() && !line.trim().is_empty() && line.contains(':') {
                // New header — check what we have so far, then start new
                let lower = combined.to_lowercase();
                if let Some(f) = self.extract_filename_from_str(&lower) {
                    return Some(f);
                }
                combined = line.to_string();
            } else {
                combined.push_str(line);
            }
        }
        // Check the last accumulated header
        let lower = combined.to_lowercase();
        self.extract_filename_from_str(&lower)
    }

    fn extract_filename_from_str(&self, header: &str) -> Option<String> {
        if let Some(idx) = header.find("filename=") {
            let part = &header[idx + 9..];
            let name = part
                .trim_matches('"')
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
        if let Some(idx) = header.find("name=") {
            let part = &header[idx + 5..];
            let name = part
                .trim_matches('"')
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
        None
    }

    fn extract_base64_content(&self, lines: &[&str], start_idx: usize) -> Option<String> {
        let mut content = String::new();
        let mut in_headers = true;
        let mut has_base64_encoding = false;

        for line in lines.iter().skip(start_idx) {
            // Check for base64 encoding header
            if line
                .to_lowercase()
                .contains("content-transfer-encoding: base64")
            {
                has_base64_encoding = true;
                continue;
            }

            // Empty line marks end of headers
            if line.trim().is_empty() && in_headers {
                in_headers = false;
                continue;
            }

            // Skip other headers
            if in_headers {
                continue;
            }

            // Stop at next boundary
            if line.starts_with("--") {
                break;
            }

            // Collect base64 content after headers
            if !in_headers && !line.trim().is_empty() {
                content.push_str(line.trim());
            }
        }

        // Only return content if we found base64 encoding and have reasonable content
        if has_base64_encoding && content.len() > 20 {
            Some(content)
        } else {
            None
        }
    }

    /// Detects domain-content disconnect: sender domain has no semantic relationship to email content
    fn get_domain_content_mismatch_score(&self, context: &MailContext) -> i32 {
        let domain = self
            .extract_sender_domain(context)
            .unwrap_or_default()
            .to_lowercase();

        if domain.is_empty() || self.is_established_business_domain(&domain) {
            return 0;
        }

        // Skip if DMARC passes with clean SPF (not softfail/fail — indicates compromised domain)
        if let Some(auth) = context.headers.get("authentication-results") {
            if auth.contains("dmarc=pass") && auth.contains("spf=pass") {
                return 0;
            }
        }

        // Extract domain name parts (skip TLD and common subdomains)
        let skip_parts: std::collections::HashSet<&str> = [
            "com",
            "net",
            "org",
            "co",
            "uk",
            "jp",
            "tv",
            "io",
            "us",
            "info",
            "name",
            "pro",
            "www",
            "mail",
            "email",
            "orders",
            "notifications",
            "bounce",
            "news",
            "support",
            "noreply",
            "send",
            "reply",
        ]
        .iter()
        .copied()
        .collect();

        let domain_parts: Vec<&str> = domain
            .split('.')
            .filter(|p| p.len() >= 3 && !skip_parts.contains(p))
            .collect();
        let domain_name = domain_parts.join("");

        if domain_name.len() < 4 {
            return 0;
        }

        // Build content from subject + body + display name + normalized body
        let mut content = String::new();
        if let Some(subject) = &context.subject {
            content.push_str(subject);
            content.push(' ');
        }
        if let Some(body) = &context.body {
            let truncated: String = body.chars().take(2000).collect();
            content.push_str(&truncated);
        }
        if let Some(normalized) = &context.normalized {
            let norm_body: String = normalized.body_text.normalized.chars().take(2000).collect();
            content.push_str(&norm_body);
        }
        if !context.extracted_media_text.is_empty() {
            content.push(' ');
            content.push_str(&context.extracted_media_text);
        }
        if let Some(from) = &context.from_header {
            if let Some(angle) = from.find('<') {
                content.push(' ');
                content.push_str(&from[..angle]);
            }
        }
        let content_lower = content.to_lowercase();
        let content_words: Vec<&str> = RE_CONTENT_WORDS
            .find_iter(&content_lower)
            .map(|m| m.as_str())
            .collect();

        // Bidirectional overlap check
        let content_in_domain = content_words
            .iter()
            .any(|word| word.len() >= 5 && domain_name.contains(word));
        let domain_in_content = domain_parts
            .iter()
            .any(|part| part.len() >= 5 && content_lower.contains(part));

        if content_in_domain || domain_in_content {
            return 0; // Domain relates to content
        }

        // No overlap — only score if email has reward/offer/claim language
        let has_reward_language = content_lower.contains("reward")
            || content_lower.contains("claim")
            || content_lower.contains("set aside")
            || content_lower.contains("reserved for you")
            || content_lower.contains("exclusive invitation")
            || content_lower.contains("complete a")
            || content_lower.contains("expires today")
            || content_lower.contains("expire tomorrow")
            || content_lower.contains("will expire today")
            || content_lower.contains("points expire")
            || content_lower.contains("thank you from")
            || content_lower.contains("yours to claim")
            || content_lower.contains("been chosen")
            || content_lower.contains("membership update")
            || content_lower.contains("act fast")
            || content_lower.contains("rates as low")
            || content_lower.contains("limited time")
            || content_lower.contains("fiduciary")
            || content_lower.contains("disbursement")
            || content_lower.contains("provisioning record")
            || content_lower.contains("unclaimed fund")
            || content_lower.contains("beneficiary");

        if has_reward_language {
            log::info!(
                "Domain-content disconnect: '{}' unrelated to content + reward language",
                domain
            );
            return 75;
        }

        0
    }

    /// Detect brand impersonation (major brands on unrelated domains)
    fn get_brand_impersonation_score(&self, context: &MailContext) -> i32 {
        // Legitimate legal/class-action settlement notices name the defendant
        // brand as part of the notice (e.g. "Amazon Return Policy Litigation"
        // from a DKIM-aligned settlement administrator). That is not
        // impersonation.
        if crate::features::is_legitimate_legal_settlement_notice(context) {
            return 0;
        }

        let domain = self
            .extract_sender_domain(context)
            .unwrap_or_default()
            .to_lowercase();

        // Major brand patterns with legitimate domains
        let brands = [
            ("state farm", "statefarm.com"),
            ("aarp", "aarp.org"),
            ("amazon", "amazon.com"),
            ("paypal", "paypal.com"),
            ("microsoft", "microsoft.com"),
            // Major insurance companies
            ("liberty mutual", "libertymutual.com"),
            ("geico", "geico.com"),
            ("allstate", "allstate.com"),
            ("progressive", "progressive.com"),
        ];

        // Check FROM header for brand claims (not just content mentions)
        if let Some(from_header) = &context.from_header {
            let from_lower = from_header.to_lowercase();

            for (brand, legitimate_domain) in brands {
                if from_lower.contains(brand) {
                    // Check if sender domain is legitimate for this brand
                    if !self.is_subdomain_of(&domain, legitimate_domain)
                        && domain != legitimate_domain
                        && !self.is_known_legitimate_partner(&domain, brand)
                    {
                        log::debug!(
                            "Brand impersonation detected: {} claimed by {}",
                            brand,
                            domain
                        );

                        // Higher score for insurance brand impersonation
                        if brand.contains("liberty mutual")
                            || brand.contains("geico")
                            || brand.contains("allstate")
                            || brand.contains("progressive")
                        {
                            return 100; // Major insurance brand impersonation
                        }

                        return 75;
                    }
                }
            }
        }

        // Check subject for brand claims only if sender domain is suspicious
        if let Some(subject) = &context.subject {
            let subject_lower = subject.to_lowercase();

            for (brand, legitimate_domain) in brands {
                if subject_lower.contains(brand)
                    && self.is_suspicious_domain_for_brand(&domain, brand)
                    && !self.is_subdomain_of(&domain, legitimate_domain)
                    && domain != legitimate_domain
                    && !self.is_known_legitimate_partner(&domain, brand)
                    && !self.is_discussion_platform(&domain)
                {
                    log::debug!(
                        "Brand impersonation detected: {} claimed by {}",
                        brand,
                        domain
                    );
                    return 75;
                }
            }
        }

        0
    }

    /// Apply business context adjustments to reduce false positives
    fn get_business_context_adjustment(&self, context: &MailContext) -> i32 {
        let domain = self.extract_sender_domain(context).unwrap_or_default();

        // Check for infrastructure validation issues first
        if self.has_infrastructure_validation_issues(context) {
            log::debug!(
                "Infrastructure validation issues detected - blocking business context adjustments"
            );
            return 0; // Don't apply any business adjustments if infrastructure is suspicious
        }

        // Require DKIM authentication for business domain bonuses
        // Spoofed legitimate domains should not get trust bonuses
        let has_dkim = context
            .headers
            .get("authentication-results")
            .or_else(|| context.headers.get("Authentication-Results"))
            .map(|a| a.contains("dkim=pass"))
            .unwrap_or(false)
            || context
                .headers
                .iter()
                .any(|(k, _)| k.starts_with("dkim-signature"));
        // Check if auth-results explicitly show failure (spoofed)
        let has_auth_failure = context
            .headers
            .get("authentication-results")
            .or_else(|| context.headers.get("Authentication-Results"))
            .map(|a| a.contains("dkim=fail") || a.contains("dkim=none"))
            .unwrap_or(false);
        if has_auth_failure && !has_dkim {
            return 0; // No business bonus for explicitly failed authentication
        }

        // Display-name / brand-domain coherence guard.
        //
        // Legitimate senders on a high-value brand domain identify themselves as that
        // brand in the From display name (e.g. "PayPal" <...@paypal.com>). A message
        // whose From is on such a domain but whose display name references an unrelated
        // brand or persona (e.g. "Dr. Oz Cardio Report" <support@paypal.com>) is
        // exploiting the trusted domain to earn a large business/financial trust bonus.
        // Withhold the bonus in that case. Generalizes to any brand-domain claim with an
        // off-brand display name; does not fire when the display name references the
        // domain's own brand token (so "Discover Card" <...@services.discover.com> is fine).
        if self.has_offbrand_display_name(context, &domain) {
            log::debug!(
                "Off-brand display name for brand domain '{}' - withholding business adjustment",
                domain
            );
            return 0;
        }

        // Don't convert to lowercase here - let individual functions handle case sensitivity
        let mut adjustment = 0;

        // Check for major e-commerce platforms (strongest adjustment)
        if self.is_major_ecommerce_platform(&domain) {
            adjustment -= 150; // Strong reduction for major platforms
        }

        // Check if this is a legitimate business domain
        if self.is_established_business_domain(&domain) {
            adjustment -= 50; // Significant reduction for established businesses
        }

        // Check for legitimate retail promotional language
        if self.has_legitimate_promotional_content(context) && self.is_legitimate_retailer(&domain)
        {
            adjustment -= 100; // Cancel out "unrealistic returns" false positives
        }

        // Check for legitimate business activities
        if self.is_legitimate_business_activity(context, &domain) {
            adjustment -= 100; // Strong reduction for legitimate activities
        }

        // Check for legitimate email service providers
        if self.is_legitimate_email_service_provider(&domain) {
            adjustment -= 75; // Reduce encoding evasion penalties
        }

        // Check for established financial services (stronger adjustment)
        if self.is_established_financial_service(&domain) {
            adjustment -= 200; // Strong reduction for legitimate financial services
        }

        adjustment
    }

    /// Check if there are infrastructure validation issues that should block business adjustments
    fn has_infrastructure_validation_issues(&self, context: &MailContext) -> bool {
        // Check the feature analysis for sender alignment issues
        let feature_analysis = self.feature_analysis(context);

        // Look for sender alignment issues in the feature scores
        for feature_score in &feature_analysis.scores {
            if feature_score.feature_name == "Sender Alignment" && feature_score.score > 0 {
                log::debug!(
                    "Sender alignment issues detected (score: {}), blocking business adjustments",
                    feature_score.score
                );
                return true;
            }
        }

        false
    }

    /// Detect an off-brand From display name on a high-value brand domain.
    ///
    /// Returns true when the sender domain belongs to a known brand (financial /
    /// e-commerce / major provider) but the From display name references none of that
    /// brand's tokens — the signature of a spoof exploiting a trusted domain to earn a
    /// business trust bonus (e.g. "Dr. Oz Cardio Report" <support@paypal.com>).
    /// Returns false for legitimate senders whose display name matches the domain brand
    /// (e.g. "Discover Card" <...@services.discover.com>) or when there is no display name.
    fn has_offbrand_display_name(&self, context: &MailContext, domain: &str) -> bool {
        // Map of brand-token -> domains that brand legitimately sends from. If the sender
        // is on one of these domains, the display name is expected to reference the token.
        const BRAND_DOMAINS: [(&str, &[&str]); 8] = [
            ("paypal", &["paypal.com", "paypal.me"]),
            ("discover", &["discover.com"]),
            ("chase", &["chase.com"]),
            ("wellsfargo", &["wellsfargo.com"]),
            ("americanexpress", &["americanexpress.com", "aexp.com"]),
            ("amazon", &["amazon.com"]),
            ("apple", &["apple.com", "icloud.com"]),
            ("microsoft", &["microsoft.com"]),
        ];

        let domain_lc = domain.to_lowercase();
        // Find the brand this sender domain belongs to (exact domain or subdomain).
        let brand = BRAND_DOMAINS.iter().find(|(_, domains)| {
            domains
                .iter()
                .any(|d| domain_lc == *d || domain_lc.ends_with(&format!(".{}", d)))
        });
        let (brand_token, _) = match brand {
            Some(b) => b,
            None => return false, // Not a tracked brand domain; nothing to enforce.
        };

        // Extract the From display name (the text before the <email> portion).
        let from_header = context
            .from_header
            .as_deref()
            .or_else(|| context.headers.get("from").map(|s| s.as_str()))
            .unwrap_or_default();
        let display_name = match from_header.rfind('<') {
            Some(idx) => from_header[..idx].trim(),
            None => "", // No display name at all -> treat as no display name (don't fire).
        };
        let display_lc = display_name
            .trim_matches(|c| c == '"' || c == '\'')
            .trim()
            .to_lowercase();

        // If there is no display name, don't fire (avoid false positives on bare addresses).
        if display_lc.is_empty() {
            return false;
        }

        // Coherent if the display name references the brand token. Off-brand otherwise.
        !display_lc.contains(brand_token)
    }

    /// Check if domain is a major e-commerce platform
    fn is_major_ecommerce_platform(&self, domain: &str) -> bool {
        let ecommerce_patterns = [
            "amazon.com",
            "aliexpress.com",
            "temu.com",
            "temuemail.com",
            "temuofficial.com",
            "ebay.com",
            "walmart.com",
            "target.com",
            "bestbuy.com",
            "shopify.com",
            "etsy.com",
            "mercari.com",
            "poshmark.com",
            "alibaba.com",
            "wish.com",
            "overstock.com",
            "wayfair.com",
        ];

        // Use exact matching or subdomain matching, but be case-sensitive for security
        let domain_lower = domain.to_lowercase();
        for pattern in ecommerce_patterns {
            if self.is_subdomain_of(&domain_lower, pattern) || domain_lower == pattern {
                return true;
            }
        }

        false
    }

    /// Check for legitimate business activities
    fn is_legitimate_business_activity(&self, context: &MailContext, domain: &str) -> bool {
        let mut content = String::new();
        if let Some(subject) = &context.subject {
            content.push_str(subject);
        }
        if let Some(body) = &context.body {
            let truncated = if body.len() > 1000 {
                body.chars().take(1000).collect::<String>()
            } else {
                body.clone()
            };
            content.push_str(&truncated);
        }

        let content_lower = content.to_lowercase();

        // Delivery notifications from e-commerce platforms
        if self.is_major_ecommerce_platform(domain) {
            let delivery_terms = [
                "delivery update",
                "package",
                "shipment",
                "tracking",
                "shipped",
                "delivered",
            ];
            for term in delivery_terms {
                if content_lower.contains(term) {
                    return true;
                }
            }

            // Payment notifications from legitimate platforms
            let payment_terms = [
                "payment",
                "refund",
                "return",
                "order",
                "purchase",
                "transaction",
            ];
            for term in payment_terms {
                if content_lower.contains(term) {
                    return true;
                }
            }
        }

        // Seasonal sales from legitimate retailers
        if self.is_legitimate_retailer(domain) {
            let seasonal_terms = [
                "black friday",
                "cyber monday",
                "holiday sale",
                "seasonal sale",
                "christmas",
                "holiday promotion",
            ];
            for term in seasonal_terms {
                if content_lower.contains(term) {
                    return true;
                }
            }
        }

        // Technology/security product promotions from legitimate companies
        if domain.contains("reolink") || domain.contains("security") {
            let tech_terms = [
                "security camera",
                "surveillance",
                "home security",
                "camera system",
            ];
            for term in tech_terms {
                if content_lower.contains(term) {
                    return true;
                }
            }
        }

        false
    }

    /// Detect insurance spam patterns
    fn get_from_domain(context: &MailContext) -> String {
        context
            .from_header
            .as_deref()
            .and_then(|f| f.split('@').nth(1))
            .unwrap_or("")
            .trim_end_matches('>')
            .to_lowercase()
    }

    fn is_newsletter_esp_return_path(&self, context: &MailContext) -> bool {
        let rp = context
            .headers
            .get("return-path")
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        self.domain_registry.is_esp_return_path(&rp)
    }

    fn is_known_news_domain(&self, from_domain: &str) -> bool {
        self.domain_registry.is_news_media(from_domain)
    }

    fn get_insurance_spam_score(&self, context: &MailContext) -> i32 {
        if self.is_known_news_domain(&Self::get_from_domain(context)) {
            return 0;
        }
        if self.is_newsletter_esp_return_path(context) {
            return 0;
        }

        let domain = self
            .extract_sender_domain(context)
            .unwrap_or_default()
            .to_lowercase();

        // Skip insurance detection for legitimate financial institutions
        let legitimate_financial = [
            "becu.org",
            "email-becu.org",
            "creditunion.org",
            "bank.com",
            "chase.com",
            "wellsfargo.com",
            "bankofamerica.com",
            "usbank.com",
            "pnc.com",
        ];

        for legit_domain in legitimate_financial {
            if domain.contains(legit_domain) {
                log::debug!(
                    "Skipping insurance spam detection for legitimate financial institution: {}",
                    domain
                );
                return 0;
            }
        }

        let mut content = String::new();
        if let Some(subject) = &context.subject {
            content.push_str(subject);
        }
        if let Some(body) = &context.body {
            content.push_str(body);
        }
        if let Some(from_header) = &context.from_header {
            content.push_str(from_header);
        }

        let content_lower = content.to_lowercase();
        let mut score = 0;

        // Auto insurance spam patterns
        let auto_insurance_patterns = [
            "cheap auto insurance",
            "auto insurance quotes",
            "car insurance quotes",
            "cheap car insurance",
            "insurance quotes",
            "auto insurance rates",
            "auto coverage",
            "auto policy",
            "car coverage",
            "auto protection",
            "vehicle coverage",
            "vehicle protection",
            "auto insurance coverage",
            "auto insurance options",
            "coverage options for your auto",
            "your auto insurance",
            "car annual coverage",
            "annual coverage estimates",
            "car insurance",
        ];

        // Retail/accessory copy routinely says "vehicle protection" or "auto
        // coverage" (floor liners, car covers, warranties). Those weak phrases only
        // indicate insurance spam when real insurance vocabulary is also present.
        let weak_auto_patterns = [
            "auto coverage",
            "car coverage",
            "auto protection",
            "vehicle coverage",
            "vehicle protection",
        ];
        let has_insurance_vocab = [
            "insurance",
            "insurer",
            "premium",
            "deductible",
            "free quote",
            "get a quote",
            "your quote",
        ]
        .iter()
        .any(|v| content_lower.contains(v));

        for pattern in auto_insurance_patterns {
            if content_lower.contains(pattern) {
                if weak_auto_patterns.contains(&pattern) && !has_insurance_vocab {
                    continue;
                }
                score += 60;
                log::debug!("Auto insurance spam pattern detected: {}", pattern);
                break;
            }
        }

        // Life insurance spam patterns
        let life_insurance_patterns = [
            "life insurance",
            "term life policy",
            "life policy quote",
            "rapid decision",
            "instant approval",
            "rapiddecision",
        ];

        for pattern in life_insurance_patterns {
            if content_lower.contains(pattern) {
                score += 60;
                log::debug!("Life insurance spam pattern detected: {}", pattern);
                break;
            }
        }

        // Boost score when insurance content comes from non-insurance domain
        if score > 0
            && !domain.contains("insurance")
            && !domain.contains("geico")
            && !domain.contains("allstate")
            && !domain.contains("statefarm")
            && !domain.contains("progressive")
            && !domain.contains("usaa")
            && !domain.contains("liberty")
            && !domain.contains("nationwide")
            && !domain.contains("farmers")
        {
            score += 40;
            log::debug!("Insurance spam from non-insurance domain: {}", domain);
        }

        // Large dollar amount patterns (common in insurance spam)
        if has_insurance_vocab
            && content_lower.contains("$")
            && (content_lower.contains("million")
                || content_lower.contains("000,000")
                || content_lower.contains("2,000,000"))
        {
            score += 30;
            log::debug!("Large dollar amount detected in insurance context");
        }

        score
    }

    /// Detect solar/energy spam patterns
    fn get_solar_energy_spam_score(&self, context: &MailContext) -> i32 {
        if self.is_known_news_domain(&Self::get_from_domain(context)) {
            return 0;
        }
        if self.is_newsletter_esp_return_path(context) {
            return 0;
        }

        // Skip for personal email conversations (gmail/consumer to gmail/consumer)
        let from_domain = Self::get_from_domain(context);
        let to_header = context
            .headers
            .get("to")
            .or_else(|| context.headers.get("To"))
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        let consumer_domains = [
            "gmail.com",
            "yahoo.com",
            "hotmail.com",
            "outlook.com",
            "aol.com",
        ];
        let from_is_consumer = consumer_domains.iter().any(|d| from_domain.contains(d));
        let to_is_consumer = consumer_domains.iter().any(|d| to_header.contains(d));
        if from_is_consumer && to_is_consumer {
            return 0;
        }

        let mut content = String::new();
        if let Some(subject) = &context.subject {
            content.push_str(subject);
        }
        if let Some(body) = &context.body {
            content.push_str(body);
        }
        if let Some(from_header) = &context.from_header {
            content.push_str(from_header);
        }

        let content_lower = content.to_lowercase();

        // Skip for legitimate tech newsletters
        let legitimate_tech = ["thegadgetflow", "gadgetflow", "medium", "techcrunch"];
        if legitimate_tech
            .iter()
            .any(|tech| content_lower.contains(tech))
        {
            return 0;
        }

        let mut score = 0;

        // Solar spam patterns
        let solar_patterns = [
            "solar for $0",
            "free solar",
            "no money down solar",
            "reduce energy bills",
            "solar installation",
            "solar panels",
            "energy bill",
            "solar savings",
        ];

        for pattern in solar_patterns {
            if content_lower.contains(pattern) {
                score += 50;
                log::debug!("Solar/energy spam pattern detected: {}", pattern);
                break;
            }
        }

        // Energy company impersonation patterns
        if content_lower.contains("energy")
            && (content_lower.contains("bill")
                || content_lower.contains("cruncher")
                || content_lower.contains("reduce"))
        {
            score += 40;
            log::debug!("Energy company impersonation detected");
        }

        score
    }

    /// Detect suspicious domain patterns
    fn get_suspicious_domain_score(&self, context: &MailContext) -> i32 {
        let domain = self
            .extract_sender_domain(context)
            .unwrap_or_default()
            .to_lowercase();

        // Also check From header domain (envelope may differ for forwarded mail)
        let from_domain = Self::get_from_domain(context);

        // Known spam domains
        let known_spam_domains = ["pricedirector.com"];
        if known_spam_domains
            .iter()
            .any(|d| domain.contains(d) || from_domain.contains(d))
        {
            return 200;
        }

        // Suspicious domain patterns
        let suspicious_patterns = [
            r".*-refurbished\.com$",
            r".*eventsandvenue\.com$",
            r".*\.digital$", // Physical products from .digital domains
        ];

        for pattern in suspicious_patterns {
            if let Ok(regex) = crate::cached_regex(pattern) {
                if regex.is_match(&domain) {
                    log::debug!(
                        "Suspicious domain pattern detected: {} matches {}",
                        domain,
                        pattern
                    );
                    return 75;
                }
            }
        }

        0
    }

    /// Detect gibberish/random sender domains used by spammers
    fn get_gibberish_domain_score(&self, context: &MailContext) -> i32 {
        let envelope_domain = self
            .extract_sender_domain(context)
            .unwrap_or_default()
            .to_lowercase();
        let from_domain = context
            .from_header
            .as_deref()
            .and_then(|f| f.split('@').nth(1))
            .map(|d| d.trim_end_matches('>').to_lowercase())
            .unwrap_or_default();
        // Use From domain if envelope is a known legitimate domain (e.g., gmail forwarding)
        let domain =
            if self.is_established_business_domain(&envelope_domain) && !from_domain.is_empty() {
                from_domain
            } else {
                envelope_domain
            };

        if domain.is_empty() {
            return 0;
        }

        // Skip well-known domains
        if self.is_established_business_domain(&domain) {
            return 0;
        }

        // Skip if DMARC passes (legitimate domains have DMARC)
        if let Some(auth) = context.headers.get("authentication-results") {
            if auth.contains("dmarc=pass") {
                return 0;
            }
        }

        // Skip when the message was sent through recognized ESP infrastructure
        // (e.g. Marketo, SendGrid). The customer's own domain in a VERP envelope
        // is not a throwaway/gibberish spam domain.
        if crate::features::esp_validation::is_from_trusted_esp(context) {
            return 0;
        }

        // Skip for newsletters sent via known ESPs (Return-Path indicates ESP)
        let return_path = context
            .headers
            .get("return-path")
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        if return_path.contains("rsgsv.net")
            || return_path.contains("mcsv.net")
            || return_path.contains("list-manage.com")
            || return_path.contains("ccsend.com")
            || return_path.contains("cmail20.com")
            || return_path.contains("cmail19.com")
        {
            return 0;
        }

        // Extract the registrable domain name (before TLD)
        let name = domain.split('.').next().unwrap_or("");
        if name.len() < 7 {
            return 0; // Short domains are common legitimate names
        }

        // Skip domains containing common English words (likely compound names)
        // BUT first check for spam-keyword domains (long domains with multiple spam indicators)
        if name.len() >= 14 {
            let spam_keywords = [
                "tips", "deals", "offer", "discount", "bargain", "cheap", "promo", "shopping",
                "senior", "savings", "bonus", "reward", "winner", "prize",
            ];
            let keyword_count = spam_keywords.iter().filter(|kw| name.contains(*kw)).count();
            if keyword_count >= 2 {
                return 40;
            }
        }

        let common_words = [
            "travel", "shop", "store", "mail", "tech", "home", "health", "care", "news", "media",
            "cloud", "data", "soft", "ware", "group", "team", "work", "trade", "market", "world",
            "global", "smart", "fast", "best", "real", "safe", "free", "easy", "star", "blue",
            "green", "black", "white", "gold", "silver", "fire", "water", "light", "dark", "think",
            "drive", "sign", "east", "west", "north", "south", "mini", "mega", "street", "vintage",
            "antique", "craft", "avenue", "lane", "park", "square", "place", "hill", "creek",
            "bridge", "lake", "river", "lander", "bull", "strap",
        ];
        if common_words.iter().any(|w| {
            // Require whole-word match: word must be bounded by start/end or non-alpha char
            if let Some(pos) = name.find(w) {
                let before_ok = pos == 0 || !name.as_bytes()[pos - 1].is_ascii_alphabetic();
                let after_ok = pos + w.len() == name.len()
                    || !name.as_bytes()[pos + w.len()].is_ascii_alphabetic();
                // Don't exempt short words before a hyphen in longer domains
                // e.g., "blue-cakex" or "green-lighta" are spam patterns
                let is_short_prefix_before_hyphen = w.len() <= 5
                    && pos == 0
                    && pos + w.len() < name.len()
                    && name.as_bytes()[pos + w.len()] == b'-';
                before_ok && after_ok && !is_short_prefix_before_hyphen
            } else {
                false
            }
        }) {
            return 0;
        }

        // Exempt compound brand names built by concatenating common words, e.g.
        // "craftcloud" (craft+cloud), "smarthome", "bluewater". These have no
        // separators so the whole-word check above misses them, and their internal
        // letter boundaries can create spurious consonant clusters. If two or more
        // common words are found as substrings and together cover most of the
        // alphabetic characters, treat it as a legitimate compound name.
        {
            let alpha_name: String = name.chars().filter(|c| c.is_ascii_alphabetic()).collect();
            if alpha_name.len() >= 8 {
                let mut matched = 0usize;
                let mut covered = 0usize;
                for w in &common_words {
                    if alpha_name.contains(w) {
                        matched += 1;
                        covered += w.len();
                    }
                }
                if matched >= 2 && covered * 100 / alpha_name.len().max(1) >= 60 {
                    return 0;
                }
            }
        }

        // Check for consonant clusters (4+ consonants in a row) — sign of gibberish
        let vowels = "aeiouy";
        let mut consonant_run = 0;
        let mut max_consonant_run = 0;
        for c in name.chars() {
            if c.is_ascii_alphabetic() && !vowels.contains(c) {
                consonant_run += 1;
                max_consonant_run = max_consonant_run.max(consonant_run);
            } else {
                consonant_run = 0;
            }
        }

        // Gibberish domains: long names + severe consonant clusters + no common suffixes
        let has_consonant_cluster = max_consonant_run >= 4;
        let is_long = name.len() >= 10;
        let common_suffixes = [
            "mail", "tech", "shop", "store", "news", "media", "data", "cloud", "soft", "ware",
            "hub", "lab", "dev", "app", "web", "net", "pro", "plus", "max", "one", "corp", "group",
            "team", "work", "flow", "base", "link", "site", "page", "zone", "box",
        ];
        let has_common_suffix = common_suffixes.iter().any(|s| name.ends_with(s));

        if has_consonant_cluster && is_long && !has_common_suffix {
            return 50;
        }

        // Shorter gibberish with severe consonant clusters
        if has_consonant_cluster && name.len() >= 7 && !has_common_suffix {
            return 35;
        }

        0
    }
    /// Detect gibberish usernames from consumer email providers
    fn get_gibberish_username_score(&self, context: &MailContext) -> i32 {
        let from = context.from_header.as_deref().unwrap_or("");
        let email = if let Some(start) = from.find('<') {
            let end = from[start..]
                .find('>')
                .map(|i| start + i)
                .unwrap_or(from.len());
            &from[start + 1..end]
        } else if from.contains('@') {
            from.trim()
        } else {
            return 0;
        };

        let parts: Vec<&str> = email.split('@').collect();
        if parts.len() != 2 {
            return 0;
        }
        let user = parts[0].to_lowercase();
        let domain = parts[1].to_lowercase();

        let consumer_domains = [
            "gmail.com",
            "hotmail.com",
            "outlook.com",
            "yahoo.com",
            "aol.com",
            "live.com",
        ];
        if !consumer_domains.iter().any(|d| domain == *d) {
            return 0;
        }

        // Check for gibberish patterns in username
        let case_transitions = email
            .split('@')
            .next()
            .unwrap_or("")
            .as_bytes()
            .windows(2)
            .filter(|w| {
                (w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
                    || (w[0].is_ascii_uppercase() && w[1].is_ascii_lowercase())
            })
            .count();

        let digit_count = user.chars().filter(|c| c.is_ascii_digit()).count();
        let has_long_digits = digit_count >= 5;
        let is_long = user.len() >= 20;

        // Long random username with many digits
        if is_long && has_long_digits {
            return 40;
        }
        // Many case transitions (mixed case gibberish)
        if case_transitions > 5 {
            return 35;
        }

        0
    }

    fn get_product_sales_spam_score(&self, context: &MailContext) -> i32 {
        let domain = self
            .extract_sender_domain(context)
            .unwrap_or_default()
            .to_lowercase();

        // Use existing established business domain function instead of hardcoding
        if self.is_established_business_domain(&domain) {
            return 0;
        }

        // Exclude botanical gardens and plant organizations
        if domain.contains("garden") || domain.contains("botanical") || domain.contains("nursery") {
            return 0;
        }

        // Exclude resorts and hospitality businesses
        if domain.contains("resort") || domain.contains("hotel") || domain.contains("suncadia") {
            return 0;
        }

        let mut content = String::new();
        if let Some(subject) = &context.subject {
            content.push_str(subject);
        }
        if let Some(body) = &context.body {
            content.push_str(body);
        }

        let content_lower = content.to_lowercase();

        // Exclude legitimate botanical/garden content
        if content_lower.contains("botanical")
            || content_lower.contains("garden")
            || content_lower.contains("bloom")
            || content_lower.contains("plant")
        {
            return 0;
        }

        // Exclude legitimate hospitality content
        if content_lower.contains("resort")
            || content_lower.contains("hotel")
            || content_lower.contains("booking")
            || content_lower.contains("reservation")
        {
            return 0;
        }

        // Product sales from suspicious domains
        let product_patterns = [
            "christmas tree",
            "night light",
            "ceramic",
            "vintage-inspired",
            "festive",
            "holiday decoration",
        ];

        // One of these words alone ("festive", "christmas tree") is ordinary retail copy;
        // the spam stacks several.
        let hits = product_patterns
            .iter()
            .filter(|p| content_lower.contains(**p))
            .count();
        if hits >= 2 {
            // Higher score if from suspicious domain
            if domain.ends_with(".digital") || domain.contains("tax") {
                log::debug!("Product sales spam from suspicious domain");
                return 50;
            }
            return 30;
        }

        0
    }

    /// Check if this email is from the same server (internal forwarding)
    /// Where the message entered our mail servers. See [`classify_origin`].
    async fn mail_origin(&self, context: &MailContext) -> MailOrigin {
        let received = context
            .headers
            .get("received")
            .or_else(|| context.headers.get("Received"))
            .map(|s| s.to_lowercase())
            .unwrap_or_default();

        // Addresses our own servers connect from
        let mut our_ips: Vec<std::net::IpAddr> = Vec::new();
        if let Some(resolver) = self.dns_resolver().await {
            for host in OUR_HOSTS {
                if let Ok(Ok(ips)) =
                    tokio::time::timeout(Duration::from_secs(3), resolver.lookup_ip(*host)).await
                {
                    our_ips.extend(ips.iter());
                }
            }
        }
        let client = context.client_ip.map(|ip| (ip, context.smtp_authenticated));
        classify_origin(client, &received_hops(&received), &our_ips)
    }

    /// Registrable domain that hosts the mailing list: the List-Id host, else the
    /// Sender header's domain. Google's own group domains are not a list host.
    fn list_domain(context: &MailContext) -> Option<String> {
        let header = |name: &str| {
            context
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        let from_list_id = header("list-id").and_then(|v| {
            let id = v.split(['<', '>']).nth(1).unwrap_or(v).trim();
            id.contains('.')
                .then(|| DomainUtils::registrable_domain(&id.to_lowercase()))
        });
        let from_sender = header("sender")
            .and_then(|v| RE_EMAIL_ADDR.find(v))
            .and_then(|m| m.as_str().rsplit('@').next().map(str::to_lowercase))
            .map(|d| DomainUtils::registrable_domain(&d));
        from_list_id
            .into_iter()
            .chain(from_sender)
            .find(|d| !d.is_empty() && d != "google.com" && d != "googlegroups.com")
    }

    /// Domain of the envelope sender (Return-Path), lowercased.
    fn envelope_sender_domain(context: &MailContext) -> Option<String> {
        let return_path = context
            .headers
            .get("Return-Path")
            .or_else(|| context.headers.get("return-path"))?;
        let domain = return_path
            .rsplit('@')
            .next()?
            .trim_end_matches('>')
            .trim()
            .to_lowercase();
        (!domain.is_empty()).then_some(domain)
    }

    /// Whether the envelope sender is in our own domain.
    fn sender_in_our_domain(context: &MailContext) -> Option<String> {
        Self::envelope_sender_domain(context)
            .filter(|d| d == "baddomain.com" || d.ends_with(".baddomain.com"))
    }

    /// Domains of the message's recipients (To header and envelope), lowercased.
    fn recipient_domains(context: &MailContext) -> Vec<String> {
        let to = context
            .headers
            .get("To")
            .or_else(|| context.headers.get("to"))
            .map(String::as_str)
            .unwrap_or("");
        std::iter::once(to)
            .chain(context.recipients.iter().map(String::as_str))
            .flat_map(|field| RE_EMAIL_ADDR.find_iter(field))
            .filter_map(|m| m.as_str().rsplit('@').next().map(str::to_lowercase))
            .collect()
    }

    async fn is_same_server_email(&self, context: &MailContext) -> bool {
        // Check if same-server detection is enabled
        if !self.same_server_detection_enabled {
            return false;
        }

        // Use Return-Path (envelope sender) for actual sender verification, not spoofable From header
        let Some(actual_sender_domain) = Self::envelope_sender_domain(context) else {
            return false;
        };

        // Only accept as same server if the Return-Path domain is one of the
        // recipients' domains: mail between a domain's own addresses, or from one of its
        // subdomains (e.g. root@juliett.baddomain.com delivering to mstowe@baddomain.com
        // for system/cron mail, or an app's contact form mailing its support address).
        // This covers every domain we host, not just our own. The origin check below,
        // which rests on the connecting IP, is what keeps outside hosts from claiming it.
        // A relayed app may also use its own envelope domain while writing From: as one of
        // ours (WordPress mailing the site owner as wordpress@alpha.example).
        let from_domain = context
            .from_header
            .as_deref()
            .and_then(|f| RE_EMAIL_ADDR.find(f))
            .and_then(|m| m.as_str().rsplit('@').next().map(str::to_lowercase));
        let domains_match = Self::recipient_domains(context).iter().any(|recipient| {
            [Some(&actual_sender_domain), from_domain.as_ref()]
                .into_iter()
                .flatten()
                .any(|d| d == recipient || d.ends_with(&format!(".{recipient}")))
        });
        if !domains_match {
            return false;
        }

        // Verify the email actually came from our own servers, not spoofed externally
        match self.mail_origin(context).await {
            MailOrigin::Internal => {
                log::debug!("Legitimate same server email detected: {actual_sender_domain}");
                true
            }
            MailOrigin::External(ip) => {
                log::warn!(
                    "Same-server email REJECTED: external host {ip} spoofing {actual_sender_domain}"
                );
                false
            }
            MailOrigin::Unknown => false,
        }
    }

    /// Detect domain impersonation attacks (high-priority security threat)
    fn get_domain_impersonation_score(&self, context: &MailContext) -> i32 {
        // Get actual sender domain from Return-Path
        let actual_sender_domain = if let Some(return_path) = context.headers.get("Return-Path") {
            if let Some(at_pos) = return_path.rfind('@') {
                let after_at = &return_path[at_pos + 1..];
                if let Some(end_pos) = after_at.find('>') {
                    after_at[..end_pos].trim().to_lowercase()
                } else {
                    after_at.trim().to_lowercase()
                }
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        // Get claimed sender domain from From header
        let claimed_sender_domain = self
            .extract_sender_domain(context)
            .unwrap_or_default()
            .to_lowercase();

        // Protected domains that should never be impersonated
        let protected_domains = [
            "baddomain.com",
            "gmail.com",
            "outlook.com",
            "hotmail.com",
            "yahoo.com",
            "paypal.com",
            "amazon.com",
            "microsoft.com",
            "apple.com",
            "google.com",
        ];

        let mut score = 0;

        // Check for domain impersonation
        for protected_domain in &protected_domains {
            // If From header claims to be from protected domain but Return-Path is different
            if claimed_sender_domain.contains(protected_domain)
                && !actual_sender_domain.contains(protected_domain)
                && !actual_sender_domain.is_empty()
            {
                log::warn!(
                    "CRITICAL: Domain impersonation detected! From: {} (claims {}), Return-Path: {}",
                    claimed_sender_domain, protected_domain, actual_sender_domain
                );

                // Very high score for domain impersonation
                score += 400;
                break;
            }
        }

        // Additional check: suspicious external domains claiming to be internal
        if claimed_sender_domain.contains("baddomain.com")
            && !actual_sender_domain.contains("baddomain.com")
            && !actual_sender_domain.is_empty()
        {
            log::warn!(
                "CRITICAL: Internal domain impersonation! Claimed: {}, Actual: {}",
                claimed_sender_domain,
                actual_sender_domain
            );

            score += 500; // Even higher for internal domain impersonation
        }

        score
    }

    /// Check if this is a legitimate order confirmation from an established business
    fn is_legitimate_order_confirmation(&self, context: &MailContext) -> bool {
        let domain = self
            .extract_sender_domain(context)
            .unwrap_or_default()
            .to_lowercase();

        // Must be from an established business domain
        if !self.is_established_business_domain(&domain) {
            return false;
        }

        // Check for order confirmation patterns in subject and body
        let mut content = String::new();
        if let Some(subject) = &context.subject {
            content.push_str(subject);
        }
        if let Some(body) = &context.body {
            content.push(' ');
            content.push_str(body);
        }

        let content_lower = content.to_lowercase();

        // Order confirmation patterns
        let order_patterns = [
            "order confirmation",
            "order receipt",
            "purchase confirmation",
            "your order",
            "order #",
            "confirmation #",
            "receipt #",
            "order id",
            "order number",
            "purchase receipt",
            "transaction confirmation",
        ];

        for pattern in &order_patterns {
            if content_lower.contains(pattern) {
                log::debug!(
                    "Order confirmation pattern detected: {} from established business: {}",
                    pattern,
                    domain
                );
                return true;
            }
        }

        false
    }

    /// Check if domain is an established business
    fn is_established_business_domain(&self, domain: &str) -> bool {
        self.domain_registry.is_legitimate(domain)
            && !self.domain_registry.is_consumer_email(domain)
    }

    /// Check if domain is a legitimate retailer
    fn is_legitimate_retailer(&self, domain: &str) -> bool {
        self.domain_registry.is_retailer(domain)
    }

    /// Check for legitimate promotional content
    fn has_legitimate_promotional_content(&self, context: &MailContext) -> bool {
        let mut content = String::new();
        if let Some(subject) = &context.subject {
            content.push_str(subject);
        }
        if let Some(body) = &context.body {
            let truncated = if body.len() > 1000 {
                body.chars().take(1000).collect::<String>()
            } else {
                body.clone()
            };
            content.push_str(&truncated);
        }

        let content_lower = content.to_lowercase();

        // Legitimate retail promotional patterns
        let retail_patterns = [
            "save up to",
            "% off",
            "holiday sale",
            "gift",
            "deal",
            "offer",
            "promotion",
            "discount",
            "free shipping",
            "limited time",
        ];

        for pattern in retail_patterns {
            if content_lower.contains(pattern) {
                return true;
            }
        }

        false
    }

    /// Check if domain is a legitimate email service provider
    fn is_legitimate_email_service_provider(&self, domain: &str) -> bool {
        self.domain_registry.is_esp(domain)
    }

    /// Check if domain is an established financial service
    fn is_established_financial_service(&self, domain: &str) -> bool {
        self.domain_registry.is_financial(domain)
    }

    /// Check if domain is a known legitimate partner for a brand
    fn is_known_legitimate_partner(&self, domain: &str, brand: &str) -> bool {
        // Check hardcoded partnerships first
        let hardcoded_partner = match brand {
            "paypal" => {
                // Honey is owned by PayPal
                domain.contains("joinhoney.com") || self.is_subdomain_of(domain, "joinhoney.com")
            }
            "amazon" => {
                // Corporate travel and business services
                domain.contains("bcdtravel.com")
                    || self.is_subdomain_of(domain, "bcdtravel.com")
                    || domain.contains("fidelity.com")
                    || self.is_subdomain_of(domain, "fidelity.com")
                    || domain.contains("amazonmusic.com")
                    || self.is_subdomain_of(domain, "amazonmusic.com")
            }
            _ => false,
        };

        if hardcoded_partner {
            return true;
        }

        // For other cases, check if this is a legitimate business partnership
        // Legitimate partnerships typically have:
        // 1. Valid DKIM authentication
        // 2. Professional email infrastructure (not personal domains)
        // 3. Established financial/business domains
        self.is_likely_legitimate_business_partnership(domain, brand)
    }

    /// Check if this appears to be a legitimate business partnership based on authentication and domain patterns
    fn is_likely_legitimate_business_partnership(&self, domain: &str, brand: &str) -> bool {
        // Must be from established business domains (not personal/suspicious domains)
        let is_business_domain =
            domain.ends_with(".com") || domain.ends_with(".org") || domain.ends_with(".net");

        // Check for established financial/business service patterns
        let is_established_service = domain.contains("fidelity")
            || domain.contains("vanguard")
            || domain.contains("schwab")
            || domain.contains("etrade")
            || domain.contains("tdameritrade")
            || domain.contains("merrilledge")
            || domain.contains("wellsfargo")
            || domain.contains("chase")
            || domain.contains("bankofamerica")
            || domain.contains("benefits")
            || domain.contains("hr")
            || domain.contains("payroll");

        // For Amazon specifically, check for 401k/benefits context
        if brand == "amazon" {
            let is_benefits_context = domain.contains("401k")
                || domain.contains("benefits")
                || domain.contains("retirement")
                || domain.contains("fidelity");

            return is_business_domain && (is_established_service || is_benefits_context);
        }

        // For other brands, require established financial service patterns
        is_business_domain && is_established_service
    }

    /// Check if domain is a discussion/content platform that can mention brands
    fn is_discussion_platform(&self, domain: &str) -> bool {
        let discussion_patterns = [
            "sendgrid.net",
            "quora.com",
            "reddit.com",
            "nextdoor.com",
            "medium.com",
        ];

        for pattern in discussion_patterns {
            if self.is_subdomain_of(domain, pattern) || domain == pattern {
                return true;
            }
        }

        false
    }

    /// Check if domain is suspicious enough to warrant brand mention scrutiny
    fn is_suspicious_domain_for_brand(&self, domain: &str, _brand: &str) -> bool {
        // Only scrutinize brand mentions from obviously unrelated domains
        // Skip legitimate business domains, discussion platforms, etc.

        if self.is_discussion_platform(domain) {
            return false;
        }

        // Skip domains that look like legitimate businesses
        let legitimate_patterns = [
            ".gov",
            ".edu",
            ".org",
            "support.com",
            "mail.",
            "email.",
            "newsletter.",
        ];

        for pattern in legitimate_patterns {
            if domain.contains(pattern) {
                return false;
            }
        }

        // Only flag obviously suspicious domains
        true
    }

    /// Detect personal domains making business claims
    fn get_personal_domain_score(&self, context: &MailContext) -> i32 {
        // A domain that is old and signs its own mail is not a person's domain
        if crate::features::is_authenticated_established_sender(context) {
            return 0;
        }
        let domain = self
            .extract_sender_domain(context)
            .unwrap_or_default()
            .to_lowercase();

        // Check if domain looks like firstname+lastname pattern
        let domain_parts: Vec<&str> = domain.split('.').collect();
        if let Some(main_part) = domain_parts.first() {
            // Simple heuristic: 6-15 chars, no obvious business keywords
            if main_part.len() >= 6
                && main_part.len() <= 15
                && !main_part.contains("business")
                && !main_part.contains("corp")
                && !main_part.contains("inc")
                && !main_part.contains("llc")
            {
                // Check if making business claims
                let mut content = String::new();
                if let Some(subject) = &context.subject {
                    content.push_str(subject);
                }
                if let Some(from_header) = &context.from_header {
                    content.push_str(from_header);
                }

                let content_lower = content.to_lowercase();
                let business_terms = [
                    "customer service",
                    "support team",
                    "emergency kit",
                    "official",
                    "department",
                    "resolution team",
                ];

                for term in business_terms {
                    if content_lower.contains(term) {
                        log::debug!(
                            "Personal domain business claim: {} claiming {}",
                            domain,
                            term
                        );
                        return 25;
                    }
                }
            }
        }

        0
    }

    /// Extract sender domain from context
    fn extract_sender_domain(&self, context: &MailContext) -> Option<String> {
        if let Some(from_header) = &context.from_header {
            if let Some(at_pos) = from_header.rfind('@') {
                let raw = if let Some(end_pos) = from_header[at_pos..].find('>') {
                    &from_header[at_pos + 1..at_pos + end_pos]
                } else {
                    &from_header[at_pos + 1..]
                };
                let domain = sanitize_domain(raw);
                if domain.is_empty() {
                    None
                } else {
                    Some(domain)
                }
            } else {
                None
            }
        } else {
            None
        }
    }

    /// Determine if domain-content mismatch is high confidence
    /// Detects suspicious unsubscribe links that indicate fake mailing lists
    fn has_suspicious_unsubscribe_links(&self, context: &MailContext) -> bool {
        // Skip unsubscribe check for Google Groups - they have legitimate unsubscribe links
        if context.headers.contains_key("x-google-group-id")
            || context.headers.contains_key("X-Google-Group-Id")
        {
            log::info!("Skipping unsubscribe check for Google Groups email");
            return false;
        }

        // Check List-Unsubscribe header (case-insensitive)
        log::info!(
            "Checking unsubscribe links - {} headers total",
            context.headers.len()
        );
        let list_unsubscribe =
            self.get_header_case_insensitive(&context.headers, "List-Unsubscribe");

        if let Some(list_unsubscribe) = list_unsubscribe {
            log::info!("Found List-Unsubscribe header: {}", list_unsubscribe);
            // Extract sender domain for comparison
            let sender_domain = if let Some(from_header) = &context.from_header {
                if let Some(at_pos) = from_header.rfind('@') {
                    if let Some(end_pos) = from_header[at_pos..].find('>') {
                        Some(from_header[at_pos + 1..at_pos + end_pos].to_lowercase())
                    } else {
                        Some(from_header[at_pos + 1..].trim().to_lowercase())
                    }
                } else {
                    None
                }
            } else {
                None
            };

            // Check for suspicious mailto addresses (30+ random characters)
            if let Some(mailto_start) = list_unsubscribe.find("mailto:") {
                if let Some(mailto_end) = list_unsubscribe[mailto_start..].find('@') {
                    let username = &list_unsubscribe[mailto_start + 7..mailto_start + mailto_end];

                    // Whitelist legitimate mailing list services
                    let is_legitimate_service = list_unsubscribe.contains("@googlegroups.com")
                        || list_unsubscribe.contains("@groups.google.com")
                        || list_unsubscribe.contains("@mailchimp.com")
                        || list_unsubscribe.contains("@sendgrid.net");

                    // Check for long random alphanumeric-only usernames (excluding + and - which are used by legitimate services)
                    let alphanumeric_only = username.chars().all(|c| c.is_ascii_alphanumeric());

                    if !is_legitimate_service && username.len() > 30 && alphanumeric_only {
                        log::info!(
                            "Suspicious unsubscribe: long random mailto username ({} chars)",
                            username.len()
                        );
                        return true;
                    }
                }
            }

            // Check for URLs with excessive path segments (>6 segments indicates obfuscation)
            if let Some(http_start) = list_unsubscribe.find("http") {
                if let Some(url_end) = list_unsubscribe[http_start..].find('>') {
                    let url = &list_unsubscribe[http_start..http_start + url_end];
                    let path_segments = url.matches('/').count();
                    if path_segments > 6 {
                        log::debug!(
                            "Suspicious unsubscribe: excessive path segments ({})",
                            path_segments
                        );
                        return true;
                    }

                    // Check for domain mismatch (unsubscribe domain != sender domain)
                    if let Some(sender_domain) = &sender_domain {
                        if let Some(domain_start) = url.find("://") {
                            if let Some(domain_end) = url[domain_start + 3..].find('/') {
                                let unsubscribe_domain =
                                    &url[domain_start + 3..domain_start + 3 + domain_end];

                                log::info!(
                                    "Checking domain mismatch: unsub={} vs sender={}",
                                    unsubscribe_domain,
                                    sender_domain
                                );

                                // Whitelist legitimate mailing list services
                                let is_legitimate_mailing_list = unsubscribe_domain
                                    .contains("groups.google.com")
                                    || unsubscribe_domain.contains("googlegroups.com")
                                    || unsubscribe_domain.contains("mailchimp.com")
                                    || unsubscribe_domain.contains("sendgrid.net");

                                log::info!(
                                    "is_legitimate_mailing_list={}",
                                    is_legitimate_mailing_list
                                );

                                // Allow subdomains but flag completely different domains
                                if !is_legitimate_mailing_list
                                    && !unsubscribe_domain.ends_with(sender_domain)
                                    && !sender_domain.ends_with(unsubscribe_domain)
                                {
                                    log::info!(
                                        "Suspicious unsubscribe: domain mismatch ({} vs {})",
                                        unsubscribe_domain,
                                        sender_domain
                                    );
                                    return true;
                                }
                            }
                        }
                    }
                }
            }

            // Check for image files in unsubscribe URLs (tracking pixels, not real unsubscribe)
            if list_unsubscribe.contains(".jpg")
                || list_unsubscribe.contains(".png")
                || list_unsubscribe.contains(".gif")
            {
                log::info!("Suspicious unsubscribe: contains image file extensions");
                return true;
            }

            log::info!("Unsubscribe link passed all checks - not suspicious");
        } else {
            log::info!("List-Unsubscribe header not found");
        }

        log::info!("has_suspicious_unsubscribe_links returning false");
        false
    }

    /// Check if sender has a suspicious/spammy TLD that shouldn't get mailing list trust
    fn has_suspicious_sender_tld(&self, context: &MailContext) -> bool {
        let domain = self.extract_sender_domain(context).unwrap_or_default();
        let suspicious_tlds = [
            ".skin", ".cfd", ".sbs", ".top", ".xyz", ".click", ".link", ".shop", ".tk", ".ml",
            ".ga", ".cf", ".living", ".icu",
        ];
        suspicious_tlds.iter().any(|tld| domain.ends_with(tld))
    }

    /// Detects obvious spam content that should not get mailing list override
    fn has_obvious_spam_content(&self, context: &MailContext) -> bool {
        let subject = context
            .subject
            .as_ref()
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        let body = context
            .body
            .as_ref()
            .map(|b| b.to_lowercase())
            .unwrap_or_default();
        let from_header = context
            .from_header
            .as_ref()
            .map(|f| f.to_lowercase())
            .unwrap_or_default();

        // Check for legitimate brand domains (should not be flagged)
        let legitimate_brands = [
            "costco.com",
            "williams-sonoma.com",
            "esprovisions.com",
            "amazon.com",
            "walmart.com",
            "target.com",
            "adobe.com",
            "salesforce.com",
            "klaviyomail.com",
        ];

        let is_legitimate_brand = legitimate_brands
            .iter()
            .any(|brand| from_header.contains(brand));

        // SEO and marketing spam patterns
        let seo_patterns = [
            "seo gaps",
            "seo services",
            "seo review",
            "seo issues",
            "seo analysis",
            "seo audit",
            "seo problems",
            "issues stood out",
            "stood out when i looked",
            "traffic daily",
            "search ranking",
            "rankings on google",
            "website optimization",
            "marketing services",
            "noticed gaps",
            "send review",
            "quick review",
            "quick note about your website",
            "exploring your website",
            "website issues",
            "website problems",
            "couple of points",
            "screenshot if you",
            "business opportunity",
            "partnership opportunity",
        ];

        // Clothing and merchandise scam patterns
        let clothing_patterns = [
            "smart looks",
            "professor tee",
            "clothing sale",
            "merchandise offer",
            "tee shirt",
            "apparel deal",
        ];

        // Social engineering and technical scam patterns
        let social_eng_patterns = [
            "screenshot of the error",
            "would you like me to send",
            "technical assistance",
        ];

        // Financial spam patterns (more specific to avoid legitimate discussions)
        let financial_patterns = [
            "refinance rates",
            "lock in your savings",
            "mortgage rates are here",
            "fha rate guide",
            "lower refinance rates",
        ];

        // Health and diet spam patterns
        let health_patterns = [
            "dietmiracle",
            "keto miracle",
            "weight loss miracle",
            "health supplement",
        ];

        // Promotional/marketing spam patterns (common in mailing list spoofing)
        let promotional_patterns = [
            "turn your tv into",
            "smart tv",
            "plug & play",
            "regain control",
            "control of your finances",
            "free test",
            "15% off your entire purchase",
            "water safe",
            "get a free test",
            "smart device",
            "financial control",
        ];

        // Check subject for suspicious special characters
        if subject.matches(&['.', '?', '%', '#'][..]).count() >= 3 {
            log::debug!("Detected suspicious subject with excessive special characters");
            return true;
        }

        for pattern in &seo_patterns {
            if subject.contains(pattern) || body.contains(pattern) {
                log::debug!("Detected SEO spam pattern: {}", pattern);
                return true;
            }
        }

        for pattern in &clothing_patterns {
            if subject.contains(pattern) || body.contains(pattern) {
                log::debug!("Detected clothing spam pattern: {}", pattern);
                return true;
            }
        }

        for pattern in &social_eng_patterns {
            if subject.contains(pattern) || body.contains(pattern) {
                log::debug!("Detected social engineering pattern: {}", pattern);
                return true;
            }
        }

        for pattern in &financial_patterns {
            if subject.contains(pattern) || body.contains(pattern) || from_header.contains(pattern)
            {
                log::debug!("Detected financial spam pattern: {}", pattern);
                return true;
            }
        }

        for pattern in &health_patterns {
            if subject.contains(pattern) || body.contains(pattern) || from_header.contains(pattern)
            {
                log::debug!("Detected health spam pattern: {}", pattern);
                return true;
            }
        }

        for pattern in &promotional_patterns {
            if (subject.contains(pattern) || body.contains(pattern)) && !is_legitimate_brand {
                log::debug!("Detected promotional spam pattern: {}", pattern);
                return true;
            }
        }

        // Check for known promotional campaign domains
        let promotional_domains = [
            "theabsolutionist.com", // Sends TV, finance, water safety campaigns
        ];

        // Check for legitimate brand domains (should not be flagged)
        let legitimate_brands = [
            "costco.com",
            "williams-sonoma.com",
            "esprovisions.com",
            "amazon.com",
            "walmart.com",
            "target.com",
            "adobe.com",
            "salesforce.com",
            "klaviyomail.com",
        ];

        let is_legitimate_brand = legitimate_brands
            .iter()
            .any(|brand| from_header.contains(brand));

        if !is_legitimate_brand {
            for domain in &promotional_domains {
                if from_header.contains(domain) {
                    log::debug!("Detected promotional campaign domain: {}", domain);
                    return true;
                }
            }
        }

        // Check for Google Groups sender domain mismatch (strong spam indicator)
        let has_google_groups = context.headers.iter().any(|(name, value)| {
            let name_lower = name.to_lowercase();
            let value_lower = value.to_lowercase();
            name_lower == "x-google-group-id"
                || (name_lower == "list-id" && value_lower.contains("googlegroups.com"))
        });

        if has_google_groups {
            // Extract sender domain from From header
            if let Some(from_header) = &context.from_header {
                if let Some(at_pos) = from_header.rfind('@') {
                    let sender_domain = &from_header[at_pos + 1..].to_lowercase();
                    // If sender domain doesn't match the Google Groups domain, it's suspicious
                    if !sender_domain.contains("googlegroups.com")
                        && !sender_domain.contains("google.com")
                    {
                        // Check if it's a known SEO/marketing domain
                        let suspicious_domains =
                            ["seoagency", "digitalagency", "marketing", "webagency"];
                        for domain_pattern in &suspicious_domains {
                            if sender_domain.contains(domain_pattern) {
                                log::debug!("Detected Google Groups sender domain mismatch with SEO domain: {}", sender_domain);
                                return true;
                            }
                        }
                    }
                }
            }
        }

        // Check for sender name inconsistency (mailing list spoofing indicator)
        if let Some(from_header) = &context.from_header {
            // Extract display name and email domain
            if let Some(lt_pos) = from_header.find('<') {
                let display_name = from_header[..lt_pos].trim().to_lowercase();
                if let Some(at_pos) = from_header.rfind('@') {
                    let domain_part = &from_header[at_pos + 1..].to_lowercase();

                    // Flag suspicious sender name patterns
                    let suspicious_senders = [
                        ("flixy insider", "theabsolutionist.com"),
                        ("ndr support", "theabsolutionist.com"),
                        ("your clean water source", "theabsolutionist.com"),
                    ];

                    for (sender_name, domain) in &suspicious_senders {
                        if display_name.contains(sender_name) && domain_part.contains(domain) {
                            log::debug!(
                                "Detected suspicious sender name/domain mismatch: {} from {}",
                                sender_name,
                                domain
                            );
                            return true;
                        }
                    }

                    // Flag extremely long email addresses (often spam)
                    if let Some(gt_pos) = from_header.rfind('>') {
                        let email_part = &from_header[lt_pos + 1..gt_pos];
                        if email_part.len() > 60 {
                            log::debug!(
                                "Detected suspiciously long email address: {} chars",
                                email_part.len()
                            );
                            return true;
                        }
                    }
                }
            }
        }

        false
    }
}

#[cfg(test)]
mod mime_extraction_tests {
    use super::FilterEngine;

    fn extract(content_type: &str, body: &str) -> Option<String> {
        FilterEngine::extract_mime_text_part(&body.replace('\n', "\r\n"), content_type)
    }

    #[test]
    fn nested_alternative_with_folded_header_and_mixed_case_boundary() {
        // multipart/mixed > multipart/alternative + PDF, as sent by most billing
        // systems. The nested Content-Type is folded and its boundary has
        // upper-case letters.
        let body = "\
--outer_Xy
Content-Type: multipart/alternative;
\tboundary=\"Inner_AbC\"

--Inner_AbC
Content-Type: text/plain; charset=utf-8

Plain receipt
--Inner_AbC
Content-Type: text/html; charset=\"iso-8859-1\"
Content-Transfer-Encoding: quoted-printable

<p>Receipt for Jos=E9: $20.06</p>
--Inner_AbC--

--outer_Xy
Content-Type: application/pdf; name=\"Invoice.pdf\"
Content-Disposition: attachment; filename=\"Invoice.pdf\"
Content-Transfer-Encoding: base64

JVBERi0xLjQKaepw8p4pppomsqplbmrzdhjl
--outer_Xy--
";
        let text = extract("multipart/mixed; boundary=\"outer_Xy\"", body).unwrap();
        assert!(text.contains("<p>Receipt for José: $20.06</p>"), "{text:?}");
        assert!(
            !text.contains('\r'),
            "line endings must be normalized: {text:?}"
        );
        assert!(
            !text.contains("JVBERi0"),
            "attachment data leaked: {text:?}"
        );
    }

    #[test]
    fn text_attachment_is_not_the_body() {
        // A reply with a certificate attached as a text/plain file. The message
        // itself is inside a nested multipart/alternative.
        let body = "\
--b1
Content-Type: multipart/alternative;
\tboundary=\"b1_Alt\"

--b1_Alt
Content-Type: text/plain; charset=utf-8

Please install the attached certificate.
--b1_Alt--

--b1
Content-Type: text/plain; name=\"ssl.txt\"
Content-Disposition: attachment; filename=\"ssl.txt\"

-----BEGIN CERTIFICATE-----
MIIEszCCA5ugAwIBAgIQ
-----END CERTIFICATE-----
--b1--
";
        let text = extract("multipart/mixed; boundary=b1", body).unwrap();
        assert!(text.contains("Please install the attached certificate."));
        assert!(!text.contains("BEGIN CERTIFICATE"), "{text:?}");
    }

    #[test]
    fn plain_text_is_used_when_there_is_no_html() {
        let body = "\
--b2
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: base64

SGVsbG8gd29ybGQ=
--b2--
";
        assert_eq!(
            extract("multipart/alternative; boundary=b2", body)
                .as_deref()
                .map(str::trim),
            Some("Hello world")
        );
    }

    #[test]
    fn attachments_only_has_no_text() {
        let body = "\
--b3
Content-Type: application/zip; name=\"x.zip\"
Content-Disposition: attachment; filename=\"x.zip\"
Content-Transfer-Encoding: base64

UEsDBAoAAAAAAA==
--b3--
";
        assert_eq!(extract("multipart/mixed; boundary=b3", body), None);
    }
}

#[cfg(test)]
mod credential_phishing_tests {
    use super::{is_known_link_infra, FilterEngine, MailContext};
    use crate::heuristic_config::Config;
    use base64::Engine as _;
    use std::collections::HashMap;

    fn phish(link: &str) -> MailContext {
        let mut headers = HashMap::new();
        headers.insert("to".to_string(), "victim@example.org".to_string());
        MailContext {
            from_header: Some("Mail Support <rose@sender-domain.example>".to_string()),
            subject: Some("Prompt Verification Required for victim@example.org".to_string()),
            body: Some(format!(
                "<p>We detected an error in your mailbox victim@example.org. Please verify your \
                 credentials to resolve this issue.</p><a href=\"{link}\">Verify Now</a>"
            )),
            headers,
            ..Default::default()
        }
    }

    fn score(context: &MailContext) -> i32 {
        // Building the engine compiles every rule, so share one across the tests
        static ENGINE: std::sync::OnceLock<FilterEngine> = std::sync::OnceLock::new();
        ENGINE
            .get_or_init(|| FilterEngine::new(Config::default()).unwrap())
            .credential_phishing_score(context)
            .0
    }

    #[test]
    fn mailbox_credential_phish_is_scored() {
        let fragment = base64::engine::general_purpose::STANDARD.encode("victim@example.org");
        assert_eq!(
            score(&phish("https://webmail-autho.phish.example/login")),
            70
        );
        // A phishing kit pre-filling the victim's address adds to it
        assert_eq!(
            score(&phish(&format!(
                "https://webmail-autho.phish.example/login#{fragment}"
            ))),
            110
        );
    }

    fn sync_phish(link: &str, signature: &str) -> MailContext {
        let mut context = phish(link);
        context.subject = Some("Sync Messages".to_string());
        context.body = Some(format!(
            "<p>We noticed that your email&nbsp;: victim@example.org failed to sync messages \
             to your inbox.</p><p>Review these messages and choose what happens to them.</p>\
             <a href=\"{link}\">Review Messages</a><p>Messages older than 10 days will be \
             removed</p><p>Thank you,<br>{signature}</p>"
        ));
        context
    }

    #[test]
    fn mailbox_trouble_pretext_is_scored() {
        // Pretext wording, link unrelated to both sides, recipient's address in the link
        assert_eq!(
            score(&sync_phish(
                "https://phish.example/?u=victim@example.org",
                "Support Team"
            )),
            110
        );
        // Signed as the recipient's own domain administrator
        assert_eq!(
            score(&sync_phish(
                "https://phish.example/?u=victim@example.org",
                "example.org&nbsp;Administrator"
            )),
            140
        );
        // No address in the link and no mailbox wording or signature: not enough
        assert_eq!(
            score(&sync_phish("https://phish.example/review", "Support Team")),
            0
        );
        // The sender's own domain is not an impersonation of the recipient's
        assert_eq!(
            score(&sync_phish(
                "https://phish.example/review",
                "sender-domain.example Administrator"
            )),
            0
        );
    }

    #[test]
    fn links_to_sender_or_recipient_are_not_unrelated() {
        assert_eq!(score(&phish("https://www.sender-domain.example/verify")), 0);
        assert_eq!(score(&phish("https://mail.example.org/settings")), 0);
    }

    #[test]
    fn no_credential_request_no_score() {
        let mut context = phish("https://webmail-autho.phish.example/login");
        context.subject = Some("Newsletter".to_string());
        context.body = Some(
            "<p>Read our latest news.</p><a href=\"https://news.other.example\">More</a>".into(),
        );
        assert_eq!(score(&context), 0);
    }

    #[test]
    fn marketing_footer_and_pixels_are_not_a_mailbox_phish() {
        // "update your account" + recipient address in the footer + a tracking pixel
        let mut context = phish("https://www.sender-domain.example/account");
        context.subject = Some("Come back for $1".to_string());
        context.body = Some(
            "<p>Changed your billing information? Please update your account information.</p>\
             <a href=\"https://www.sender-domain.example/account\">Update</a>\
             <img src=\"https://pxl.tracker.example/p.gif\">\
             <p>This email was sent to victim@example.org</p>"
                .into(),
        );
        assert_eq!(score(&context), 0);
    }

    fn anomalies(context: &MailContext) -> Vec<String> {
        static ENGINE: std::sync::OnceLock<FilterEngine> = std::sync::OnceLock::new();
        ENGINE
            .get_or_init(|| FilterEngine::new(Config::default()).unwrap())
            .delivery_anomaly_score(context)
            .1
    }

    #[test]
    fn cloud_storage_pages_are_delivery_anomalies() {
        let mut context = phish("https://bucket.sfo2.digitaloceanspaces.com/1.html#x");
        assert_eq!(
            anomalies(&context),
            ["link to a web page hosted in cloud storage (bucket.sfo2.digitaloceanspaces.com)"]
        );
        context.body =
            Some("<a href=\"https://files.s3.us-east-1.amazonaws.com/a.pdf\">x</a>".into());
        assert_eq!(
            anomalies(&context),
            ["link into cloud storage (files.s3.us-east-1.amazonaws.com)"]
        );
        // Images hosted in storage are fine
        context.body = Some(
            "<p>Your monthly statement is ready, and we have added some new features to the \
             account pages this month.</p><img src=\"https://bucket.s3.amazonaws.com/logo.png\">"
                .into(),
        );
        assert!(anomalies(&context).is_empty());
    }

    #[test]
    fn empty_list_mail_is_a_probe() {
        let mut context = phish("https://www.sender-domain.example/");
        context.subject = Some(String::new());
        context.body = Some("1".into());
        context.headers.insert(
            "list-unsubscribe".into(),
            "<https://sender-domain.example/u>".into(),
        );
        assert_eq!(
            anomalies(&context),
            ["list mail with no subject and no content"]
        );
        context.subject = Some("Weekly news".into());
        assert!(anomalies(&context).is_empty());
    }

    #[test]
    fn empty_message_without_list_headers_is_a_probe() {
        let mut context = phish("https://www.sender-domain.example/");
        context.subject = Some(String::new());
        context.body = Some("1".into());
        assert_eq!(
            anomalies(&context),
            ["message with no subject and no content"]
        );
        context
            .headers
            .insert("in-reply-to".into(), "<a@b.example>".into());
        assert!(anomalies(&context).is_empty());
        context.headers.clear();
        context.body = Some("Thanks, see you then".into());
        assert!(anomalies(&context).is_empty());
        context.body = Some("1".into());
        context.smtp_authenticated = true;
        assert!(anomalies(&context).is_empty());
    }

    #[test]
    fn unfilled_template_placeholder_in_a_link_is_an_anomaly() {
        for link in [
            "https://www.google.com/url?q=https://x.example/?dpr%3D%5B%5B-Email-%5D%5D%26z%3D1",
            "https://x.example/?u=[[-Email-]]",
            "https://x.example/?u=%7B%7B%20email%20%7D%7D",
            "https://x.example/?u=%%EMAIL%%",
        ] {
            assert_eq!(
                anomalies(&phish(link)),
                ["link contains an unfilled template placeholder"],
                "{link}"
            );
        }
        assert!(anomalies(&phish("https://x.example/?u=a%5Bb&v=%25")).is_empty());
    }

    #[test]
    fn picture_with_a_line_of_text_is_an_anomaly() {
        let mut context = phish("https://www.sender-domain.example/");
        context.body = Some(
            "<style>P {margin:0}</style><p>Discover practical picks.</p><img src=\"cid:abc\">\
             <p>To unsubscribe from this group, send an email to x@y.example.</p>"
                .into(),
        );
        assert_eq!(
            anomalies(&context),
            ["image-led message with almost no text"]
        );
        // A tracking pixel is not a picture
        context.body =
            Some("<p>Hi.</p><img src=\"http://t.example/p.gif\" width=\"1\" height=\"1\">".into());
        assert!(anomalies(&context).is_empty());
        // Real text around the picture
        context.body = Some(format!(
            "<img src=\"cid:abc\"><p>{}</p>",
            "We are writing to tell you about the changes to your account this month. ".repeat(3)
        ));
        assert!(anomalies(&context).is_empty());
    }

    #[test]
    fn form_data_message_is_a_delivery_anomaly() {
        let mut context = phish("https://www.sender-domain.example/");
        context.headers.insert(
            "content-type".into(),
            "multipart/form-data; boundary=x".into(),
        );
        assert_eq!(anomalies(&context), ["message body is multipart/form-data"]);
    }

    #[test]
    fn marketing_platform_tracking_domains_are_infrastructure() {
        assert!(is_known_link_infra("mkt3838.com"));
        assert!(is_known_link_infra("eoaclk.com"));
        assert!(!is_known_link_infra("mkt.com"));
        assert!(!is_known_link_infra("mktx38.com"));
        assert!(!is_known_link_infra("phish.example"));
    }
}

#[cfg(test)]
mod match_only_pattern_tests {
    use super::match_only_pattern;

    #[test]
    fn strips_leading_and_trailing_gaps() {
        assert_eq!(
            match_only_pattern("(?i).{0,100}(a.{0,100}b|c).*"),
            "(?i)(a.{0,100}b|c)"
        );
        assert_eq!(match_only_pattern(".*foo.*?"), "foo");
        assert_eq!(match_only_pattern("(?is).{0,30}x"), "(?is)x");
        assert_eq!(match_only_pattern("x.{0,20}"), "x");
    }

    #[test]
    fn keeps_everything_else() {
        for p in [
            "^.{0,100}x", // anchored: the prefix limits where x may start
            "(?i:a).*b",  // a group, not inline flags
            r"foo\.*",    // repeated literal dot
            r"foo\\.*",   // escaped backslash, then a real gap: stripped below
            "a.{0,100}b", // inner gap changes the meaning
            ".{1,5}x",    // minimum length > 0 is not a no-op
        ] {
            let expected = if p == r"foo\\.*" { r"foo\\" } else { p };
            assert_eq!(match_only_pattern(p), expected, "{p}");
        }
    }
}

#[cfg(test)]
mod received_hop_tests {
    use super::received_hops;

    #[test]
    fn helo_name_is_not_the_connecting_address() {
        let received = "from hotel.baddomain.com (23-95-222-152-host.colocrossing.com [23.95.222.152] (may be forged)) by juliett.baddomain.com (8.18.2) with esmtps id x; from [10.88.0.4] (240.242.189.35.bc.googleusercontent.com [35.189.242.240]) by hotel.baddomain.com (8.16.1) with esmtp id y";
        let hops = received_hops(received);
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[0].by, "juliett.baddomain.com");
        assert_eq!(hops[0].ip, Some("23.95.222.152".parse().unwrap()));
        assert_eq!(hops[1].by, "hotel.baddomain.com");
        assert_eq!(hops[1].ip, Some("35.189.242.240".parse().unwrap()));
        assert!(!hops[1].authenticated);
    }

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn connection_from_loopback_or_private_is_internal() {
        use super::{classify_origin, MailOrigin};
        // The user's web mail host relays through localhost; no hop of ours is visible yet
        assert_eq!(
            classify_origin(Some((ip("127.0.0.1"), false)), &[], &[]),
            MailOrigin::Internal
        );
        assert_eq!(
            classify_origin(Some((ip("10.168.0.5"), false)), &[], &[]),
            MailOrigin::Internal
        );
    }

    #[test]
    fn unauthenticated_public_client_is_external_whatever_it_claims() {
        use super::{classify_origin, MailOrigin};
        // HELO [10.88.0.4] is in the (ignored) Received text; the connection is what counts
        let hops = received_hops("from [10.88.0.4] (host.example [35.189.242.240]) by hotel.baddomain.com with esmtp id y");
        assert_eq!(
            classify_origin(Some((ip("35.189.242.240"), false)), &hops, &[]),
            MailOrigin::External(ip("35.189.242.240"))
        );
        // The same message seen from the next server, whose peer is our hotel
        let ours = [ip("23.95.222.152")];
        assert_eq!(
            classify_origin(Some((ip("23.95.222.152"), false)), &hops, &ours),
            MailOrigin::External(ip("35.189.242.240"))
        );
    }

    #[test]
    fn authenticated_clients_and_our_servers_are_trusted() {
        use super::{classify_origin, MailOrigin};
        assert_eq!(
            classify_origin(Some((ip("69.180.255.254"), true)), &[], &[]),
            MailOrigin::Internal
        );
        let ours = [ip("23.95.222.152")];
        assert_eq!(
            classify_origin(Some((ip("23.95.222.152"), false)), &[], &ours),
            MailOrigin::Internal
        );
        assert_eq!(classify_origin(None, &[], &[]), MailOrigin::Unknown);
    }

    #[test]
    fn authenticated_and_local_submissions() {
        let hops = received_hops(
            "from laptop (c-1-2-3-4.example.net [1.2.3.4]) by hotel.baddomain.com with esmtpsa id z",
        );
        assert!(hops[0].authenticated);
        let hops = received_hops(
            "from localhost (localhost [127.0.0.1]) by hotel.baddomain.com with esmtp id a (from root@localhost) by hotel.baddomain.com id b",
        );
        assert_eq!(hops[0].ip, Some("127.0.0.1".parse().unwrap()));
    }
}

#[cfg(test)]
mod same_server_tests {
    use super::{FilterEngine, MailContext};
    use crate::heuristic_config::Config;
    use std::collections::HashMap;

    fn engine() -> FilterEngine {
        FilterEngine::new(Config::default()).unwrap()
    }

    /// An app on a hosted domain mailing that domain's own support address
    fn contact_form(client: &str) -> MailContext {
        let mut headers = HashMap::new();
        headers.insert(
            "Return-Path".to_string(),
            "<no-reply@app.example>".to_string(),
        );
        headers.insert("To".to_string(), "support@app.example".to_string());
        MailContext {
            headers,
            client_ip: Some(client.parse().unwrap()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn local_mail_within_a_hosted_domain_is_same_server() {
        assert!(
            engine()
                .is_same_server_email(&contact_form("127.0.0.1"))
                .await
        );
    }

    #[tokio::test]
    async fn an_app_writing_as_one_of_our_domains_is_same_server() {
        let mut context = contact_form("127.0.0.1");
        context.headers.insert(
            "Return-Path".to_string(),
            "<no-reply@elsewhere.example>".to_string(),
        );
        context
            .headers
            .insert("To".to_string(), "queued@app.example".to_string());
        context.from_header = Some("WordPress <wordpress@alpha.app.example>".to_string());
        assert!(engine().is_same_server_email(&context).await);
        // The same headers from an outside host are not exempt
        context.client_ip = Some("203.0.113.9".parse().unwrap());
        assert!(!engine().is_same_server_email(&context).await);
    }

    #[tokio::test]
    async fn the_same_envelope_from_an_outside_host_is_not() {
        assert!(
            !engine()
                .is_same_server_email(&contact_form("203.0.113.9"))
                .await
        );
    }

    #[tokio::test]
    async fn local_mail_to_another_domain_is_not_exempt() {
        let mut context = contact_form("127.0.0.1");
        context
            .headers
            .insert("To".to_string(), "someone@elsewhere.example".to_string());
        assert!(!engine().is_same_server_email(&context).await);
    }
}
