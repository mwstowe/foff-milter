use crate::dkim_verification::{DkimAuthStatus, DkimVerifier, DomainAlignment};
use crate::features::{FeatureExtractor, FeatureScore};
use crate::MailContext;
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub enum AuthenticationRisk {
    Secure,     // All authentication methods pass
    Standard,   // Some authentication methods pass
    Suspicious, // Mixed authentication results
    Insecure,   // No or failed authentication
    Spoofed,    // Clear signs of spoofing
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthenticationConfig {
    pub trusted_domains: Vec<String>, // Domains that should always have auth
    pub esp_domains: Vec<String>,     // ESP domains with special handling
    pub suspicious_patterns: Vec<String>, // Patterns indicating auth bypass attempts
    pub scoring: AuthenticationScoring,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthenticationScoring {
    pub dkim_pass_boost: i32,
    /// Penalty applied when DKIM passes but the signing domain is misaligned with
    /// the From domain and the misalignment is not explained by a recognized ESP.
    /// Positive value = more suspicious. Replaces the (incorrectly granted) pass bonus.
    #[serde(default = "default_dkim_misaligned_penalty")]
    pub dkim_misaligned_penalty: i32,
    pub spf_pass_boost: i32,
    pub dmarc_pass_boost: i32,
    pub auth_failure_penalty: i32,
    pub spoofing_penalty: i32,
    pub missing_auth_penalty: i32,
}

fn default_dkim_misaligned_penalty() -> i32 {
    15
}

#[derive(Debug, Clone)]
pub struct AuthenticationAnalyzer {
    config: AuthenticationConfig,
}

impl AuthenticationAnalyzer {
    pub fn new(config: AuthenticationConfig) -> Self {
        Self { config }
    }

    /// Comprehensive authentication analysis
    pub fn analyze_authentication(
        &self,
        context: &MailContext,
    ) -> (AuthenticationRisk, i32, Vec<String>) {
        let mut score = 0;
        let mut evidence = Vec::new();
        let mut risk_factors = 0;

        // Extract sender domain - prioritize From header for forwarded mail
        let sender_domain = if let Some(from_header) = &context.from_header {
            // For forwarded mail, use the From header (original sender) not envelope sender.
            // Take the address in angle brackets: the display name may itself contain an
            // address (`"service@paypal.com" <service@paypal.com>`).
            crate::milter::extract_email_from_header(from_header)
                .and_then(|addr| self.extract_domain(&addr))
                .or_else(|| self.extract_domain(from_header))
                .unwrap_or_default()
        } else if let Some(sender) = &context.sender {
            self.extract_domain(sender).unwrap_or_default()
        } else {
            return (
                AuthenticationRisk::Insecure,
                self.config.scoring.missing_auth_penalty,
                vec!["No sender information available".to_string()],
            );
        };

        // Analyze DKIM first to determine if we have sufficient authentication
        let dkim_result = DkimVerifier::verify(&context.headers, Some(&sender_domain));
        let dkim_passes = matches!(dkim_result.auth_status, DkimAuthStatus::Pass);

        match dkim_result.auth_status {
            DkimAuthStatus::Pass => {
                evidence.push("DKIM authentication passed".to_string());

                // If the DKIM signing domain matches an email domain embedded in the
                // From display name, the sender is cryptographically backing the identity
                // it claims — even when delivered via a third-party ESP (e.g. Pershing
                // via Azure: display name edelivery@investor.pershing.com, d=investor.
                // pershing.com). This legitimizes an otherwise brand-borrowed Message-ID.
                if let Some(from) = context.from_header.as_deref() {
                    if let Some(lt) = from.find('<') {
                        let display = &from[..lt];
                        // Email domain embedded in the display name text
                        if let Some(at) = display.find('@') {
                            let claimed: String = display[at + 1..]
                                .chars()
                                .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
                                .collect::<String>()
                                .to_lowercase();
                            let matches = !claimed.is_empty()
                                && dkim_result.domains.iter().any(|d| {
                                    let dkim_dom = d.to_lowercase();
                                    dkim_dom == claimed
                                        || dkim_dom.ends_with(&format!(".{}", claimed))
                                        || claimed.ends_with(&format!(".{}", dkim_dom))
                                });
                            if matches {
                                evidence
                                    .push("DKIM domain matches display name identity".to_string());
                            }
                        }
                    }
                }

                // The dkim_pass_boost (a negative "trust" bonus) must only be granted
                // when the signing domain (d=) is aligned with the From domain, or when
                // the misalignment is explained by a recognized ESP. A bare "dkim=pass"
                // on an unrelated throwaway signing domain (e.g. *.gappssmtp.com signing
                // for a spoofed brand) is a common phishing pattern and must NOT earn the
                // authentication bonus. See analyze note: misaligned-but-signed phishing.
                match dkim_result.domain_alignment {
                    DomainAlignment::Aligned => {
                        score += self.config.scoring.dkim_pass_boost;
                        evidence.push("DKIM domain properly aligned".to_string());
                    }
                    DomainAlignment::Misaligned {
                        dkim_domain,
                        sender_domain,
                    } => {
                        // Check if this is a legitimate ESP - reduce penalty
                        let is_esp_misalignment =
                            self.config.esp_domains.iter().any(|esp| {
                                dkim_domain.contains(esp) || sender_domain.contains(esp)
                            });

                        // A DKIM-authenticated organizational identity delivered
                        // via a recognized ESP (signing domain shares the envelope
                        // Return-Path's registrable domain) is legitimate even when
                        // the From header is CDN-fronted and thus "misaligned" with
                        // the signing domain. Example: Travelers via Salesforce
                        // (From ...@e7269.dscx.akamaiedge.net, d=email.travelers.com,
                        // Return-Path bounce.email.travelers.com). Treat like an ESP
                        // misalignment: keep the pass bonus, add no risk factor.
                        let authenticated_org_identity =
                            crate::features::is_dkim_authenticated_org_identity(context);

                        if is_esp_misalignment || authenticated_org_identity {
                            // Recognized ESP: still trustworthy, keep the pass bonus.
                            score += self.config.scoring.dkim_pass_boost;
                            evidence.push(format!(
                                "DKIM domain misaligned but legitimate ESP: {} vs {}",
                                dkim_domain, sender_domain
                            ));
                            // Don't add risk factor for ESP misalignment
                        } else {
                            // Genuine misalignment: withhold the pass bonus and treat the
                            // misalignment as a risk signal instead of a trust signal.
                            score += self.config.scoring.dkim_misaligned_penalty;
                            evidence.push(format!(
                                "DKIM domain misaligned: {} vs {}",
                                dkim_domain, sender_domain
                            ));
                            risk_factors += 1;
                        }
                    }
                    DomainAlignment::Unknown => {
                        // Alignment could not be established: do not grant the bonus.
                        evidence.push("DKIM domain alignment unknown".to_string());
                        risk_factors += 1;
                    }
                }
            }
            DkimAuthStatus::Fail(reason) => {
                score += self.config.scoring.auth_failure_penalty;
                evidence.push(format!("DKIM authentication failed: {}", reason));
                risk_factors += 2;
            }
            DkimAuthStatus::None => {
                evidence.push("No DKIM signature found".to_string());
                if self.should_have_dkim(&sender_domain) {
                    score += self.config.scoring.missing_auth_penalty;
                    risk_factors += 1;
                }
            }
            DkimAuthStatus::TempError => {
                evidence.push("DKIM temporary error".to_string());
                risk_factors += 1;
            }
            DkimAuthStatus::PermError => {
                evidence.push("DKIM permanent error".to_string());
                risk_factors += 2;
            }
        }

        // Analyze SPF
        let spf_result = self.analyze_spf(&context.headers);
        match spf_result {
            SpfResult::Pass => {
                score += self.config.scoring.spf_pass_boost;
                evidence.push("SPF authentication passed".to_string());
            }
            SpfResult::Fail => {
                score += self.config.scoring.auth_failure_penalty;
                evidence.push("SPF authentication failed".to_string());
                risk_factors += 2;
            }
            SpfResult::SoftFail => {
                evidence.push("SPF soft fail".to_string());
                risk_factors += 1;
            }
            SpfResult::None => {
                evidence.push("No SPF record found".to_string());
                if self.should_have_spf(&sender_domain) {
                    score += self.config.scoring.missing_auth_penalty / 2;
                    risk_factors += 1;
                }
            }
            SpfResult::Unknown => {
                evidence.push("SPF result unknown".to_string());
                // If DKIM passes, don't penalize for unknown SPF
                if !dkim_passes {
                    // Don't penalize ESPs for unknown SPF results
                    let sender_domain = context
                        .from_header
                        .as_deref()
                        .and_then(|from| from.split('@').nth(1))
                        .unwrap_or("");
                    let is_esp = self
                        .config
                        .esp_domains
                        .iter()
                        .any(|esp| sender_domain.contains(esp));
                    if !is_esp {
                        risk_factors += 1;
                    }
                }
            }
        }

        // Analyze DMARC
        let dmarc_result = self.analyze_dmarc(&context.headers);
        match dmarc_result {
            DmarcResult::Pass => {
                score += self.config.scoring.dmarc_pass_boost;
                evidence.push("DMARC authentication passed".to_string());
            }
            DmarcResult::Fail => {
                score += self.config.scoring.auth_failure_penalty;
                evidence.push("DMARC authentication failed".to_string());
                risk_factors += 2;
            }
            DmarcResult::None => {
                evidence.push("No DMARC policy found".to_string());
            }
            DmarcResult::Unknown => {
                evidence.push("DMARC result unknown".to_string());
                // If DKIM passes, don't penalize for unknown DMARC
                if !dkim_passes {
                    // Don't penalize ESPs for unknown DMARC results
                    let sender_domain = context
                        .from_header
                        .as_deref()
                        .and_then(|from| from.split('@').nth(1))
                        .unwrap_or("");
                    let is_esp = self
                        .config
                        .esp_domains
                        .iter()
                        .any(|esp| sender_domain.contains(esp));
                    if !is_esp {
                        risk_factors += 1;
                    }
                }
            }
        }

        // Check for spoofing indicators
        let spoofing_score = self.detect_spoofing_attempts(context);
        if spoofing_score > 0 {
            score += spoofing_score;
            evidence.push("Potential spoofing attempt detected".to_string());
            risk_factors += 3;
        }

        // Determine overall risk level
        let risk_level = match risk_factors {
            0 => AuthenticationRisk::Secure,
            1..=2 => AuthenticationRisk::Standard,
            3..=4 => AuthenticationRisk::Suspicious,
            5..=6 => AuthenticationRisk::Insecure,
            _ => AuthenticationRisk::Spoofed,
        };

        (risk_level, score, evidence)
    }

    /// Check if domain should have DKIM
    fn should_have_dkim(&self, domain: &str) -> bool {
        // Major domains and ESPs should have DKIM
        self.config
            .trusted_domains
            .iter()
            .any(|d| domain.contains(d))
            || self.config.esp_domains.iter().any(|d| domain.contains(d))
            || self.is_major_domain(domain)
    }

    /// Check if domain should have SPF
    fn should_have_spf(&self, domain: &str) -> bool {
        // Most legitimate domains should have SPF
        self.is_major_domain(domain)
            || self
                .config
                .trusted_domains
                .iter()
                .any(|d| domain.contains(d))
    }

    /// Check if it's a major domain that should have authentication
    fn is_major_domain(&self, domain: &str) -> bool {
        let major_domains = [
            "gmail.com",
            "outlook.com",
            "yahoo.com",
            "hotmail.com",
            "amazon.com",
            "microsoft.com",
            "google.com",
            "apple.com",
            "paypal.com",
            "ebay.com",
            "facebook.com",
            "twitter.com",
        ];

        major_domains.iter().any(|&major| domain.ends_with(major))
    }

    /// Get auth-results from edge server only (via Received header detection)
    fn get_edge_auth_section(&self, headers: &HashMap<String, String>) -> String {
        let received = match headers.get("received").or_else(|| headers.get("Received")) {
            Some(r) => r.to_lowercase(),
            None => {
                // No Received headers — use all auth-results
                return headers
                    .get("authentication-results")
                    .or_else(|| headers.get("Authentication-Results"))
                    .map(|v| v.to_lowercase())
                    .unwrap_or_default();
            }
        };

        let auth_results = match headers
            .get("authentication-results")
            .or_else(|| headers.get("Authentication-Results"))
        {
            Some(a) => a.to_lowercase(),
            None => return String::new(),
        };

        // Find edge server: last "by <hostname>" that has auth-results (= edge that verified)
        let mut edge_hostname = None;
        for segment in received.split("by ") {
            if let Some(hostname) = segment.split_whitespace().next() {
                if hostname.len() > 5 && hostname.contains('.') && auth_results.contains(hostname) {
                    edge_hostname = Some(hostname.to_string());
                }
            }
        }

        // Use auth-results from edge server
        if let Some(ref edge) = edge_hostname {
            if let Some(start) = auth_results.find(edge.as_str()) {
                return auth_results[start..].to_string();
            }
        }

        // Fallback — use all auth-results
        auth_results
    }

    /// Analyze SPF results from headers
    fn analyze_spf(&self, headers: &HashMap<String, String>) -> SpfResult {
        let auth = self.get_edge_auth_section(headers);
        if auth.contains("spf=pass") {
            SpfResult::Pass
        } else if auth.contains("spf=fail") {
            SpfResult::Fail
        } else if auth.contains("spf=softfail") {
            SpfResult::SoftFail
        } else if auth.contains("spf=none") {
            SpfResult::None
        } else {
            SpfResult::Unknown
        }
    }

    /// Analyze DMARC results from headers
    fn analyze_dmarc(&self, headers: &HashMap<String, String>) -> DmarcResult {
        let auth = self.get_edge_auth_section(headers);
        if auth.contains("dmarc=pass") {
            DmarcResult::Pass
        } else if auth.contains("dmarc=fail") {
            DmarcResult::Fail
        } else if auth.contains("dmarc=none") {
            DmarcResult::None
        } else {
            DmarcResult::Unknown
        }
    }

    /// Detect potential spoofing attempts
    fn detect_spoofing_attempts(&self, context: &MailContext) -> i32 {
        let mut spoofing_score = 0;

        // Check for suspicious patterns in headers with context awareness
        for pattern in &self.config.suspicious_patterns {
            if let Some(subject) = context.headers.get("subject") {
                if subject.to_lowercase().contains(&pattern.to_lowercase()) {
                    // Reduce penalty for "click here" in legitimate marketing context
                    if pattern.to_lowercase() == "click here" {
                        // Check for legitimate marketing indicators
                        let body = context.body.as_deref().unwrap_or("");
                        let has_unsubscribe = body.to_lowercase().contains("unsubscribe");
                        let has_privacy = body.to_lowercase().contains("privacy");
                        let sender = context.from_header.as_deref().unwrap_or("").to_lowercase();

                        // Check if sender is a known legitimate retailer
                        let legitimate_retailers = [
                            "onestopplus.com",
                            "airnz.co.nz",
                            "amazon.com",
                            "walmart.com",
                            "target.com",
                            "bestbuy.com",
                            "costco.com",
                            "homedepot.com",
                        ];
                        let is_legitimate_retailer = legitimate_retailers
                            .iter()
                            .any(|retailer| sender.contains(retailer));

                        if (has_unsubscribe || has_privacy) && is_legitimate_retailer {
                            spoofing_score += 5; // Reduced penalty for legitimate marketing
                        } else {
                            spoofing_score += 20; // Full penalty for suspicious context
                        }
                    } else {
                        spoofing_score += 20; // Full penalty for other suspicious patterns
                    }
                }
            }
        }

        // Check for Reply-To mismatch with From
        if let Some(from) = context.headers.get("from") {
            if let Some(reply_to) = context.headers.get("reply-to") {
                let from_domain = self.extract_domain(from);
                let reply_to_domain = self.extract_domain(reply_to);

                if from_domain != reply_to_domain
                    && !reply_to_domain
                        .as_deref()
                        .is_some_and(is_undeliverable_domain)
                    && !crate::features::is_authenticated_established_sender(context)
                {
                    // Check for legitimate domain relationships
                    let is_legitimate = match (&from_domain, &reply_to_domain) {
                        (Some(from_d), Some(reply_d)) => {
                            // Lovepop legitimate domain relationship
                            (from_d == "magic.lovepop.com" && reply_d == "lovepopcards.com") ||
                            (from_d == "lovepopcards.com" && reply_d == "magic.lovepop.com") ||
                            // Saily VPN service using SparkPost ESP
                            (from_d == "sparkpostmail.com" && reply_d == "saily.com") ||
                            (from_d == "saily.com" && reply_d == "sparkpostmail.com") ||
                            // Same root domain (e.g., mail.example.com -> support.example.com)
                            self.same_root_domain(from_d, reply_d)
                        }
                        _ => false,
                    };

                    if !is_legitimate {
                        // Different domains in From and Reply-To can indicate spoofing
                        spoofing_score += 15;
                    }
                }
            }
        }

        spoofing_score
    }

    /// Extract domain from email address
    fn extract_domain(&self, email: &str) -> Option<String> {
        email.split('@').nth(1).map(|s| {
            // Clean up common trailing characters from email parsing
            s.trim_end_matches('>')
                .trim_end_matches(',')
                .trim_end_matches(';')
                .trim()
                .to_string()
        })
    }

    /// Check if two domains share the same root domain
    fn same_root_domain(&self, domain1: &str, domain2: &str) -> bool {
        let get_root_domain = |domain: &str| -> String {
            let parts: Vec<&str> = domain.split('.').collect();

            // Handle common country code domains
            if parts.len() >= 3 {
                let last_two = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
                match last_two.as_str() {
                    "co.nz" | "co.uk" | "com.au" | "co.za" | "co.jp" | "co.kr" | "com.br" => {
                        // For country code domains, take 3 parts: domain.co.nz
                        format!(
                            "{}.{}.{}",
                            parts[parts.len() - 3],
                            parts[parts.len() - 2],
                            parts[parts.len() - 1]
                        )
                    }
                    _ => {
                        // For regular domains, take 2 parts: domain.com
                        format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
                    }
                }
            } else if parts.len() >= 2 {
                format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
            } else {
                domain.to_string()
            }
        };

        get_root_domain(domain1) == get_root_domain(domain2)
    }
}

#[derive(Debug, Clone, PartialEq)]
enum SpfResult {
    Pass,
    Fail,
    SoftFail,
    None,
    Unknown,
}

#[derive(Debug, Clone, PartialEq)]
enum DmarcResult {
    Pass,
    Fail,
    None,
    Unknown,
}

/// Feature extractor for enhanced authentication analysis
pub struct AuthenticationFeature {
    analyzer: AuthenticationAnalyzer,
}

impl Default for AuthenticationFeature {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthenticationFeature {
    pub fn new() -> Self {
        let config = AuthenticationConfig {
            trusted_domains: vec![
                "gov".to_string(),
                "edu".to_string(),
                "mil".to_string(),
                "bank".to_string(),
                "paypal.com".to_string(),
                "amazon.com".to_string(),
            ],
            esp_domains: vec![
                "sendgrid.net".to_string(),
                "mailgun.org".to_string(),
                "mailchimp.com".to_string(),
                "mailchimpapp.net".to_string(), // Mailchimp DKIM signing domain
                "mcdlv.net".to_string(),        // Mailchimp delivery infrastructure
                "mcsv.net".to_string(),         // Mailchimp delivery infrastructure
                "rsgsv.net".to_string(),        // Mailchimp delivery infrastructure
                "amazonses.com".to_string(),
                "cjm.adobe.com".to_string(),           // Adobe Campaign
                "cname.cjm.adobe.com".to_string(),     // Adobe Campaign CNAME
                "campaign.adobe.com".to_string(), // Adobe Campaign Classic CNAME (brand.com.cname.campaign.adobe.com)
                "klaviyomail.com".to_string(),    // Klaviyo ESP
                "klaviyodns.com".to_string(),     // Klaviyo DNS/tracking
                "netsuite.com".to_string(),       // NetSuite business software
                "oracleemaildelivery.com".to_string(), // Oracle ESP for NetSuite
                "docusign.net".to_string(),       // DocuSign document service
            ],
            suspicious_patterns: vec![
                "verify account".to_string(),
                "suspended".to_string(),
                "urgent action".to_string(),
                "click here".to_string(),
            ],
            scoring: AuthenticationScoring {
                dkim_pass_boost: -10,
                dkim_misaligned_penalty: 15,
                spf_pass_boost: -5,
                dmarc_pass_boost: -15,
                auth_failure_penalty: 25,
                spoofing_penalty: 40,
                missing_auth_penalty: 15,
            },
        };

        Self {
            analyzer: AuthenticationAnalyzer::new(config),
        }
    }

    pub fn from_config(config: AuthenticationConfig) -> Self {
        Self {
            analyzer: AuthenticationAnalyzer::new(config),
        }
    }

    /// Detect generic "originator pretending to be someone else" — the display
    /// name claims a company/brand identity that the sender domain does not back
    /// up, and the sender domain is a throwaway/gibberish domain. This is a
    /// brand-list-free signal that perfect authentication is meaningless: a
    /// spammer can trivially earn aligned DKIM on their own throwaway domain
    /// while putting any identity in the display name.
    fn detect_identity_mismatch(&self, context: &MailContext) -> bool {
        let from = context.from_header.as_deref().unwrap_or("");
        if from.is_empty() {
            return false;
        }

        // Extract display name (text before '<')
        let display = match from.find('<') {
            Some(i) => from[..i].trim().trim_matches('"').trim(),
            None => return false, // No display name, nothing to mismatch
        };
        if display.is_empty() {
            return false;
        }

        // Extract sender domain
        let sender_domain = from
            .find('<')
            .and_then(|s| from[s + 1..].find('@').map(|a| &from[s + 1 + a + 1..]))
            .map(|rest| rest.split(['>', ' ']).next().unwrap_or(rest))
            .unwrap_or("")
            .to_lowercase();
        if sender_domain.is_empty() || !sender_domain.contains('.') {
            return false;
        }

        // Registrable domain (last two labels) and its flattened form for matching
        let labels: Vec<&str> = sender_domain.split('.').collect();
        let registrable = if labels.len() >= 2 {
            format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1])
        } else {
            sender_domain.clone()
        };
        let domain_flat = sender_domain.replace(['.', '-'], "");

        // Generic/role words that are not identity claims
        let generic_words = [
            "trader",
            "notice",
            "team",
            "support",
            "notification",
            "notifications",
            "service",
            "services",
            "north",
            "south",
            "east",
            "west",
            "billing",
            "card",
            "help",
            "info",
            "sales",
            "mail",
            "email",
            "noreply",
            "customer",
            "admin",
            "account",
            "accounts",
            "update",
            "updates",
            "alert",
            "alerts",
            "from",
            "the",
            "daily",
            "weekly",
            "newsletter",
            "news",
            "offer",
            "offers",
            "deal",
            "deals",
            "center",
            "desk",
            "group",
            "online",
            "secure",
            "official",
        ];

        // Identity tokens: words >=4 chars, alphabetic, not generic/role words
        let identity_tokens: Vec<String> = display
            .split([' ', ',', '.'])
            .map(|w| w.trim_matches(|c: char| !c.is_alphanumeric()))
            .filter(|w| {
                w.len() >= 4
                    && w.chars().all(|c| c.is_ascii_alphabetic())
                    && !generic_words.contains(&w.to_lowercase().as_str())
            })
            .map(|w| w.to_lowercase())
            .collect();
        if identity_tokens.is_empty() {
            return false;
        }

        // The sender is "pretending to be someone else" only when NONE of the
        // identity tokens appear in the sender domain. If any token matches
        // (e.g. display "Watts® Home Mobile App" with domain wattswater.com —
        // "watts" matches), the sender is backing the identity it claims, and
        // extra descriptor words ("Home", "Mobile") must not trigger a mismatch.
        let any_token_backed = identity_tokens
            .iter()
            .any(|t| domain_flat.contains(t.as_str()));
        if any_token_backed {
            return false;
        }

        // Only treat as impersonation when the sender domain is a throwaway/
        // gibberish domain. Established domains legitimately carry personal
        // names ("Charlie Root") or brand names on their own infrastructure.
        if let Some(registry) = &context.domain_registry {
            if registry.is_legitimate(&registrable) || registry.is_legitimate(&sender_domain) {
                return false;
            }
        }

        self.is_gibberish_domain(&registrable)
    }

    /// Heuristic: is the registrable domain's main label a random/gibberish
    /// string (4+ consonant cluster or very low vowel ratio)?
    fn is_gibberish_domain(&self, registrable: &str) -> bool {
        let name = registrable.split('.').next().unwrap_or(registrable);
        if name.len() < 5 {
            return false;
        }
        let vowels = "aeiou";
        let mut run = 0;
        let mut max_run = 0;
        let mut vcount = 0;
        for c in name.chars() {
            if c.is_ascii_alphabetic() && !vowels.contains(c) {
                run += 1;
                max_run = max_run.max(run);
            } else {
                if vowels.contains(c) {
                    vcount += 1;
                }
                run = 0;
            }
        }
        let vratio = vcount as f32 / name.len() as f32;
        max_run >= 4 || vratio < 0.30
    }

    /// Detect potential brand impersonation
    fn detect_brand_impersonation(&self, context: &MailContext) -> bool {
        let subject = context.subject.as_deref().unwrap_or("");
        let body = context.body.as_deref().unwrap_or("");

        // Clean content by removing HTML namespace declarations and technical markup
        let clean_subject = subject.to_lowercase();
        let clean_body = body
            .to_lowercase()
            .replace("schemas-microsoft-com", "")
            .replace("urn:schemas-", "")
            .replace("xmlns:", "")
            .replace("office:office", "")
            .replace("vml", "");

        // Only check subject and body content, not headers (to avoid infrastructure false positives)
        let combined_text = format!("{} {}", clean_subject, clean_body);
        let sender = context.from_header.as_deref().unwrap_or("").to_lowercase();

        // Skip brand impersonation check for legitimate retailers
        let legitimate_retailers = [
            "bedjet.com",
            "ikea.com",
            "amazon.com",
            "walmart.com",
            "target.com",
            "bestbuy.com",
            "costco.com",
            "homedepot.com",
            "lowes.com",
            "macys.com",
            "nordstrom.com",
            "michaels.com",
            "michaelscustomframing.com",
            "shutterfly.com",
            "1800flowers.com",
            "pulse.celebrations.com", // 1-800-FLOWERS email service
            "lovepop.com",
            "lovepopcards.com", // Lovepop greeting cards
            "klaviyo",
            "sendgrid",
            "sparkpost",
            "mailchimp",
            // Add missing legitimate businesses
            "onestopplus.com",
            "airnz.co.nz",
            "digitalcomms.airnz.co.nz",
            "nytimes.com",            // NY Times
            "ecoflow.com",            // EcoFlow
            "backerhome.com",         // Backer Home
            "medium.com",             // Medium publishing platform
            "kiwico.com",             // KiwiCo STEM kits
            "empower.com",            // Empower financial services
            "adapthealth.com",        // AdaptHealth medical services
            "filtersfast.com",        // Filters Fast
            "tokyo-tiger.com",        // Tokyo-Tiger
            "cjm.adobe.com",          // Adobe Campaign ESP
            "ally.com",               // Ally Bank
            "rejuvenation.com",       // Rejuvenation home furnishings
            "backerkit.com",          // BackerKit crowdfunding
            "waltdisneypictures.com", // Walt Disney Pictures
            "disneyplus",             // Disney+
            "sparkpostmail.com",      // SparkPost ESP
            "oxfordclub.com",         // Oxford Club newsletter
            "blinkcharging.com",      // Blink Charging
            "williams-sonoma.com",    // Williams Sonoma
            "suncadia.com",           // Suncadia Resort
            "ccsend.com",             // Constant Contact ESP
            "consumerreports.org",    // Consumer Reports
            "ikea",                   // IKEA
            "hubitat.com",            // Hubitat smart home
        ];

        if legitimate_retailers
            .iter()
            .any(|retailer| sender.contains(retailer))
        {
            return false; // Skip brand impersonation detection for legitimate retailers
        }

        // Debug output
        log::debug!("Brand detection - Subject: '{}'", subject);
        log::debug!(
            "Brand detection - Combined text contains 'starbucks': {}",
            combined_text.contains("starbucks")
        );

        // Major brands to check for
        let brands = [
            "starbucks",
            "amazon",
            "paypal",
            "apple",
            "microsoft",
            "google",
            "omaha",
            "ace hardware",
            "ace",
        ];

        // Get sender domain from From header (not envelope sender)
        // Envelope sender is often ESP infrastructure, From header shows actual sender
        let sender_domain = context.from_header.as_deref().and_then(|from| {
            // Extract email from "Name <email@domain.com>" format
            if let Some(start) = from.rfind('<') {
                if let Some(end) = from.rfind('>') {
                    let email = &from[start + 1..end];
                    return email.split('@').nth(1).map(|s| s.to_lowercase());
                }
            }
            // Try direct email format
            from.split('@').nth(1).map(|s| s.to_lowercase())
        });

        // Check if content mentions brands but sender domain doesn't match
        for brand in &brands {
            if combined_text.contains(brand) {
                if let Some(ref domain) = sender_domain {
                    // Check if sender domain matches the brand
                    if !domain.contains(brand) && !self.is_legitimate_esp(domain) {
                        // Skip brand impersonation for editorial/article content from legitimate platforms
                        if domain.contains("medium.com")
                            || domain.contains("substack.com")
                            || domain.contains("newsletter")
                            || combined_text.contains("article")
                            || combined_text.contains("write a catalyst")
                            || combined_text.contains("author")
                        {
                            log::debug!(
                                "Skipping brand impersonation for editorial content from {}",
                                domain
                            );
                            continue;
                        }

                        log::debug!(
                            "Brand impersonation detected: {} in content but domain is {}",
                            brand,
                            domain
                        );
                        return true;
                    }
                }
            }
        }

        false
    }

    /// Check if domain is a legitimate ESP that can send for any brand
    fn is_legitimate_esp(&self, domain: &str) -> bool {
        let esp_domains = [
            "sendgrid.net",
            "mailgun.org",
            "mailchimp.com",
            "constantcontact.com",
            "campaignmonitor.com",
            "awsses.com",
            "amazonses.com",
        ];

        esp_domains.iter().any(|esp| domain.contains(esp))
    }
}

impl FeatureExtractor for AuthenticationFeature {
    fn extract(&self, context: &MailContext) -> FeatureScore {
        let (risk_level, mut score, mut evidence) = self.analyzer.analyze_authentication(context);
        let mut tags: Vec<crate::features::FeatureTag> = Vec::new();

        // Emit structured tags for DKIM/alignment status
        if evidence
            .iter()
            .any(|e| e.contains("DKIM authentication passed"))
        {
            tags.push(crate::features::FeatureTag::DkimPassed);
        }
        if evidence
            .iter()
            .any(|e| e.contains("DKIM domain properly aligned"))
        {
            tags.push(crate::features::FeatureTag::DkimAligned);
        }
        if evidence
            .iter()
            .any(|e| e.contains("DKIM domain misaligned but legitimate ESP"))
        {
            tags.push(crate::features::FeatureTag::DkimMisalignedLegitimateEsp);
        }

        // Emit a blocker evidence string for a DKIM-authenticated organizational
        // identity delivered via a recognized ESP (signing domain shares the
        // envelope Return-Path's registrable domain). Builtin authentication-
        // failure rules use this to avoid penalizing a genuinely authenticated
        // brand that fronts its From domain through a CDN (e.g. Travelers via
        // Salesforce). Requires a trusted ESP, so a self-signed throwaway domain
        // cannot earn it.
        if crate::features::is_dkim_authenticated_org_identity(context) {
            evidence.push("DKIM-authenticated organizational identity via trusted ESP".to_string());
        }

        // Blocker evidence for a sender whose identity is established: aligned DKIM on a
        // domain at least three years old. Declarative rules keyed on boilerplate wording
        // ("recent changes to your account") use it to skip real brand notices.
        if crate::features::is_authenticated_established_sender(context) {
            evidence.push(
                "Authenticated established sender: aligned DKIM, domain at least three years old"
                    .to_string(),
            );
        }

        // Blocker evidence for an established, self-contained sender (aged domain, DKIM
        // aligned with From, no attachments, only own-domain links). Lets declarative
        // invoice/billing rules skip real vendor mail that isn't on any allow-list.
        if crate::features::is_established_self_contained_sender(context) {
            evidence.push(
                "Established self-contained sender: aged domain, aligned DKIM, own-domain links only"
                    .to_string(),
            );
        }

        // Check for brand impersonation to reduce authentication bonuses
        let has_brand_impersonation = self.detect_brand_impersonation(context);

        // Generic identity mismatch: display name claims an identity the throwaway
        // sender domain does not support. Invalidates perfect authentication.
        // A verified sender (aligned DKIM, aged domain) may send as a person ("Gary" at the
        // shop), but not as another identity.
        let has_identity_mismatch = self.detect_identity_mismatch(context)
            && !(crate::features::is_authenticated_sender_since(
                context,
                crate::features::THROWAWAY_DOMAIN_MAX_AGE_DAYS,
            ) && crate::features::display_name_matches_address(context));

        // Check for suspicious domains that shouldn't get authentication bonuses
        let sender_domain = context
            .from_header
            .as_deref()
            .and_then(|from| {
                if let Some(email_start) = from.find('<') {
                    if let Some(email_end) = from.rfind('>') {
                        if email_start + 1 < email_end {
                            let email = &from[email_start + 1..email_end];
                            return email.split('@').nth(1).map(|s| s.to_lowercase());
                        }
                    }
                }
                from.split('@').nth(1).map(|s| s.to_lowercase())
            })
            .unwrap_or_default();

        let is_suspicious_domain = sender_domain.ends_with(".shop")
            || sender_domain.ends_with(".space")
            || sender_domain.ends_with(".click")
            || sender_domain.ends_with(".link")
            || sender_domain.ends_with(".live")
            || sender_domain.ends_with(".za.com")
            || sender_domain.ends_with(".sa.com")
            || sender_domain.ends_with(".pro")
            || sender_domain.ends_with(".tk")
            || sender_domain.ends_with(".ml")
            || sender_domain.ends_with(".ga")
            || sender_domain.ends_with(".cf");

        // Check for Portuguese content to reduce authentication bonuses
        let has_portuguese_content =
            crate::language::LanguageDetector::contains_portuguese(&format!(
                "{} {}",
                context.subject.as_deref().unwrap_or(""),
                context.body.as_deref().unwrap_or("")
            ));

        // Skip Portuguese content reduction for legitimate retail domains
        let sender_domain = context
            .from_header
            .as_deref()
            .and_then(|from| from.split('@').nth(1))
            .unwrap_or("")
            .to_lowercase();

        let legitimate_retail_domains = [
            "torrid.com",
            "mktg.torrid.com",
            "levi.com",
            "mail.levi.com",
            "target.com",
            "walmart.com",
            "amazon.com",
            "bestbuy.com",
            "homedepot.com",
            "lowes.com",
            "macys.com",
            "nordstrom.com",
            "kohls.com",
            "jcpenney.com",
            "sears.com",
            "oldnavy.com",
            "gap.com",
            "bananarepublic.com",
            "victoriassecret.com",
            "nytimes.com",
            "toast-restaurants.com",
            // Medical ESP services
            "mtasv.net",
            "batemanhornecenter.org",
        ];

        let is_legitimate_retail = legitimate_retail_domains
            .iter()
            .any(|domain| sender_domain.contains(domain));

        let should_reduce_bonus = has_brand_impersonation
            || has_identity_mismatch
            || is_suspicious_domain
            || (has_portuguese_content && !is_legitimate_retail);

        // Reduce authentication bonuses if suspicious content detected
        if should_reduce_bonus {
            // Only apply significant reduction for brand impersonation (not Portuguese content)
            if has_brand_impersonation || has_identity_mismatch {
                // No authentication bonus when impersonation/identity mismatch detected
                if score < 0 {
                    score = 0;
                }
                if has_identity_mismatch {
                    // Identity mismatch on a throwaway domain is itself a spam signal,
                    // not merely an invalidated trust bonus.
                    score += 35;
                    evidence.push(
                        "Authentication bonus reduced due to display name identity mismatch"
                            .to_string(),
                    );
                } else {
                    evidence.push(
                        "Authentication bonus reduced due to brand impersonation".to_string(),
                    );
                }
            } else if is_suspicious_domain {
                // Reduce authentication bonus by 50% for suspicious domains
                score = (score as f32 * 0.5) as i32;
                evidence.push(format!(
                    "Authentication bonus reduced due to suspicious domain: {}",
                    sender_domain
                ));
            } else if has_portuguese_content && !is_legitimate_retail && score < 0 {
                // Only reduce Portuguese content bonuses for negative scores
                score /= 2;
                evidence.push("Authentication bonus reduced due to Portuguese content".to_string());
            }
        }

        // Small bonus for trusted ESP + legitimate retailer combinations
        let sender = context.from_header.as_deref().unwrap_or("").to_lowercase();
        let is_trusted_esp = sender.contains("klaviyo")
            || sender.contains("sendgrid")
            || sender.contains("sparkpost");
        let is_legitimate_retailer = [
            "bedjet.com",
            "ikea.com",
            "amazon.com",
            "walmart.com",
            "target.com",
        ]
        .iter()
        .any(|retailer| sender.contains(retailer));

        if is_trusted_esp && is_legitimate_retailer {
            score -= 3; // Small bonus for trusted ESP + retailer combination
        }

        // Additional bonus for nonprofit organizations with secure authentication
        let is_nonprofit = sender.contains("leaderswedeserve")
            || sender.contains("nonprofit")
            || sender.contains(".org")
            || sender.contains("charity")
            || sender.contains("foundation");

        if is_nonprofit && matches!(risk_level, AuthenticationRisk::Secure) {
            score -= 16; // Strong bonus for secure nonprofit authentication
        }

        // Additional bonus for floral retailers with standard+ authentication
        let is_floral_retailer = sender.contains("1800flowers")
            || sender.contains("pulse.celebrations")
            || sender.contains("ftd")
            || sender.contains("teleflora");

        if is_floral_retailer
            && matches!(
                risk_level,
                AuthenticationRisk::Standard | AuthenticationRisk::Secure
            )
        {
            score -= 51; // Ultimate bonus for legitimate floral retailer authentication
        }

        // Additional bonus for photo service retailers with standard+ authentication
        let is_photo_retailer = sender.contains("shutterfly")
            || sender.contains("snapfish")
            || sender.contains("costcophoto")
            || sender.contains("walgreensphoto");

        if is_photo_retailer
            && matches!(
                risk_level,
                AuthenticationRisk::Standard | AuthenticationRisk::Secure
            )
        {
            score -= 51; // Ultimate bonus for legitimate photo service retailer authentication
        }

        // Additional bonus for craft/framing retailers with standard+ authentication
        let is_craft_retailer = sender.contains("michaels")
            || sender.contains("michaelscustomframing")
            || sender.contains("joann")
            || sender.contains("hobbylobby");

        if is_craft_retailer
            && matches!(
                risk_level,
                AuthenticationRisk::Standard | AuthenticationRisk::Secure
            )
        {
            score -= 40; // Strong bonus for legitimate craft/framing retailer authentication
        }

        // Additional bonus for greeting card retailers with standard+ authentication
        let is_card_retailer = sender.contains("lovepop")
            || sender.contains("lovepopcards")
            || sender.contains("hallmark")
            || sender.contains("americangreetings");

        if is_card_retailer
            && matches!(
                risk_level,
                AuthenticationRisk::Standard | AuthenticationRisk::Secure
            )
        {
            score -= 91; // Ultimate bonus for legitimate greeting card retailer authentication
        }

        // Consumer email via ESP detection (merged from consumer_email_esp)
        let is_consumer_from = context
            .domain_registry
            .as_ref()
            .map(|r| r.is_consumer_email(&sender_domain))
            .unwrap_or(false);
        if is_consumer_from {
            let envelope = context
                .sender
                .as_deref()
                .and_then(|s| s.split('@').nth(1))
                .unwrap_or("")
                .to_lowercase();
            let rp = context
                .headers
                .get("return-path")
                .map(|r| r.to_lowercase())
                .unwrap_or_default();
            let via_esp = context
                .domain_registry
                .as_ref()
                .map(|r| r.is_esp(&envelope) || r.is_esp_return_path(&rp))
                .unwrap_or(false);
            if via_esp {
                score += 200;
                tags.push(crate::features::FeatureTag::SuspiciousDomain);
                evidence.push(format!(
                    "Consumer email domain ({}) sent through ESP - likely spoofed",
                    sender_domain
                ));
            }
        }

        let confidence = match risk_level {
            AuthenticationRisk::Secure => 0.9,
            AuthenticationRisk::Standard => 0.8,
            AuthenticationRisk::Suspicious => 0.85,
            AuthenticationRisk::Insecure => 0.9,
            AuthenticationRisk::Spoofed => 0.95,
        };

        let mut final_evidence = evidence;
        final_evidence.push(format!("Authentication risk level: {:?}", risk_level));

        if has_brand_impersonation {
            final_evidence
                .push("Authentication bonus reduced due to suspicious content".to_string());
        }

        if has_portuguese_content && !is_legitimate_retail {
            final_evidence
                .push("Authentication bonus reduced due to Portuguese content".to_string());
        }

        FeatureScore {
            feature_name: "Authentication Analysis".to_string(),
            score,
            confidence,
            evidence: final_evidence,
            tags,
        }
    }

    fn name(&self) -> &str {
        "Authentication Analysis"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_config() -> AuthenticationConfig {
        AuthenticationConfig {
            trusted_domains: vec!["example.com".to_string()],
            esp_domains: vec!["sendgrid.net".to_string()],
            suspicious_patterns: vec!["urgent".to_string()],
            scoring: AuthenticationScoring {
                dkim_pass_boost: -10,
                dkim_misaligned_penalty: 15,
                spf_pass_boost: -5,
                dmarc_pass_boost: -15,
                auth_failure_penalty: 25,
                spoofing_penalty: 40,
                missing_auth_penalty: 15,
            },
        }
    }

    #[test]
    fn test_domain_extraction() {
        let analyzer = AuthenticationAnalyzer::new(create_test_config());

        assert_eq!(
            analyzer.extract_domain("user@example.com"),
            Some("example.com".to_string())
        );
        assert_eq!(analyzer.extract_domain("invalid"), None);
    }

    #[test]
    fn test_dkim_alignment_uses_address_not_display_name() {
        // The display name is itself an address, as PayPal sends it
        let analyzer = AuthenticationAnalyzer::new(create_test_config());
        let mut headers = std::collections::HashMap::new();
        headers.insert(
            "authentication-results".to_string(),
            "mx.example.net; dkim=pass header.d=paypal.com".to_string(),
        );
        headers.insert(
            "dkim-signature".to_string(),
            "v=1; a=rsa-sha256; d=paypal.com; s=pp; b=abc".to_string(),
        );
        let context = MailContext {
            from_header: Some("\"service@paypal.com\" <service@paypal.com>".to_string()),
            headers,
            ..Default::default()
        };
        let (_, _, evidence) = analyzer.analyze_authentication(&context);
        assert!(
            evidence.iter().any(|e| e == "DKIM domain properly aligned"),
            "{evidence:?}"
        );
    }

    #[test]
    fn test_major_domain_detection() {
        let analyzer = AuthenticationAnalyzer::new(create_test_config());

        assert!(analyzer.is_major_domain("gmail.com"));
        assert!(analyzer.is_major_domain("mail.gmail.com"));
        assert!(!analyzer.is_major_domain("fake.com"));
    }

    #[test]
    fn test_should_have_auth() {
        let analyzer = AuthenticationAnalyzer::new(create_test_config());

        assert!(analyzer.should_have_dkim("gmail.com"));
        assert!(analyzer.should_have_dkim("sendgrid.net"));
        assert!(analyzer.should_have_spf("example.com"));
    }
}

/// A Reply-To domain that cannot receive mail by design (`.invalid` and `localhost` are
/// reserved for this), as used by "do not reply" senders.
fn is_undeliverable_domain(domain: &str) -> bool {
    let domain = domain.trim().to_lowercase();
    domain == "localhost" || domain.ends_with(".invalid") || domain.ends_with(".localhost")
}

#[cfg(test)]
mod undeliverable_domain_tests {
    use super::is_undeliverable_domain;

    #[test]
    fn reserved_names_cannot_receive_mail() {
        assert!(is_undeliverable_domain("localhost.invalid"));
        assert!(is_undeliverable_domain("localhost"));
        assert!(is_undeliverable_domain("x.INVALID"));
        assert!(!is_undeliverable_domain("invalid.example.com"));
        assert!(!is_undeliverable_domain("anker.com"));
    }
}
