use super::{FeatureExtractor, FeatureScore};
use crate::MailContext;
use regex::Regex;

pub struct ContextAnalyzer {
    urgency_patterns: Vec<Regex>,
    legitimacy_indicators: Vec<Regex>,
    scam_combinations: Vec<ScamPattern>,
}

#[derive(Debug)]
struct ScamPattern {
    name: String,
    indicators: Vec<String>,
    weight: i32,
}

impl Default for ContextAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl ContextAnalyzer {
    pub fn new() -> Self {
        let urgency_patterns = vec![
            Regex::new(r"(?i)(urgent|immediate|act now|limited time|expires today)").unwrap(),
            Regex::new(r"(?i)\b(overdue|within 24 hours|don't miss|hurry|last chance)\b").unwrap(),
            Regex::new(r"(?i)(verify.*account.*immediately|suspend.*account)").unwrap(),
            Regex::new(r"(?i)(click.*here.*now|respond.*within.*hours)").unwrap(),
            // Enhanced service termination urgency patterns
            Regex::new(
                r"(?i)(access.*ending.*soon|premium.*expir|subscription.*end|service.*terminat)",
            )
            .unwrap(),
            Regex::new(r"(?i)(account.*suspend|payment.*fail|billing.*issue|renew.*now)").unwrap(),
            // Home service scam patterns
            Regex::new(r"(?i)(never pay|free.*repair|home.*warranty|covered.*repair)").unwrap(),
            Regex::new(r"(?i)(first.*months.*free|no.*cost.*repair|warranty.*cover)").unwrap(),
        ];

        let legitimacy_indicators = vec![
            Regex::new(r"(?i)(unsubscribe|privacy policy|terms of service)").unwrap(),
            Regex::new(r"(?i)(customer service|support team|help center)").unwrap(),
            Regex::new(r"(?i)(©.*\d{4}|all rights reserved|trademark)").unwrap(),
        ];

        let scam_combinations = vec![
            ScamPattern {
                name: "Phishing Combo".to_string(),
                indicators: vec![
                    "urgent".to_string(),
                    "verify account".to_string(),
                    "click here".to_string(),
                    "suspend".to_string(),
                ],
                weight: 40,
            },
            ScamPattern {
                name: "Financial Scam".to_string(),
                indicators: vec![
                    "payment failed".to_string(),
                    "update billing".to_string(),
                    "immediate action".to_string(),
                    "account locked".to_string(),
                ],
                weight: 35,
            },
            ScamPattern {
                name: "Service Termination Scam".to_string(),
                indicators: vec![
                    "access ending".to_string(),
                    "premium expir".to_string(),
                    "subscription end".to_string(),
                    "spotify".to_string(),
                    "netflix".to_string(),
                ],
                weight: 50,
            },
            ScamPattern {
                name: "Home Warranty Scam".to_string(),
                indicators: vec![
                    "never pay".to_string(),
                    "home repair".to_string(),
                    "warranty".to_string(),
                    "first months free".to_string(),
                    "limited time".to_string(),
                ],
                weight: 45,
            },
            ScamPattern {
                name: "Gift Card Scam".to_string(),
                indicators: vec![
                    "gift card".to_string(),
                    "clock runs out".to_string(),
                    "claim your".to_string(),
                    "by tomorrow".to_string(),
                    "given".to_string(),
                ],
                weight: 50,
            },
            ScamPattern {
                name: "Weight Loss Scam".to_string(),
                indicators: vec!["fat".to_string(), "burn".to_string()],
                weight: 30,
            },
            ScamPattern {
                name: "Payday Loan Spam".to_string(),
                indicators: vec![
                    "cash".to_string(),
                    "loan".to_string(),
                    "lender".to_string(),
                    "short-term".to_string(),
                ],
                weight: 60,
            },
        ];

        Self {
            urgency_patterns,
            legitimacy_indicators,
            scam_combinations,
        }
    }

    pub fn from_config(config: &crate::config_loader::ContextAnalysisConfig) -> Self {
        let urgency_patterns: Vec<Regex> = config
            .urgency_patterns
            .iter()
            .filter_map(|pattern| Regex::new(&format!("(?i){}", pattern)).ok())
            .collect();

        // Use the same defaults as new() for consistency
        let default = Self::new();

        Self {
            urgency_patterns,
            legitimacy_indicators: default.legitimacy_indicators,
            scam_combinations: default.scam_combinations,
        }
    }

    fn is_legitimate_marketing_urgency(&self, text: &str, sender: &str) -> bool {
        let text_lower = text.to_lowercase();

        // Legitimate marketing urgency patterns
        let marketing_urgency = [
            "limited time offer",
            "sale ends",
            "while supplies last",
            "today only",
            "black friday",
            "cyber monday",
            "holiday sale",
            "up to", // "up to X% off" patterns
            "% off", // Percentage discount patterns
        ];

        let legitimate_businesses = [
            "23andme.com",
            "ancestrydna.com",
            "pagliacci.com",
            "dominos.com",
            "pizzahut.com",
            "ubereats.com",
            "doordash.com",
            "bedjet.com",             // Sleep technology retailer
            "1800flowers.com",        // Floral retailer
            "pulse.celebrations.com", // 1-800-FLOWERS email service
        ];

        // If sender is legitimate business and urgency is marketing-related
        let is_legitimate_business = legitimate_businesses
            .iter()
            .any(|business| sender.contains(business));

        let has_marketing_urgency = marketing_urgency
            .iter()
            .any(|phrase| text_lower.contains(phrase));

        // Special case for floral retailers - they often use emotional urgency for legitimate seasonal promotions
        let is_floral_retailer = sender.contains("1800flowers")
            || sender.contains("pulse.celebrations")
            || sender.contains("ftd")
            || sender.contains("teleflora");

        is_legitimate_business && (has_marketing_urgency || is_floral_retailer)
    }

    /// Detect a genuine conversation: the message is a threaded reply
    /// (In-Reply-To or References present) AND its quoted history contains a
    /// message authored by one of the recipient's own addresses. A spammer can
    /// fake reply headers and a "Re:" subject, but cannot plausibly quote a
    /// prior message that the recipient actually wrote to them.
    pub fn is_genuine_conversation(context: &MailContext) -> bool {
        let has_reply_headers = context.headers.contains_key("in-reply-to")
            || context.headers.contains_key("references");
        if !has_reply_headers {
            return false;
        }

        // Collect the recipient's own addresses (To header + envelope recipients)
        let mut my_addrs: Vec<String> = Vec::new();
        let addr_re = crate::static_regex!(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}");
        if let Some(to) = context.headers.get("to") {
            for m in addr_re.find_iter(to) {
                my_addrs.push(m.as_str().to_lowercase());
            }
        }
        for r in &context.recipients {
            for m in addr_re.find_iter(r) {
                my_addrs.push(m.as_str().to_lowercase());
            }
        }
        my_addrs.sort();
        my_addrs.dedup();
        if my_addrs.is_empty() {
            return false;
        }

        // The actual sender must not be the recipient (no self-quoting trick)
        let sender_lower = context.from_header.as_deref().unwrap_or("").to_lowercase();
        if my_addrs.iter().any(|a| sender_lower.contains(a.as_str())) {
            return false;
        }

        // Quoted history: a "From:" header in the body naming one of my addresses.
        // Scan a short window after each "from:" up to the next quoted header
        // field. Search the raw body too, since Outlook HTML quotes keep the
        // address only inside a mailto: link.
        let body = context.body.as_deref().unwrap_or("").to_lowercase();
        for (i, _) in body.match_indices("from:") {
            let mut end = (i + 600).min(body.len());
            while !body.is_char_boundary(end) {
                end -= 1;
            }
            let window = &body[i + 5..end];
            let cut = ["sent:", "date:", "subject:", "from:"]
                .iter()
                .filter_map(|m| window.find(m))
                .min()
                .unwrap_or(window.len());
            let segment = &window[..cut];
            if my_addrs.iter().any(|a| segment.contains(a.as_str())) {
                return true;
            }
        }
        // Attribution lines: "On <date>, Name <me@example.com> wrote:"
        for (i, _) in body.match_indices("wrote:") {
            let mut start = i.saturating_sub(250);
            while !body.is_char_boundary(start) {
                start += 1;
            }
            let window = &body[start..i];
            // Only consider text after the previous attribution / paragraph break
            let begin = ["wrote:", "\n\n", "\r\n\r\n"]
                .iter()
                .filter_map(|m| window.rfind(m).map(|p| p + m.len()))
                .max()
                .unwrap_or(0);
            let segment = &window[begin..];
            if my_addrs.iter().any(|a| segment.contains(a.as_str())) {
                return true;
            }
        }
        false
    }

    fn detect_service_alert_phishing(&self, text: &str, sender: &str) -> (i32, Vec<String>) {
        let service_alert_patterns = [
            r"(?i)service.*alert.*for.*[0-9]+.*suite.*[0-9]+",
            r"(?i)utility.*notice.*[0-9]+.*[a-z]+.*[A-Z]{2}.*[0-9]{5}",
            r"(?i)account.*alert.*[0-9]+.*address",
            r"(?i)service.*notification.*[0-9]+.*[a-z]+.*suite",
        ];

        let legitimate_service_domains = [
            "utility.com",
            "electric.com",
            "gas.com",
            "water.com",
            "city.gov",
            "county.gov",
            "state.gov",
            "municipal.gov",
            "gardensillustrated.com",
            "swansonsnursery.com",
            "nytimes.com",
            "discover.com",
            "discovercard.com",
            "shs.com",
        ];

        // Check if matches service alert pattern
        let matches_pattern = service_alert_patterns
            .iter()
            .any(|pattern| crate::cached_regex(pattern).is_ok_and(|re| re.is_match(text)));

        // Check if sender is legitimate utility/service provider
        let is_legitimate_sender = legitimate_service_domains
            .iter()
            .any(|domain| sender.to_lowercase().contains(domain));

        if matches_pattern && !is_legitimate_sender {
            (
                100,
                vec!["Service alert phishing pattern detected".to_string()],
            )
        } else {
            (0, vec![])
        }
    }

    fn has_professional_credentials(&self, sender: &str) -> bool {
        const MEDICAL_CREDENTIALS: &[&str] = &[
            "dr.", "dr ", " md", "md ", ",md", "phd", "dds", "dvm", "pharmd", "rn,", " rn ", " np ",
        ];

        let sender_lower = sender.to_lowercase();
        MEDICAL_CREDENTIALS
            .iter()
            .any(|cred| sender_lower.contains(cred))
    }

    fn is_legitimate_retailer(&self, sender: &str) -> bool {
        const LEGITIMATE_RETAILERS: &[&str] = &[
            "bedjet.com",
            "ikea.us",
            "ikea.com",
            "ladyyum.com",
            "humblebundle.com",
            "amazon.com",
            "walmart.com",
            "target.com",
            "bestbuy.com",
            "costco.com",
            "homedepot.com",
            "lowes.com",
            "macys.com",
            "nordstrom.com",
            "delta.com",
            "united.com",
            "american.com",
            "southwest.com",
            "partsexpress.com",
            "mouser.com",
            "digikey.com",
            "adafruit.com",
            "eflorist.com",
            "1800flowers.com",
            "pulse.celebrations.com", // 1-800-FLOWERS email service
            "ftd.com",
            "teleflora.com",
            "eyebuydirect.com",
            "warbyparker.com",
            "lenscrafters.com",
            "secretlab.co",
            "herman-miller.com",
            "steelcase.com",
            "snowjoe.com",
            "wayfair.com",
            "overstock.com",
            "newegg.com",
            "michaels.com",
            "emdeals.michaels.com",
            "rejuvenation.com",
            "onestopplus.com",
            "shutterfly.com", // Photo service provider
        ];

        let sender_lower = sender.to_lowercase();
        LEGITIMATE_RETAILERS
            .iter()
            .any(|retailer| sender_lower.contains(retailer))
    }

    fn is_nonprofit_organization(&self, sender: &str) -> bool {
        let sender_lower = sender.to_lowercase();
        sender_lower.contains("leaderswedeserve")
            || sender_lower.contains("nonprofit")
            || sender_lower.contains("organization")
            || sender_lower.contains(".org")
            || sender_lower.contains("charity")
            || sender_lower.contains("foundation")
    }

    fn detect_employment_scam(
        &self,
        text: &str,
        sender: &str,
        trusted_authenticated_sender: bool,
    ) -> (i32, Vec<String>) {
        const EMPLOYMENT_SCAM_PATTERNS: &[&str] = &[
            r"(?i)(work|live).*in.*(london|uk|canada|australia|usa|america)",
            r"(?i)hiring.*international.*workers",
            r"(?i)fresh start.*email.*cv",
            r"(?i)we.*hiring.*workers.*live.*work",
            r"(?i)interested.*fresh start.*kindly email",
        ];

        let generic_name_patterns = [
            r"(?i)mrs?\.\s+[a-z]+\s+[a-z]+",
            r"(?i)mr?\.\s+[a-z]+\s+[a-z]+",
        ];

        let mut score = 0;
        let mut evidence = Vec::new();

        // Suppress employment-scam detection for senders that have independently
        // earned trust: a DKIM-aligned sender on a recognized ESP, or an
        // established legitimate domain. This replaces the old hardcoded
        // per-brand allowlist (torrid/michaels/nytimes/...) which failed open
        // for any legitimate sender that simply wasn't on the list. Retail
        // marketing phrasing is also kept as a secondary content hint.
        let is_retail_marketing =
            text.to_lowercase().contains("in-store") || text.to_lowercase().contains("save big");

        if !trusted_authenticated_sender && !is_retail_marketing {
            // Check for employment scam patterns
            for pattern in EMPLOYMENT_SCAM_PATTERNS {
                if let Ok(regex) = crate::cached_regex(pattern) {
                    if regex.is_match(text) {
                        score += 40;
                        evidence.push("Employment scam pattern detected".to_string());
                        break;
                    }
                }
            }
        }

        // Check for generic names from free email providers
        if sender.contains("@gmail.com")
            || sender.contains("@yahoo.com")
            || sender.contains("@hotmail.com")
        {
            for pattern in &generic_name_patterns {
                if let Ok(regex) = crate::cached_regex(pattern) {
                    if regex.is_match(sender) {
                        score += 25;
                        evidence.push("Generic name from free email provider".to_string());
                        break;
                    }
                }
            }
        }

        (score, evidence)
    }

    fn detect_academic_domain_abuse(&self, text: &str, sender: &str) -> (i32, Vec<String>) {
        let academic_domain_patterns = [r"\.edu$", r"\.ac\.[a-z]{2}$", r"\.edu\.[a-z]{2}$"];

        let commercial_content_patterns = [
            r"(?i)(service.*alert|billing.*alert|account.*notice|utility.*notice)",
            r"(?i)(US.*address|american.*address|suite.*[0-9]+)",
            r"(?i)(payment.*due|invoice|billing|account.*suspended)",
        ];

        // Check if sender is from academic domain
        let is_academic_domain = academic_domain_patterns
            .iter()
            .any(|pattern| crate::cached_regex(pattern).is_ok_and(|re| re.is_match(sender)));

        // Check if content is commercial/service-related
        let has_commercial_content = commercial_content_patterns
            .iter()
            .any(|pattern| crate::cached_regex(pattern).is_ok_and(|re| re.is_match(text)));

        if is_academic_domain && has_commercial_content {
            (
                75,
                vec!["Academic domain sending commercial/service content".to_string()],
            )
        } else {
            (0, vec![])
        }
    }

    fn analyze_urgency_vs_legitimacy(&self, context: &MailContext) -> (i32, Vec<String>) {
        let body = context.body.as_deref().unwrap_or("");
        let subject = context
            .headers
            .get("Subject")
            .map(|s| s.as_str())
            .unwrap_or("");
        let sender = context
            .headers
            .get("From")
            .map(|s| s.as_str())
            .unwrap_or("");
        let full_text = format!("{} {}", subject, body);

        let mut urgency_score = 0;
        let mut legitimacy_score = 0;
        let mut evidence = Vec::new();

        // Count urgency indicators
        for pattern in &self.urgency_patterns {
            if pattern.is_match(&full_text) {
                // Check if this is legitimate marketing urgency
                if self.is_legitimate_marketing_urgency(&full_text, sender) {
                    urgency_score += 2; // Reduced penalty for legitimate marketing
                    evidence.push(format!("Marketing urgency detected: {}", pattern.as_str()));
                } else if self.is_legitimate_retailer(sender) {
                    urgency_score += 3; // Reduced penalty for legitimate retailers
                    evidence.push(format!("Retailer urgency detected: {}", pattern.as_str()));
                } else {
                    urgency_score += 10;
                    evidence.push(format!("Urgency pattern detected: {}", pattern.as_str()));
                }
            }
        }

        // Count legitimacy indicators
        for pattern in &self.legitimacy_indicators {
            if pattern.is_match(&full_text) {
                legitimacy_score += 5;
            }
        }

        // High urgency with low legitimacy is suspicious
        let score = if urgency_score > 20 && legitimacy_score < 10 {
            urgency_score - legitimacy_score
        } else {
            0
        };

        (score, evidence)
    }

    fn analyze_scam_combinations(&self, context: &MailContext) -> (i32, Vec<String>) {
        let body = context.body.as_deref().unwrap_or("");
        let subject = context
            .headers
            .get("Subject")
            .map(|s| s.as_str())
            .unwrap_or("");
        let full_text = format!("{} {}", subject, body).to_lowercase();

        // Check for legitimate business services that may use payment language
        let from_header = context.from_header.as_deref().unwrap_or("").to_lowercase();

        let legitimate_business_services = [
            "netsuite",
            "docusign",
            "oracleemaildelivery",
            "jotform",
            "quickbooks",
            "xero",
            "freshbooks",
            "invoiceninja",
            "pmpress.org",
            "uvwaudi.com",
            "arrived.com",
            "arrivedhomes.com",
        ];

        let is_legitimate_business_service = legitimate_business_services
            .iter()
            .any(|service| from_header.contains(service));

        let mut total_score = 0;
        let mut evidence = Vec::new();

        for pattern in &self.scam_combinations {
            // Skip urgent payment scam detection for legitimate business services
            if pattern.name == "Urgent Payment Scam" && is_legitimate_business_service {
                continue;
            }

            let matches = pattern
                .indicators
                .iter()
                .filter(|indicator| full_text.contains(&indicator.to_lowercase()))
                .count();

            if matches >= 2 {
                let score = pattern.weight * matches as i32 / pattern.indicators.len() as i32;
                total_score += score;
                evidence.push(format!(
                    "{} pattern detected ({} indicators)",
                    pattern.name, matches
                ));
            }
        }

        (total_score, evidence)
    }

    fn analyze_content_structure(&self, context: &MailContext) -> (i32, Vec<String>) {
        let mut score = 0;
        let mut evidence = Vec::new();
        let sender = context.from_header.as_deref().unwrap_or("");

        // Check for suspicious structure patterns
        if let Some(body) = &context.body {
            // Very short body with urgent action
            if body.len() < 200 && body.to_lowercase().contains("click") {
                score += 15;
                evidence.push("Very short email with action request".to_string());
            }

            // Excessive capitalization
            let caps_count = body.chars().filter(|c| c.is_uppercase()).count();
            let total_chars = body.chars().filter(|c| c.is_alphabetic()).count();
            if total_chars > 0 && caps_count * 100 / total_chars > 50 {
                let penalty = if self.is_legitimate_retailer(sender) {
                    5
                } else {
                    10
                }; // Reduced for retailers
                score += penalty;
                evidence.push("Excessive capitalization detected".to_string());
            }

            // Multiple exclamation marks
            let exclamation_count = body.matches('!').count();
            if exclamation_count > 5 {
                // Raised threshold from 3 to 5
                let penalty = if self.is_legitimate_retailer(sender)
                    || self.is_nonprofit_organization(sender)
                {
                    1 // Reduced penalty for retailers and nonprofits
                } else {
                    3 // Reduced from 5 to 3
                }; // Reduced for retailers and nonprofits
                score += penalty;
                evidence.push("Multiple exclamation marks detected".to_string());
            }
        }

        (score, evidence)
    }

    fn analyze_medicare_scam_patterns(&self, context: &MailContext) -> Vec<String> {
        let mut issues = Vec::new();

        let body = context.body.as_deref().unwrap_or("");
        let subject = context.subject.as_deref().unwrap_or("");
        let from_header = context.from_header.as_deref().unwrap_or("");

        // Medicare/healthcare keywords, matched as whole words: short keywords like
        // "aep" otherwise match inside unrelated words and encoded data.
        static MEDICARE_KEYWORDS: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
            Regex::new(r"(?i)\b(medicare|medicareadvantage|ehealth|aep|enrollment period|advantage plan|medigap)\b").unwrap()
        });
        let has_medicare_content = MEDICARE_KEYWORDS.is_match(subject)
            || MEDICARE_KEYWORDS.is_match(body)
            || MEDICARE_KEYWORDS.is_match(from_header);

        // Skip Medicare scam detection for legitimate entertainment services
        let is_legitimate_service = from_header.to_lowercase().contains("disney")
            || from_header.to_lowercase().contains("netflix")
            || from_header.to_lowercase().contains("hulu")
            || from_header.to_lowercase().contains("amazon")
            || from_header.to_lowercase().contains("uber")
            || from_header.to_lowercase().contains("lyft")
            || from_header.to_lowercase().contains("backerhome")
            || from_header.to_lowercase().contains("nytimes")
            || from_header.to_lowercase().contains("capitalone")
            || from_header.to_lowercase().contains("tmobile")
            || from_header.to_lowercase().contains("t-mobile")
            || from_header.to_lowercase().contains("exterminators")
            || from_header.to_lowercase().contains("pest")
            || from_header.to_lowercase().contains("backerkit")
            || from_header.to_lowercase().contains("joinhoney")
            || from_header.to_lowercase().contains("honey")
            || from_header.to_lowercase().contains("medium")
            || from_header.to_lowercase().contains("adapthealth")
            || from_header.to_lowercase().contains("thegadgetflow")
            || from_header.to_lowercase().contains("kickstarter")
            || from_header.to_lowercase().contains("williams-sonoma")
            || from_header.to_lowercase().contains("lovepop")
            || from_header.to_lowercase().contains("shutterfly")
            || from_header.to_lowercase().contains("resmed")
            || from_header.to_lowercase().contains("quora")
            || from_header.to_lowercase().contains("nytimes")
            || from_header.to_lowercase().contains("walgreens")
            || from_header.to_lowercase().contains("humblebundle")
            || from_header.to_lowercase().contains("usps")
            || from_header.to_lowercase().contains("ups")
            || from_header.to_lowercase().contains("fedex")
            || from_header.to_lowercase().contains("withings")
            || from_header.to_lowercase().contains("livenation")
            || from_header.to_lowercase().contains("daburns")
            // Retail and e-commerce
            || from_header.to_lowercase().contains("retail")
            || from_header.to_lowercase().contains("shop")
            || from_header.to_lowercase().contains("store")
            || from_header.to_lowercase().contains("clothing")
            || from_header.to_lowercase().contains("fashion")
            || from_header.to_lowercase().contains("fleece")
            || from_header.to_lowercase().contains("thermal")
            // Travel and booking
            || from_header.to_lowercase().contains("travel")
            || from_header.to_lowercase().contains("flight")
            || from_header.to_lowercase().contains("booking")
            || from_header.to_lowercase().contains("airline")
            // Newsletter and media
            || subject.to_lowercase().contains("newsletter")
            || subject.to_lowercase().contains("weekly")
            || subject.to_lowercase().contains("books")
            || subject.to_lowercase().contains("mysteries")
            || subject.to_lowercase().contains("thrillers")
            // Veterinary services
            || from_header.to_lowercase().contains("ourvet")
            || from_header.to_lowercase().contains("vetcove")
            || from_header.to_lowercase().contains("mtasv")
            || from_header.to_lowercase().contains("veterinary")
            || from_header.to_lowercase().contains("pet")
            // Retail services
            || from_header.to_lowercase().contains("onestopplus")
            || from_header.to_lowercase().contains("retail")
            || from_header.to_lowercase().contains("clothing")
            || from_header.to_lowercase().contains("fashion")
            // Educational services
            || from_header.to_lowercase().contains("kiwico")
            || from_header.to_lowercase().contains("educational")
            || from_header.to_lowercase().contains("stem");

        if has_medicare_content && !is_legitimate_service {
            // Check for image-only content (suspicious for Medicare scams)
            let has_images = body.contains("<img") || body.contains("src=");
            let has_minimal_text = body.replace(['<', '>', '&', ';', '#'], "").trim().len() < 100;

            if has_images && has_minimal_text {
                issues.push(
                    "Medicare/healthcare scam: Image-only content with health insurance claims"
                        .to_string(),
                );
            }

            // Check for external links with Medicare content
            if has_medicare_content && (body.contains("http://") || body.contains("https://")) {
                let external_links = body.matches("http").count();
                if external_links > 0 {
                    issues.push("Medicare/healthcare scam: External links with health insurance enrollment claims".to_string());
                }
            }

            // Check for Base64 encoded suspicious terms
            if subject.contains("=?UTF-8?B?") || from_header.contains("=?UTF-8?B?") {
                issues.push(
                    "Medicare/healthcare scam: Base64 encoded headers with health content"
                        .to_string(),
                );
            }
        }

        issues
    }

    /// Detect wire transfer fraud patterns
    fn analyze_wire_transfer_fraud(&self, context: &MailContext) -> Vec<String> {
        let mut issues = Vec::new();
        let subject = context.subject.as_deref().unwrap_or("");
        let body = context.body.as_deref().unwrap_or("");
        let from_header = context.from_header.as_deref().unwrap_or("");

        // Skip for legitimate investment/financial platforms
        let from_lower = from_header.to_lowercase();
        if from_lower.contains("arrived.com")
            || from_lower.contains("fidelity.com")
            || from_lower.contains("schwab.com")
            || from_lower.contains("vanguard.com")
        {
            return issues;
        }

        // Wire transfer fraud indicators - more specific patterns
        let wire_transfer_patterns = [
            r"(?i)wire.*transfer.*confirmation",
            r"(?i)wire.*transfer.*processed",
            r"(?i)wire.*transfer.*complete",
            r"(?i)wire.*transfer.*successful",
            r"(?i)transfer.*confirmation",
            r"(?i)transfer.*processed",
            r"(?i)transfer.*complete",
            r"(?i)funds.*sent.*today",
            r"(?i)payment.*processed.*successfully",
        ];

        // Exclude legitimate terms and conditions mentions
        let exclusion_patterns = [
            r"(?i)purchases.*do.*not.*include",
            r"(?i)transactions.*won.*t.*count",
            r"(?i)following.*types.*of.*transactions",
            r"(?i)terms.*and.*conditions",
            r"(?i)balance.*transfers.*cash.*advances",
        ];

        let has_exclusion = exclusion_patterns.iter().any(|pattern| {
            if let Ok(regex) = crate::cached_regex(pattern) {
                regex.is_match(body)
            } else {
                false
            }
        });

        let has_wire_content = !has_exclusion
            && wire_transfer_patterns.iter().any(|pattern| {
                if let Ok(regex) = crate::cached_regex(pattern) {
                    regex.is_match(subject) || regex.is_match(body)
                } else {
                    false
                }
            });

        if has_wire_content {
            // Check for brand impersonation with financial institutions
            let financial_brands = [
                "citi",
                "citibank",
                "chase",
                "wells fargo",
                "wellsfargo",
                "bank of america",
                "bankofamerica",
                "jpmorgan",
                "discover",
            ];

            // A sender "claims" a bank brand when it names it in the From header or
            // subject (as a whole word). Naming a card network in the body -- e.g. a
            // payment receipt listing "Card type: Discover" -- is not a claim of identity,
            // and short brand names must not match inside other words ("purchase" ->
            // "chase", "city" -> "citi").
            let from_lower_wf = from_header.to_lowercase();
            let subject_lower_wf = subject.to_lowercase();
            let claims_financial_brand = financial_brands.iter().any(|brand| {
                let re = Regex::new(&format!(r"\b{}\b", regex::escape(brand))).unwrap();
                re.is_match(&from_lower_wf) || re.is_match(&subject_lower_wf)
            });

            if claims_financial_brand {
                // Check if sender domain matches claimed brand
                let legitimate_domains = [
                    "citi.com",
                    "citibank.com",
                    "chase.com",
                    "wellsfargo.com",
                    "bankofamerica.com",
                    "jpmorgan.com",
                    "discover.com",
                ];

                let is_legitimate_domain = legitimate_domains
                    .iter()
                    .any(|domain| from_header.contains(domain));

                if !is_legitimate_domain {
                    issues.push(
                        "Wire transfer fraud: Financial brand impersonation detected".to_string(),
                    );
                }
            }

            // Check for urgency tactics with wire transfers
            let urgency_patterns = [
                r"(?i)if.*you.*did.*not.*initiate",
                r"(?i)unauthorized.*transaction",
                r"(?i)contact.*us.*immediately",
                r"(?i)urgent.*security.*notice",
                r"(?i)call.*now.*to.*verify",
            ];

            let has_urgency = urgency_patterns.iter().any(|pattern| {
                if let Ok(regex) = crate::cached_regex(pattern) {
                    regex.is_match(body)
                } else {
                    false
                }
            });

            if has_urgency {
                issues.push(
                    "Wire transfer fraud: Urgency tactics with financial content".to_string(),
                );
            }

            // Check for suspicious transaction details
            let transaction_patterns = [
                r"(?i)beneficiary.*name",
                r"(?i)routing.*number",
                r"(?i)confirmation.*number",
                r"(?i)reference.*number",
                r"(?i)amount.*\$\d+",
            ];

            let has_transaction_details = transaction_patterns.iter().any(|pattern| {
                if let Ok(regex) = crate::cached_regex(pattern) {
                    regex.is_match(body)
                } else {
                    false
                }
            });

            // Amounts, confirmation and reference numbers appear in every legitimate
            // receipt, so they only count as "suspicious" when something else already
            // points at fraud (brand impersonation or urgency tactics).
            if has_transaction_details && !issues.is_empty() {
                issues.push(
                    "Wire transfer fraud: Suspicious transaction details provided".to_string(),
                );
            }
        }

        issues
    }

    /// Detect Unicode character obfuscation (lookalike characters)
    fn detect_unicode_obfuscation(&self, text: &str) -> (bool, f32) {
        let suspicious_chars = [
            ('ɑ', 'a'),
            ('е', 'e'),
            ('о', 'o'),
            ('р', 'p'),
            ('с', 'c'),
            ('х', 'x'),
            ('у', 'y'),
            ('і', 'i'),
            ('ј', 'j'),
            ('ѕ', 's'),
            ('ᴀ', 'A'),
            ('ᴇ', 'E'),
            ('ᴏ', 'O'),
            ('ᴘ', 'P'),
            ('ᴄ', 'C'),
            ('ᴛ', 'T'),
            ('ᴜ', 'U'),
            ('ᴠ', 'V'),
            ('ᴡ', 'W'),
            ('ᴢ', 'Z'),
        ];

        // Check for arrow characters used for evasion
        let arrow_chars = [
            '⤝', '⤞', '⤟', '⤠', '⤡', '⤢', '⤣', '⤤', '⤥', '⤦', '⤧', '⤨', '⤩', '⤪', '⤫', '⤬', '⤭',
            '⤮', '⤯', '⤰', '⤱', '⤲', '⤳', '⤴', '⤵', '⤶', '⤷', '⤸', '⤹', '⤺', '⤻', '⤼', '⤽', '⤾',
            '⤿',
        ];

        let mut obfuscation_count = 0;
        let mut total_chars = 0;
        let mut arrow_count = 0;
        let mut math_unicode_count = 0;

        for ch in text.chars() {
            if ch.is_alphabetic() || arrow_chars.contains(&ch) {
                total_chars += 1;
                if suspicious_chars
                    .iter()
                    .any(|(suspicious, _)| *suspicious == ch)
                {
                    obfuscation_count += 1;
                } else if arrow_chars.contains(&ch) {
                    arrow_count += 1;
                    obfuscation_count += 1; // Count arrows as obfuscation
                }
            }

            // Check for Mathematical Alphanumeric Symbols (U+1D400-1D7FF)
            let code_point = ch as u32;
            if (0x1D400..=0x1D7FF).contains(&code_point) {
                math_unicode_count += 1;
                total_chars += 1;
                obfuscation_count += 1; // Count mathematical Unicode as obfuscation
            }
        }

        if total_chars == 0 {
            return (false, 0.0);
        }

        let obfuscation_ratio = (obfuscation_count as f32 / total_chars as f32) * 100.0;

        // Special case: if we have 3+ arrow characters or 2+ mathematical Unicode, it's definitely evasion
        let has_obfuscation =
            obfuscation_ratio > 5.0 || arrow_count >= 3 || math_unicode_count >= 2;

        (has_obfuscation, obfuscation_ratio)
    }

    fn detect_industry_context(
        &self,
        sender: &str,
        content: &str,
        subject: &str,
    ) -> Option<String> {
        let sender_lower = sender.to_lowercase();
        let content_lower = content.to_lowercase();

        // Job spam detection - check first to catch spam before legitimate industry detection
        if (content_lower.contains("job")
            || content_lower.contains("career")
            || content_lower.contains("hiring")
            || content_lower.contains("help wanted")
            || content_lower.contains("we're hiring"))
            && (content_lower.contains("per hour") || content_lower.contains("per year"))
            && (content_lower.contains("view opening")
                || content_lower.contains("view details")
                || content_lower.contains("apply now"))
        {
            return Some("job_spam".to_string());
        }

        // Organization/Nonprofit industry
        if sender_lower.contains("leaderswedeserve")
            || sender_lower.contains("nonprofit")
            || sender_lower.contains("organization")
            || sender_lower.contains("foundation")
            || content_lower.contains("progress update")
            || content_lower.contains("our mission")
        {
            return Some("nonprofit".to_string());
        }

        // Retail/E-commerce industry
        if sender_lower.contains("costco")
            || sender_lower.contains("walmart")
            || sender_lower.contains("target")
            || sender_lower.contains("amazon")
            || sender_lower.contains("bestbuy")
            || sender_lower.contains("homedepot")
            || sender_lower.contains("lowes")
            || sender_lower.contains("michaels")
            || sender_lower.contains("lovepop")
            || sender_lower.contains("capitaloneshopping")
        {
            return Some("retail".to_string());
        }

        // Food delivery/restaurant industry
        if sender_lower.contains("doordash")
            || sender_lower.contains("ubereats")
            || sender_lower.contains("grubhub")
            || sender_lower.contains("postmates")
            || (content_lower.contains("hosting") && content_lower.contains("new year"))
            || (content_lower.contains("restaurant") && content_lower.contains("delivery"))
        {
            return Some("food_delivery".to_string());
        }

        // Floral industry - check sender domain, not content (avoid false positives)
        if sender_lower.contains("floral")
            || sender_lower.contains("1800flowers")
            || sender_lower.contains("eflorist")
            || sender_lower.contains("ftd")
            || sender_lower.contains("teleflora")
            || sender_lower.contains("proflowers")
        {
            return Some("floral".to_string());
        }

        // E-commerce/Marketplace
        if sender_lower.contains("poshmark")
            || sender_lower.contains("ebay")
            || sender_lower.contains("etsy")
            || sender_lower.contains("mercari")
            || content_lower.contains("marketplace")
            || content_lower.contains("listing")
        {
            return Some("marketplace".to_string());
        }

        // Cannabis/CBD retailers - legitimate regulated businesses
        if sender_lower.contains("pot")
            || sender_lower.contains("cannabis")
            || sender_lower.contains("cbd")
            || sender_lower.contains("dispensary")
            || sender_lower.contains("hemp")
        {
            return Some("cannabis_retail".to_string());
        }

        // Tech/Newsletter - check sender domain primarily, not just content
        if (sender_lower.contains("medium")
            || sender_lower.contains("substack")
            || sender_lower.contains("newsletter")
            || sender_lower.contains("digest"))
            && !sender_lower.contains("antivirus")
            && !sender_lower.contains("security")
            && !content_lower.contains("vulnerable")
            && !content_lower.contains("declined")
            && !content_lower.contains("payment")
            && !(content_lower.contains("invoice") && content_lower.contains("enclosed"))
            && !(content_lower.contains("paying") && content_lower.contains("order"))
            && !self.is_financial_content(&content_lower, subject)
        {
            return Some("tech_newsletter".to_string());
        }

        // Only classify as tech newsletter if actual tech content is present
        if (content_lower.contains("coding")
            || content_lower.contains("development")
            || content_lower.contains("technology")
            || content_lower.contains("ai")
            || content_lower.contains("daily digest"))
            && !content_lower.contains("vulnerable")
            && !content_lower.contains("declined")
            && !content_lower.contains("payment")
            && !content_lower.contains("paying")
            && !content_lower.contains("invoice")
            && !content_lower.contains("order")
            && !content_lower.contains("secure it")
        {
            return Some("tech_newsletter".to_string());
        }

        // Electronics/Parts
        if sender_lower.contains("parts")
            || sender_lower.contains("electronic")
            || sender_lower.contains("component")
            || content_lower.contains("circuit")
            || content_lower.contains("resistor")
            || content_lower.contains("capacitor")
        {
            return Some("electronics".to_string());
        }

        None
    }

    fn is_legitimate_promotional_content(&self, sender: &str, content: &str) -> bool {
        let sender_lower = sender.to_lowercase();
        let content_lower = content.to_lowercase();

        // First check: Must be from a legitimate sender domain
        let legitimate_retailers = [
            "tokyo-tiger.com",
            "biqu.equipment",
            "bigtreetech.com",
            "delta.com",
            "costco.com",
            "sendgrid.net",
            "klaviyo",
            "adobe.com",
            "mailchimp.com",
            "capitaloneshopping.com",
            "govdelivery.com",
            "public.govdelivery.com",
            "michaels.com",
            "emdeals.michaels.com",
            "rejuvenation.com",
            "onestopplus.com",
            "make.co",
            "beehiiv.com",
            "walgreens.com",
            "rxorder.walgreens.com",
            "luxpotshop.com",
            "michaelscustomframing.com",
            "lovepop.com",
            "lovepopcards.com",
            "shutterfly.com", // Photo service provider
        ];

        let is_legitimate_sender = legitimate_retailers
            .iter()
            .any(|domain| sender_lower.contains(domain));

        // Reject promotional discount if sender is not from legitimate domain
        if !is_legitimate_sender {
            return false;
        }

        // Additional checks: No random alphanumeric senders
        if sender_lower.chars().filter(|c| c.is_alphanumeric()).count() > 10 {
            let alpha_ratio = sender_lower.chars().filter(|c| c.is_alphabetic()).count() as f32
                / sender_lower.chars().filter(|c| c.is_alphanumeric()).count() as f32;
            if alpha_ratio < 0.6 {
                // More than 40% numbers/random chars
                return false;
            }
        }

        // Legitimate promotional patterns
        let has_unsubscribe = content_lower.contains("unsubscribe");
        let has_privacy_policy = content_lower.contains("privacy policy");
        let has_legitimate_structure = has_unsubscribe || has_privacy_policy;

        // Standard promotional language (not scam indicators)
        let promotional_patterns = [
            "up to",
            "% off",
            "sale",
            "offer",
            "discount",
            "deal",
            "limited time",
            "shop now",
            "free shipping",
        ];

        let has_standard_promo = promotional_patterns
            .iter()
            .any(|pattern| content_lower.contains(pattern));

        is_legitimate_sender && has_legitimate_structure && has_standard_promo
    }

    fn get_industry_urgency_multiplier(&self, industry: &str) -> f32 {
        match industry {
            "job_spam" => 2.0,        // 100% increase for job spam
            "floral" => 0.4,          // 60% reduction for floral marketing
            "food_delivery" => 0.4,   // 60% reduction for food delivery marketing
            "nonprofit" => 0.3,       // 70% reduction for nonprofit communications
            "retail" => 0.3,          // 70% reduction for retail marketing
            "marketplace" => 0.3,     // 70% reduction for marketplace offers
            "tech_newsletter" => 0.2, // 80% reduction for newsletters
            "cannabis_retail" => 0.2, // 80% reduction for legitimate cannabis retailers
            "electronics" => 0.5,     // 50% reduction for electronics retailers
            _ => 1.0,
        }
    }

    fn is_financial_content(&self, content: &str, subject: &str) -> bool {
        let combined = format!("{} {}", content, subject);

        // Japanese financial terms
        if combined.contains("ポイント") // points
            || combined.contains("残高") // balance
            || combined.contains("ご案内") // notification
            || combined.contains("jaccs") // JACCS financial company
            || combined.contains("カード") // card
            || combined.contains("クレジット")
        // credit
        {
            return true;
        }

        // English financial terms
        if combined.contains("points balance")
            || combined.contains("credit card")
            || combined.contains("account balance")
            || combined.contains("payment due")
            || combined.contains("statement")
            || combined.contains("billing")
        {
            return true;
        }

        // Chinese financial terms (common in phishing)
        if combined.contains("积分") // points
            || combined.contains("余额") // balance
            || combined.contains("信用卡")
        // credit card
        {
            return true;
        }

        false
    }

    fn detect_rambling_evasion(&self, text: &str) -> (i32, Vec<String>) {
        let mut score = 0;
        let mut evidence = Vec::new();

        // Count sentences (rough approximation)
        let sentence_count = text.matches('.').count();

        // Count words
        let word_count = text.split_whitespace().count();

        // Average words per sentence
        if let Some(avg_words_per_sentence) = word_count.checked_div(sentence_count) {
            // Very long rambling sentences (evasion technique)
            // Require both very long sentences AND many sentences to avoid false positives on HTML emails
            if avg_words_per_sentence > 100 && sentence_count > 10 {
                score += 40;
                evidence.push(format!(
                    "Rambling text evasion: {} words per sentence over {} sentences",
                    avg_words_per_sentence, sentence_count
                ));
            }
        }

        // Extremely long body text (over 1400 words) with mundane content
        if word_count > 1400 {
            let mundane_phrases = [
                "walked through the aisles",
                "team huddle",
                "staff bulletin",
                "feedback box",
                "casual conversations",
                "daily details",
                "shopping trip",
                "store manager",
                "typical tuesday",
                "team meeting",
            ];

            let text_lower = text.to_lowercase();
            let mundane_count = mundane_phrases
                .iter()
                .filter(|phrase| text_lower.contains(*phrase))
                .count();

            if mundane_count >= 3 {
                score += 35;
                evidence.push(format!(
                    "Long rambling evasion text: {} words with mundane filler content",
                    word_count
                ));
            }
        }

        (score, evidence)
    }
}

impl FeatureExtractor for ContextAnalyzer {
    fn extract(&self, context: &MailContext) -> FeatureScore {
        let mut total_score = 0;
        let mut all_evidence = Vec::new();

        let body = context.body.as_deref().unwrap_or("");
        let subject = context.subject.as_deref().unwrap_or("");
        let sender = context.from_header.as_deref().unwrap_or("");

        // Check for suspicious hosting (Firebase) with urgency - high priority phishing indicator
        let sender_domain = sender
            .split('@')
            .nth(1)
            .unwrap_or("")
            .trim_end_matches('>')
            .to_lowercase();

        // Established business sender (from domain registry) - used to suppress false positives
        let is_established_sender = context
            .domain_registry
            .as_ref()
            .map(|r| r.is_legitimate(&sender_domain))
            .unwrap_or(false);

        let verified_identity = crate::features::is_authenticated_established_sender(context);
        let delegated_sender = crate::features::is_delegated_sender(context);

        // A sender that has independently earned trust: DKIM-aligned on a
        // recognized ESP, or an established legitimate domain. Used to suppress
        // content-pattern false positives (e.g. employment-scam regexes hitting
        // ordinary marketing copy) in a sender-agnostic way instead of relying
        // on hardcoded per-brand allowlists.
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
            || {
                // Fall back to the Authentication-Results header, which is what
                // downstream features and prod headers actually rely on. A
                // `dkim=pass header.d=<domain>` whose registrable domain matches
                // the From domain is an aligned DKIM pass regardless of whether
                // the DkimVerificationResult struct was populated on this path.
                context
                    .headers
                    .get("authentication-results")
                    .map(|ar| {
                        let ar_l = ar.to_lowercase();
                        if !ar_l.contains("dkim=pass") {
                            return false;
                        }
                        // Extract header.d=<domain> and compare organizationally.
                        ar_l.split("header.d=").skip(1).any(|rest| {
                            let d: String = rest
                                .chars()
                                .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
                                .collect();
                            !d.is_empty()
                                && crate::domain_utils::DomainUtils::same_registrable_domain(
                                    &d,
                                    &sender_domain,
                                )
                        })
                    })
                    .unwrap_or(false)
            };
        let on_trusted_esp = context.trusted_esp.is_some()
            || context
                .domain_registry
                .as_ref()
                .map(|r| r.is_esp(&sender_domain))
                .unwrap_or(false)
            || context.headers.iter().any(|(k, v)| {
                // ESP fingerprints visible in headers even when the registry
                // lookup or trusted_esp field isn't populated on this path.
                let kl = k.to_lowercase();
                kl.starts_with("x-mc-user")
                    || kl == "x-campaign"
                    || kl.starts_with("x-mailchimp")
                    || kl == "x-sg-eid"
                    || kl == "x-sendgrid-message-id"
                    || (kl == "x-mailer" && v.to_lowercase().contains("mailchimp"))
            });
        let trusted_authenticated_sender =
            is_established_sender || (dkim_aligned && on_trusted_esp);

        // Detect MAILER-DAEMON Return-Path with non-bounce content (spoofed)
        let return_path = context
            .headers
            .get("return-path")
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        if return_path.contains("mailer-daemon") {
            let subj_low = subject.to_lowercase();
            let is_bounce = subj_low.contains("undeliverable")
                || subj_low.contains("delivery")
                || subj_low.contains("failure")
                || subj_low.contains("returned mail")
                || subj_low.contains("bounce");

            if !is_bounce {
                total_score += 50;
                all_evidence.push("MAILER-DAEMON Return-Path with non-bounce content".to_string());
            }
        }

        // Detect undisclosed-recipients from consumer email (BCC mass mailing)
        let consumer_domains = [
            "hotmail.com",
            "gmail.com",
            "yahoo.com",
            "outlook.com",
            "aol.com",
            "live.com",
        ];
        let is_consumer = consumer_domains.iter().any(|d| sender_domain.contains(d));
        if let Some(to_header) = context.headers.get("to") {
            if to_header.contains("undisclosed-recipients") && is_consumer {
                total_score += 80;
                all_evidence.push(
                    "BCC mass mailing from consumer email (undisclosed-recipients)".to_string(),
                );
            }
        }

        // Detect spaced brand names in body (evasion: "Amaz on", "Pay Pal")
        if is_consumer {
            let body_lower = body.to_lowercase();
            let spaced_brands = [
                ("amaz on", "Amazon"),
                ("pay pal", "PayPal"),
                ("wal mart", "Walmart"),
                ("app le", "Apple"),
                ("micro soft", "Microsoft"),
                ("net flix", "Netflix"),
            ];
            for (pattern, brand) in &spaced_brands {
                if body_lower.contains(pattern) {
                    total_score += 80;
                    all_evidence.push(format!(
                        "Spaced brand evasion in body: '{}' ({})",
                        pattern, brand
                    ));
                    break;
                }
            }
        }

        // Consumer email sending corporate IT/authentication content (reply-bait scam)
        if is_consumer {
            let corp_it_pattern = crate::static_regex!(
                r"(?i)(authentication required|approval to maintain access|verify your identity|account (access|verification|suspended)|password expir|security (update|alert)|ticket.{0,5}[A-Z]{2,5}-\d{4,})"
            );
            if corp_it_pattern.is_match(subject) {
                total_score += 60;
                all_evidence.push("Corporate IT impersonation from consumer email".to_string());
            }
        }

        // Gibberish consumer email username (random letters, no real name structure)
        if is_consumer {
            let local_part = sender
                .rfind('<')
                .and_then(|start| sender[start + 1..].split('@').next())
                .or_else(|| sender.split('@').next())
                .unwrap_or("")
                .to_lowercase();
            let is_gibberish_username = local_part.len() >= 8
                && local_part
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                && {
                    // Check for consonant clusters (3+) = gibberish
                    let mut max_run = 0u32;
                    let mut run = 0u32;
                    for c in local_part.chars() {
                        if c.is_ascii_alphabetic() && !"aeiou".contains(c) {
                            run += 1;
                            max_run = max_run.max(run);
                        } else {
                            run = 0;
                        }
                    }
                    max_run >= 3
                };
            if is_gibberish_username {
                // Check if body has links to cloud storage or minimal text
                let body_lower = body.to_lowercase();
                let has_cloud_links = body_lower.contains("digitaloceanspaces.com")
                    || body_lower.contains("s3.amazonaws.com")
                    || body_lower.contains("storage.googleapis.com")
                    || body_lower.contains("blob.core.windows.net")
                    || body_lower.contains("firebasestorage.googleapis.com");
                if has_cloud_links {
                    total_score += 80;
                    all_evidence.push(
                        "Gibberish consumer email with cloud-hosted phishing content".to_string(),
                    );
                } else {
                    total_score += 30;
                    all_evidence.push("Gibberish consumer email username".to_string());
                }
            }
        }

        // Government authority impersonation from non-.gov domains
        // Catches "G0V Stim AIIocation", "Census Report", "IRS Refund" etc.
        {
            let display_name = context
                .from_header
                .as_deref()
                .and_then(|f| f.find('<').map(|i| &f[..i]))
                .unwrap_or("")
                .to_lowercase();
            // Normalize homoglyphs in display name for detection
            let normalized_display = display_name.replace('0', "o").replace('1', "l");
            let gov_keywords = [
                "gov ",
                "gov.",
                "government",
                "stimulus",
                "census",
                "irs ",
                "irs.",
                "allocation",
                "social security",
                "ssa ",
                "federal",
                "treasury",
            ];
            let has_gov_claim = gov_keywords
                .iter()
                .any(|kw| normalized_display.contains(kw));
            if has_gov_claim
                && !delegated_sender
                && !sender_domain.ends_with(".gov")
                && !sender_domain.ends_with(".mil")
            {
                total_score += 80;
                all_evidence
                    .push("Government authority impersonation from non-.gov domain".to_string());
            }
        }

        // Detect number obfuscation (digit/letter-O mixing: "1OO", "5OO", "1O,OOO")
        {
            let re = crate::static_regex!(r"\d[Oo][Oo]|[Oo][Oo]\d|\d[Oo],?[Oo]{2}");
            if re.is_match(subject) {
                total_score += 50;
                all_evidence
                    .push("Number obfuscation in subject (digit/letter-O mixing)".to_string());
            }
        }

        // Detect I-for-l homoglyph evasion in subject (e.g., "pIan" for "plan")
        {
            let re = crate::static_regex!(r"[a-z]I[a-z]");
            if re.is_match(subject) {
                total_score += 50;
                all_evidence
                    .push("Homoglyph evasion in subject (I-for-l substitution)".to_string());
            }
            // Also check display name (e.g., "AcETooIs" for "AceTools")
            let display_name = context
                .from_header
                .as_deref()
                .and_then(|f| f.find('<').map(|i| &f[..i]))
                .unwrap_or("")
                .trim();
            if re.is_match(display_name) {
                total_score += 50;
                all_evidence
                    .push("Homoglyph evasion in display name (I-for-l substitution)".to_string());
            }
        }

        // Detect punctuation insertion evasion in subject (e.g., "elig;ible", "Disco:unts")
        {
            // Also detect underscore-separated letter evasion: "S_e_n_d_g_r_i_d"
            let underscore_letters = crate::static_regex!(r"(?i)[A-Z](_[A-Z]){4,}");
            if underscore_letters.is_match(subject) {
                total_score += 80;
                all_evidence.push("Underscore-separated letter evasion in subject".to_string());
            }

            // Exclude legitimate colon uses: ref:, re:, vs:, id:, no:, fwd:
            let cleaned_subj = crate::static_regex!(r"(?i)\b(ref|re|vs|id|no|fwd|fw):")
                .replace_all(subject, "___")
                .to_string();
            let re = crate::static_regex!(r"[a-zA-Z][;:][a-zA-Z]");
            let punct_splits = re.find_iter(&cleaned_subj).count();
            if punct_splits >= 2 {
                total_score += 70;
                all_evidence.push("Punctuation insertion evasion in subject".to_string());
            } else if punct_splits == 1 {
                total_score += 40;
                all_evidence.push("Punctuation insertion evasion in subject".to_string());
            }
        }

        // Detect Received header stuffing: multiple different recipients in "for <>" clauses
        // Legitimate email has one recipient throughout; stolen headers show different people
        if let Some(received) = context.headers.get("received") {
            let received_lower = received.to_lowercase();
            let for_users: std::collections::HashSet<&str> = received_lower
                .split("for <")
                .skip(1)
                .filter_map(|s| s.split('>').next())
                .filter(|a| a.contains('@'))
                .filter_map(|a| a.split('@').next())
                .collect();
            // 3+ distinct usernames in "for" clauses = header stuffing
            if for_users.len() >= 3 {
                total_score += 80;
                all_evidence.push(
                    "Received header stuffing: headers addressed to unrelated recipients"
                        .to_string(),
                );
            }
        }

        // Detect hidden text via CSS (Bayesian poisoning with transparent/invisible text)
        if let Some(raw_body) = &context.raw_body {
            let body_lower = raw_body.to_lowercase();
            // Only detect truly invisible text (not responsive design hiding)
            // Transparent color (#ffffff00 = fully transparent) or near-zero opacity with content
            let has_transparent_text = body_lower.contains("color:#ffffff00")
                || body_lower.contains("color: #ffffff00")
                || (body_lower.contains("opacity: 0.1") || body_lower.contains("opacity:0.1"));
            if has_transparent_text {
                total_score += 50;
                all_evidence.push("Hidden text via CSS (Bayesian poisoning)".to_string());
            }
        }

        // Detect sender domain in subject line (no legitimate email does this)
        if !sender_domain.is_empty()
            && !verified_identity
            && sender_domain.len() > 5
            && subject.to_lowercase().contains(&sender_domain)
            && !sender_domain.contains("gmail")
            && !sender_domain.contains("yahoo")
            && !sender_domain.contains("outlook")
        {
            total_score += 60;
            all_evidence.push("Sender domain appears in subject line".to_string());
        }

        // Detect multiple urgency headers (spammers over-specify priority)
        {
            let has_x_priority = context
                .headers
                .iter()
                .any(|(k, _)| k.to_lowercase() == "x-priority");
            let has_importance = context.headers.iter().any(|(k, v)| {
                k.to_lowercase() == "importance" && v.to_lowercase().contains("high")
            });
            let has_priority = context.headers.iter().any(|(k, v)| {
                k.to_lowercase() == "priority" && v.to_lowercase().contains("urgent")
            });
            let urgency_count = has_x_priority as u8 + has_importance as u8 + has_priority as u8;
            if urgency_count >= 2 {
                total_score += 40;
                all_evidence.push("Multiple urgency headers (spam indicator)".to_string());
            }
        }

        if sender_domain.contains("firebaseapp.com") {
            // No legitimate business sends from firebaseapp.com - base score
            total_score += 55;
            all_evidence
                .push("Suspicious hosting: firebaseapp.com (no legitimate use)".to_string());

            let urgency_keywords = [
                "urgent",
                "immediate",
                "expire",
                "suspend",
                "closure",
                "lost",
                "payment",
                "account",
                "verify",
                "confirm",
                "action required",
                "action needed",
                "deletion",
                "delete",
                "final notice",
                "reset",
                "password",
                "error",
                "warning",
                "data loss",
                "files protected",
                "upload",
            ];
            let combined_text = format!("{} {}", subject, sender).to_lowercase();
            let has_urgency = urgency_keywords.iter().any(|kw| combined_text.contains(kw));

            // Also check for generic support/system names from Firebase
            let generic_names = [
                "support team",
                "security team",
                "system update",
                "storage support",
                "account team",
                "notification",
            ];
            let has_generic_name = generic_names
                .iter()
                .any(|name| sender.to_lowercase().contains(name));

            if has_urgency || has_generic_name {
                total_score += 60; // High score for Firebase + urgency/generic name
                all_evidence.push(
                    "Suspicious hosting (Firebase) with urgency indicators - likely phishing"
                        .to_string(),
                );
            }
        }

        // Check for home equity access scams
        let combined_text = format!("{} {} {}", subject, body, sender).to_lowercase();
        if (combined_text.contains("equity") && combined_text.contains("access"))
            || (combined_text.contains("home") && combined_text.contains("equity"))
        {
            // Check if from suspicious TLD
            let sender_domain = sender
                .split('@')
                .nth(1)
                .unwrap_or("")
                .trim_end_matches('>')
                .to_lowercase();
            if sender_domain.ends_with(".help")
                || sender_domain.ends_with(".loan")
                || sender_domain.ends_with(".loans")
                || sender_domain.ends_with(".finance")
            {
                total_score += 40;
                all_evidence.push("Home equity access scam from suspicious TLD".to_string());
            }
        }

        // Check for "via" + gibberish group name in display name (Google Groups abuse)
        let from_display = sender
            .split('<')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"')
            .to_lowercase();

        // Detect RTL override / zero-width character spoofing in From display name
        // (e.g., reversed "Amazon.co.jp" with U+202E + zero-width separators)
        {
            let decoded_from =
                crate::filter::decode_mime_words(context.from_header.as_deref().unwrap_or(""));
            let display_part = decoded_from.split('<').next().unwrap_or("");
            let has_rtl_override = display_part.chars().any(|c| {
                matches!(
                    c,
                    '\u{202E}' | '\u{202D}' | '\u{2066}' | '\u{2067}' | '\u{2068}'
                )
            });
            let has_zero_width = display_part.chars().any(|c| {
                matches!(
                    c,
                    '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' | '\u{2060}'
                )
            });
            if has_rtl_override || (has_zero_width && display_part.chars().count() > 3) {
                total_score += 90;
                all_evidence
                    .push("Display name uses RTL override / zero-width spoofing".to_string());
            }
        }

        let via_gibberish = crate::static_regex!(r"via\s+([a-z]{6,})\s*'?\s*$");
        if let Some(caps) = via_gibberish.captures(&from_display) {
            let group_name = &caps[1];
            let legit_via = [
                "docusign",
                "google",
                "groups",
                "linkedin",
                "facebook",
                "outlook",
                "microsoft",
                "dropbox",
                "slack",
            ];
            if !delegated_sender && !legit_via.iter().any(|l| group_name.contains(l)) {
                total_score += 60;
                all_evidence
                    .push("Suspicious 'via' gibberish group name in display name".to_string());
            }
        }

        // Check for IP-based URLs in links (almost always malicious)
        let ip_url_re = crate::static_regex!(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}");
        if ip_url_re.is_match(body) {
            total_score += 40;
            all_evidence.push("Link to IP-based URL (likely malicious)".to_string());
        }

        // Check for deeply nested subdomains (free hosting abuse)
        {
            let sender_domain = sender
                .split('@')
                .nth(1)
                .unwrap_or("")
                .trim_end_matches('>')
                .to_lowercase();
            let dot_count = sender_domain.chars().filter(|c| *c == '.').count();
            // Legitimate marketing-platform CNAME delegations are deeply nested by
            // design (brand.com.cname.campaign.adobe.com, *.sparkpostmail.com, etc.).
            // These are not free-hosting abuse — exempt them from the nested-subdomain
            // penalty. Generalizes across the major ESP CNAME patterns.
            let legit_cname_patterns = [
                ".cname.campaign.adobe.com",
                ".cname.cjm.adobe.com",
                ".campaign.adobe.com",
                ".cjm.adobe.com",
                ".pardot.com",
                ".hubspot.com",
                ".hubspotemail.net",
                ".marketo.com",
                ".mktomail.com",
                ".eloqua.com",
                ".exacttarget.com",
                ".salesforce.com",
                ".sparkpostmail.com",
                ".rsgsv.net",
                ".mcsv.net",
                ".sendgrid.net",
            ];
            let is_legit_cname = legit_cname_patterns
                .iter()
                .any(|p| sender_domain.ends_with(p) || sender_domain.contains(p));
            // A DKIM-authenticated organizational identity delivered via a
            // recognized ESP legitimately uses a deeply-nested CDN-fronted From
            // domain (e.g. e7269.dscx.akamaiedge.net for Travelers via
            // Salesforce). That is ESP/CDN infrastructure, not free-hosting
            // abuse, so exempt it from the nested-subdomain penalty.
            let authenticated_org_identity =
                crate::features::is_dkim_authenticated_org_identity(context);
            if dot_count >= 3 && !is_legit_cname && !authenticated_org_identity {
                total_score += 40;
                all_evidence
                    .push("Deeply nested subdomain (likely free hosting abuse)".to_string());
            }
            // No email address in From header is suspicious
            if !sender.contains('@') && !sender.is_empty() {
                total_score += 30;
                all_evidence.push("No email address in From header".to_string());
            }
        }

        // Check for vague/minimal body spam (short filler text + link)
        {
            let body_lower_vague = body.to_lowercase();
            let vague_phrases = [
                "check it here",
                "check here",
                "take a look",
                "take a closer look",
                "came across",
                "caught my attention",
                "not sure if it",
                "quick question",
                "have you seen this",
            ];
            let has_vague = vague_phrases.iter().any(|p| body_lower_vague.contains(p));
            let has_link =
                body.contains("http://") || body.contains("https://") || body.contains("href=");
            if has_vague && has_link {
                total_score += 40;
                all_evidence.push("Vague minimal body with link (likely spam)".to_string());
            }
        }

        // Check for hidden text (Bayesian poisoning / spam evasion)
        // Spam hides large blocks of conversational filler text to evade filters.
        // Legitimate emails use display:none for short preheaders or CSS.
        // Skip for established business domains (complex HTML templates)
        let skip_hidden_text = context
            .domain_registry
            .as_ref()
            .map(|r| r.is_legitimate(&sender_domain))
            .unwrap_or(false);
        let raw_body = body;
        let hidden_block_re = crate::static_regex!(r#"(?i)display:\s*none[^>]*>([^<]{200,})"#);
        if let Some(caps) = hidden_block_re.captures(raw_body) {
            let hidden_text = &caps[1];
            // Check if hidden text contains conversational English (not CSS/encoded)
            let css_words = [
                "auto", "font", "div", "img", "left", "right", "screen", "only", "and", "none",
                "block", "table", "width", "height", "color", "border", "margin", "padding",
                "style", "class", "max", "min",
            ];
            let word_count = hidden_text
                .split_whitespace()
                .filter(|w| {
                    w.len() > 2
                        && w.chars().all(|c| c.is_ascii_alphabetic())
                        && !css_words.contains(&w.to_lowercase().as_str())
                })
                .count();
            // Standard marketing preheader: a short sentence followed by a long run of
            // zero-width/nbsp padding entities (&zwnj; &nbsp; &shy; &#847; ...) that ESPs
            // add so inbox clients don't pull body text into the preview. Real
            // Bayesian-poisoning filler is a large block of conversational words with
            // no such padding, so only treat the block as a preheader when padding
            // dominates and the amount of real text is small.
            let padding_entities = crate::static_regex!(
                r"(?i)&(?:zwnj|zwj|nbsp|shy|#847|#8199|#8204|#8203|#65279|#x200[bcd]|#x34f);"
            )
            .find_iter(hidden_text)
            .count();
            let is_preheader_padding = padding_entities >= 20 && word_count <= 40;
            if word_count > 20 && !skip_hidden_text && !is_preheader_padding {
                total_score += 60;
                all_evidence.push("Hidden text detected (spam evasion technique)".to_string());
            }
        }

        // Check for home warranty scam
        let subject_lower = subject.to_lowercase();
        let body_lower_hw = body.to_lowercase();
        if (subject_lower.contains("home")
            && (subject_lower.contains("plan") || subject_lower.contains("warranty"))
            && (subject_lower.contains("repair") || subject_lower.contains("covered")))
            || body_lower_hw.contains("home warranty")
            || (body_lower_hw.contains("home")
                && body_lower_hw.contains("shield")
                && body_lower_hw.contains("appliance"))
        {
            total_score += 65;
            all_evidence.push("Home warranty scam pattern detected".to_string());
        }

        // Check for reverse mortgage / home equity scam
        let body_lower = body.to_lowercase();
        let reverse_mortgage_subject = (subject_lower.contains("home")
            || subject_lower.contains("house")
            || subject_lower.contains("property"))
            && crate::static_regex!(r"pay(s|ing)?\s+you|pay\s+back|extra\s+income")
                .is_match(&subject_lower);
        if reverse_mortgage_subject || body_lower.contains("reverse mortgage") {
            total_score += 35;
            all_evidence.push("Reverse mortgage scam pattern detected".to_string());
        }

        // Vague home refinance/stimulus spam (avoids direct "mortgage" in subject)
        if (subject_lower.contains("home address")
            || subject_lower.contains("your address")
            || subject_lower.contains("your residence")
            || subject_lower.contains("your current address"))
            && (subject_lower.contains("criteria")
                || subject_lower.contains("category")
                || subject_lower.contains("lower rates")
                || subject_lower.contains("qualif"))
        {
            total_score += 50;
            all_evidence.push("Vague home refinance/stimulus spam pattern".to_string());
        }

        // Check for fake product review/complimentary offer scam
        if body_lower.contains("complimentary")
            && (body_lower.contains("pillow")
                || body_lower.contains("mattress")
                || body_lower.contains("sleep"))
        {
            total_score += 40;
            all_evidence.push("Fake complimentary product review scam".to_string());
        }

        // Check for vague security scare spam
        if (subject_lower.contains("security")
            || subject_lower.contains("secure")
            || subject_lower.contains("at stake"))
            && (body_lower.contains("check here")
                || body_lower.contains("check it here")
                || body_lower.contains("noticed something"))
        {
            total_score += 50;
            all_evidence.push("Vague security scare with check-here link".to_string());
        }

        // Check for gift card scam
        if (subject_lower.contains("chosen") || subject_lower.contains("selected"))
            && (subject_lower.contains("gift card") || subject_lower.contains("reward"))
        {
            total_score += 30;
            all_evidence.push("Gift card scam pattern detected".to_string());
        }

        // Fake order confirmation from consumer email (gmail/yahoo/hotmail)
        let consumer_sender = sender_domain.ends_with("gmail.com")
            || sender_domain.ends_with("yahoo.com")
            || sender_domain.ends_with("hotmail.com")
            || sender_domain.ends_with("outlook.com");
        if consumer_sender
            && (subject_lower.contains("order")
                || subject_lower.contains("invoice")
                || subject_lower.contains("receipt")
                || subject_lower.contains("payment")
                || subject_lower.contains("transaction")
                || subject_lower.contains("renewal")
                || subject_lower.contains("billing")
                || subject_lower.contains("account details")
                || subject_lower.contains("statement"))
        {
            // Check for random alphanumeric codes in subject (order IDs)
            let has_random_code = crate::static_regex!(r"[A-Z0-9]{6,}").is_match(subject);
            if has_random_code {
                total_score += 80;
                all_evidence.push("Fake order/invoice from consumer email address".to_string());
            }
        }

        // Fake subscription/service confirmation from consumer email
        if consumer_sender
            && (subject_lower.contains("subscription confirmation")
                || subject_lower.contains("subscription renewal")
                || subject_lower.contains("service confirmation")
                || (subject_lower.contains("confirmation")
                    && subject_lower.contains("your service")))
        {
            total_score += 60;
            all_evidence.push("Fake subscription confirmation from consumer email".to_string());
        }

        // Check for unclaimed funds / asset scam
        if subject_lower.contains("asset located")
            || subject_lower.contains("unclaimed")
            || (body_lower.contains("unclaimed funds") || body_lower.contains("unclaimed money"))
        {
            total_score += 30;
            all_evidence.push("Unclaimed funds scam pattern detected".to_string());
        }

        // Fake account statement/invoice from non-financial domain
        if (subject_lower.contains("statement for account")
            || subject_lower.contains("invoice for account")
            || subject_lower.contains("statement for acct"))
            && !sender_domain.contains("bank")
            && !sender_domain.contains("fidelity")
            && !sender_domain.contains("schwab")
            && !sender_domain.contains("chase")
            && !sender_domain.contains("wells")
            && !sender_domain.contains("capital")
            && !sender_domain.contains("discover")
            && !sender_domain.contains("amex")
        {
            total_score += 50;
            all_evidence.push("Fake account statement from non-financial domain".to_string());
        }

        // Fake domain/hosting expiration scam (impersonating registrars/hosts)
        let hosting_brands = [
            "squarespace",
            "square space",
            "godaddy",
            "namecheap",
            "wix",
            "bluehost",
            "hostgator",
            "domain registration",
            "domain registry",
        ];
        let claims_hosting = hosting_brands
            .iter()
            .any(|b| sender.to_lowercase().contains(b) || subject_lower.contains(b));
        if claims_hosting
            && (subject_lower.contains("expir")
                || subject_lower.contains("renew")
                || subject_lower.contains("suspend"))
            && !sender_domain.contains("squarespace")
            && !sender_domain.contains("godaddy")
            && !sender_domain.contains("namecheap")
            && !sender_domain.contains("wix.com")
            && !sender_domain.contains("bluehost")
            && !sender_domain.contains("hostgator")
        {
            total_score += 70;
            all_evidence.push(
                "Fake domain/hosting expiration scam (brand from unrelated domain)".to_string(),
            );
        }

        // Check for unsolicited home repair scam (roofing, etc)
        if (subject_lower.contains("shingle") || subject_lower.contains("roof"))
            && (subject_lower.contains("crack")
                || subject_lower.contains("damage")
                || subject_lower.contains("leak")
                || body_lower.contains("inspection"))
        {
            total_score += 30;
            all_evidence.push("Unsolicited home repair scam detected".to_string());
        }

        // Insurance/driving record lead-gen scam
        // "Your driving record shows a recent change" from non-insurance domains
        if (subject_lower.contains("driving record")
            || subject_lower.contains("record shows")
            || subject_lower.contains("record has changed")
            || subject_lower.contains("your record") && subject_lower.contains("change"))
            && !sender_domain.contains("insurance")
            && !sender_domain.contains("geico")
            && !sender_domain.contains("progressive")
            && !sender_domain.contains("statefarm")
            && !sender_domain.contains("allstate")
            && !sender_domain.contains("dmv")
        {
            total_score += 60;
            all_evidence
                .push("Insurance/driving record scam from non-insurance domain".to_string());
        }

        // Online gambling spam detection
        {
            let combined_lower = format!("{} {}", subject_lower, body_lower);
            let gambling_keywords = [
                "free spins",
                "no deposit",
                "100-play",
                "bonus spins",
                "casino bonus",
                "slot machine",
                "jackpot",
                "play session",
            ];
            let gambling_count = gambling_keywords
                .iter()
                .filter(|k| combined_lower.contains(*k))
                .count();
            if gambling_count >= 1 {
                total_score += 80;
                all_evidence.push("Online gambling spam detected".to_string());
            }
        }

        // Detect unresolved template placeholders (strong spam signal)
        if body.contains("_PRODUCT_LINK_") || body.contains("_TRACKING_") {
            total_score += 60;
            all_evidence.push("Unresolved email template placeholders detected".to_string());
        }

        // Broad investment/stock spam detection
        {
            let combined_lower = format!("{} {}", subject_lower, body_lower);
            let investment_keywords = [
                "options trade",
                "options setup",
                "chart analysis",
                "tickers",
                "penny stock",
                "stock pick",
                "trading signal",
                "trading alert",
                "wall street",
                "hedge fund",
                "dividend",
                "bull market",
                "bear market",
                "energy crisis",
                "gas discovery",
                "oil discovery",
                "smart money",
                "powerbank",
                "drinking water",
            ];
            let pitch_keywords = [
                "click here",
                "act now",
                "free report",
                "free access",
                "does the heavy lifting",
                "high-probability",
                "before the crowd",
                "you can use it free",
                "millions of data points",
                "shocking",
                "they don't want you",
                "compromised",
            ];
            let inv_count = investment_keywords
                .iter()
                .filter(|k| combined_lower.contains(*k))
                .count();
            let pitch_count = pitch_keywords
                .iter()
                .filter(|k| combined_lower.contains(*k))
                .count();
            if inv_count >= 1 && pitch_count >= 1 {
                // Only exempt *specific* well-known financial institutions. Generic
                // substrings like "capital"/"invest"/"wealth"/"fund"/"stock" are
                // self-defeating here — investment-spam throwaway domains are literally
                // named that way (e.g. capitalsurgeplan.com, getthefinnewsnow.com), so a
                // broad match would exempt the very senders this rule targets.
                let financial_domains = [
                    "fidelity",
                    "schwab",
                    "vanguard",
                    "oxfordclub",
                    "motleyfool",
                    "fool.com",
                    "barrons",
                    "bloomberg",
                    "marketwatch",
                    "cnbc",
                    "reuters",
                    "morningstar",
                    "etrade",
                    "tdameritrade",
                    "jpmorgan",
                    "goldmansachs",
                ];
                let is_financial = financial_domains.iter().any(|d| sender_domain.contains(d));
                if !is_financial {
                    total_score += 80;
                    all_evidence.push(format!(
                        "Investment/stock spam: {} investment + {} pitch keywords from non-financial domain",
                        inv_count, pitch_count
                    ));
                }
            }
        }

        // Check for investment/stock pump scams from unrelated domains
        if (subject_lower.contains("stock") || subject_lower.contains("ipo"))
            && (subject_lower.contains("buy") || subject_lower.contains("#1"))
        {
            let financial_domains = [
                "finance", "invest", "capital", "fund", "trade", "stock", "wealth", "fidelity",
                "schwab", "vanguard", "oxford",
            ];
            let sender_lower = sender.to_lowercase();
            let is_financial = financial_domains.iter().any(|d| sender_lower.contains(d));
            if !is_financial {
                total_score += 80;
                all_evidence.push("Investment/stock scam from non-financial domain".to_string());
            }
        }

        // Sextortion / webcam-blackmail scam. The attacker claims to have
        // compromised the recipient's device and recorded them, threatens to send
        // the footage to their contacts, and demands cryptocurrency. Requires ALL of:
        // a crypto payment demand, >=2 distinct surveillance/compromise claims, a
        // distribution threat, and first-person demand language -- so ordinary
        // security-awareness mail that merely discusses these scams does not match.
        {
            let hay = format!("{} {}", subject_lower, body.to_lowercase());
            let has_btc_address = crate::static_regex!(r"\bbc1[a-z0-9]{25,62}\b").is_match(&hay)
                || (crate::static_regex!(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")
                    .is_match(&format!("{} {}", subject_lower, body))
                    && (hay.contains("bitcoin") || hay.contains("btc")));
            let crypto_demand = has_btc_address
                || ((hay.contains("bitcoin")
                    || hay.contains("btc")
                    || hay.contains("cryptocurrency"))
                    && (hay.contains("usd") || hay.contains("$") || hay.contains("pay")));
            let surveillance_claims = [
                "malware",
                "remote desktop",
                "rdp",
                "webcam",
                "your camera",
                "microphone",
                "your screen",
                "your device",
                "adult site",
                "adult website",
                "porn",
                "recordings",
                "recorded you",
                "videos of you",
                "your digital footprint",
            ]
            .iter()
            .filter(|p| hay.contains(*p))
            .count();
            let distribution_threat = [
                "your contacts",
                "every contact",
                "all your contacts",
                "your friends",
                "your colleagues",
                "your entire network",
                "your family",
                "release the video",
                "send this video",
                "publish",
                "leak",
            ]
            .iter()
            .any(|p| hay.contains(p));
            let first_person_demand = [
                "i secretly",
                "i have recorded",
                "i recorded",
                "i have access",
                "i've saved",
                "i have saved",
                "i have all the",
                "my terms",
                "i'll erase",
                "i will erase",
                "i will delete",
                "pay me",
                "my bitcoin",
                "my wallet",
                "non-negotiable",
            ]
            .iter()
            .any(|p| hay.contains(p));
            if crypto_demand
                && surveillance_claims >= 2
                && distribution_threat
                && first_person_demand
            {
                total_score += 120;
                all_evidence.push(
                    "Sextortion/blackmail scam: device-compromise claim with crypto payment demand"
                        .to_string(),
                );
            }
        }

        // Crypto "funds added to your portfolio" advance-fee scam
        {
            let body_lower = body.to_lowercase();
            let crypto_terms = body_lower.contains("btc")
                || body_lower.contains("bitcoin")
                || body_lower.contains("eth")
                || body_lower.contains("ethereum")
                || body_lower.contains("crypto")
                || body_lower.contains("usdt");
            let portfolio_added = (body_lower.contains("added to your")
                || body_lower.contains("has been credited")
                || body_lower.contains("deposited"))
                && (body_lower.contains("portfolio")
                    || body_lower.contains("wallet")
                    || body_lower.contains("account"));
            // Spaced-out domain evasion (e.g., "BLOOMKOIN. COM (remove the space)")
            let spaced_domain = crate::static_regex!(r"(?i)[a-z]{4,}\.\s+com").is_match(body)
                || body_lower.contains("remove the space");
            if crypto_terms && portfolio_added {
                total_score += 90;
                all_evidence.push("Crypto portfolio advance-fee scam detected".to_string());
                if spaced_domain {
                    total_score += 30;
                    all_evidence.push("Spaced-out domain evasion".to_string());
                }
            }
        }

        // SEO cold solicitation: "your site isn't ranking, I can put it on Google's first page,
        // may I send a price". Needs the target (your site), the ranking claim and an offer.
        {
            let target = crate::static_regex!(r"\byour\s+(?:web)?site\b");
            let claim = crate::static_regex!(
                r"(?:not|isn['\u{2019}]t|aren['\u{2019}]t)\s+ranking|(?:1st|first)\s+page\s+(?:of|on)\s+google|google['\u{2019}]s\s+(?:1st|first)\s+page|rank\s+(?:you|your\s+(?:web)?site)\s+(?:on|in|at)\s+(?:the\s+)?(?:top|first|1st)"
            );
            let offer =
                crate::static_regex!(r"\b(?:price|pricing|quotation|quote|package|proposal)\b");
            if target.is_match(&combined_text)
                && claim.is_match(&combined_text)
                && offer.is_match(&combined_text)
            {
                total_score += 60;
                all_evidence.push("SEO service cold solicitation".to_string());
            }
        }

        // Paid promotion / business associate disclosure (stock pump, affiliate spam)
        {
            let body_lower = body.to_lowercase();
            let paid_promo_patterns = [
                "from one of our business associates",
                "from our business partners",
                "paid advertisement",
                "paid sponsor",
                "compensated for this",
                "we were compensated",
                "this is a paid",
                "third party advertiser",
                "from one of our sponsors",
                "from one of our highly valued sponsors",
                "message from one of our",
                "important message from one of our",
                "highly valued sponsor",
                "valued sponsor",
                "our advertising partner",
                "message from our sponsor",
                // Rented-list promotions disclose the real advertiser in the footer
                "this ad is sent on behalf of",
                "remove yourself from these offers",
                // Partner promotions relayed by a newsletter
                "from our partners at",
                "opinions may differ from ours",
            ];
            if paid_promo_patterns.iter().any(|p| body_lower.contains(p)) {
                total_score += 100;
                all_evidence.push(
                    "Paid promotion/business associate disclosure (spam network)".to_string(),
                );
            }
        }

        // Detect "Sam's" + "membership" scam from non-samsclub domains
        let subject_lower = subject.to_lowercase();
        if subject_lower.contains("sam")
            && subject_lower.contains("membership")
            && !sender_domain.contains("samsclub")
            && !sender_domain.contains("walmart")
        {
            total_score += 60;
            all_evidence.push("Sam's Club membership scam from non-official domain".to_string());
        }

        // Check for unsolicited SEO/marketing solicitation spam
        let sender_lower = sender.to_lowercase();
        let body_lower = body.to_lowercase();
        if sender_lower.contains("seo")
            && (body_lower.contains("error")
                || body_lower.contains("website")
                || body_lower.contains("your site"))
        {
            total_score += 200;
            all_evidence.push("SEO service solicitation spam".to_string());
        } else if (body_lower.contains("page #1") || body_lower.contains("page 1"))
            && (body_lower.contains("portfolio")
                || body_lower.contains("quotes")
                || body_lower.contains("proposal")
                || body_lower.contains("ranking"))
        {
            total_score += 80;
            all_evidence.push("Unsolicited marketing solicitation spam".to_string());
        } else if is_consumer
            && (body_lower.contains("bounce rate")
                || body_lower.contains("backlink")
                || body_lower.contains("landing page")
                || body_lower.contains("hard redirect"))
            && (body_lower.contains("your site")
                || body_lower.contains("your website")
                || body_lower.contains("your online")
                || body_lower.contains("your domain"))
        {
            total_score += 80;
            all_evidence.push("SEO solicitation from consumer email".to_string());
        }

        // Check for business register scams
        if body_lower.contains("business register") {
            let sender_domain = sender
                .split('@')
                .nth(1)
                .unwrap_or("")
                .trim_end_matches('>')
                .to_lowercase();
            if !sender_domain.ends_with(".eu") && !sender_domain.contains("europa") {
                total_score += 10;
                all_evidence.push("Business register scam from non-EU domain".to_string());
            }
        }

        // Check for recipient email address embedded in subject (spam indicator)
        let email_in_subject =
            crate::static_regex!(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}");
        if email_in_subject.is_match(subject) {
            total_score += 20;
            all_evidence.push("Email address embedded in subject".to_string());
        }

        // Email deactivation / account deletion phishing
        let subject_lower = subject.to_lowercase();
        if (subject_lower.contains("deactivat")
            || subject_lower.contains("will be deleted")
            || subject_lower.contains("permanently deleted")
            || subject_lower.contains("account closure"))
            && (subject_lower.contains("email")
                || subject_lower.contains("account")
                || subject_lower.contains("action required"))
        {
            total_score += 80;
            all_evidence.push("Email deactivation/deletion phishing pattern".to_string());
        }

        // Account-termination phishing in body (HTML-stripped): panic lure that
        // claims the account will be deleted and offers a "cancel request" link.
        // The visible HTML payload often differs from the text/plain part.
        let stripped_body = {
            let raw = context.body.as_deref().unwrap_or("");
            let no_tags = crate::static_regex!(r"<[^>]+>").replace_all(raw, " ");
            crate::static_regex!(r"\s+")
                .replace_all(&no_tags, " ")
                .to_lowercase()
        };
        let termination_signals = [
            "account termination",
            "requesting for your account termination",
            "account would be deleted",
            "account will be deleted",
            "your account would be terminated",
            "deleted from our system",
            "access to your account would be denied",
        ];
        let has_termination = termination_signals
            .iter()
            .any(|p| stripped_body.contains(p));
        let has_cancel_lure = stripped_body.contains("cancel request")
            || stripped_body.contains("cancel the termination")
            || (stripped_body.contains("ignore this message") && stripped_body.contains("request"));
        if has_termination && has_cancel_lure {
            total_score += 90;
            all_evidence
                .push("Account-termination panic phishing (cancel-request lure)".to_string());
        }

        // Check for Japanese delivery/order phishing from non-Japanese domains
        let jp_delivery_keywords = [
            "お届け",
            "配達",
            "配送",
            "注文",
            "商品",
            "荷物",
            "出荷",
            "受け取り",
        ];

        // Check for unauthenticated government/sensitive domain spoofing
        let sensitive_domains = [
            "usps.com",
            "irs.gov",
            "ssa.gov",
            "ups.com",
            "fedex.com",
            "amazon.com",
            "paypal.com",
            "apple.com",
            "microsoft.com",
            "google.com",
            "walmart.com",
            "chase.com",
            "bankofamerica.com",
            "wellsfargo.com",
        ];
        // Check both From header domain and envelope sender domain
        let from_domain = sender
            .split('@')
            .nth(1)
            .unwrap_or("")
            .trim_end_matches('>')
            .to_lowercase();
        let envelope_domain = context
            .sender
            .as_deref()
            .and_then(|s| s.split('@').nth(1))
            .unwrap_or("")
            .to_lowercase();
        let claims_sensitive = sensitive_domains
            .iter()
            .any(|d| from_domain.ends_with(d) || envelope_domain.ends_with(d))
            || from_domain.ends_with(".edu")
            || from_domain.ends_with(".gov")
            || from_domain.ends_with(".mil");
        if claims_sensitive {
            let has_dkim = context
                .headers
                .iter()
                .any(|(k, _)| k.to_lowercase().contains("dkim-signature"));
            if !has_dkim {
                total_score += 100;
                all_evidence.push(
                    "Unauthenticated email claiming sensitive domain (likely spoofed)".to_string(),
                );
            }
        }

        // Check subject AND body for Japanese phishing keywords
        let jp_text = format!("{} {}", subject, body);

        if jp_delivery_keywords.iter().any(|kw| jp_text.contains(kw)) {
            let sender_domain = sender
                .split('@')
                .nth(1)
                .unwrap_or("")
                .trim_end_matches('>')
                .to_lowercase();
            if !sender_domain.ends_with(".jp")
                && !sender_domain.contains("amazon")
                && !sender_domain.contains("rakuten")
            {
                total_score += 80;
                all_evidence
                    .push("Japanese delivery notification from non-Japanese domain".to_string());
            }
        }

        // Check for Japanese billing/payment phishing from non-Japanese domains
        let jp_billing_keywords = ["お支払い", "未払い", "料金", "請求", "口座"];
        if jp_billing_keywords.iter().any(|kw| jp_text.contains(kw)) {
            let sender_domain = sender
                .split('@')
                .nth(1)
                .unwrap_or("")
                .trim_end_matches('>')
                .to_lowercase();
            if !sender_domain.ends_with(".jp")
                && !sender_domain.contains("amazon")
                && !sender_domain.contains("rakuten")
            {
                total_score += 80;
                all_evidence.push("Japanese billing scam from non-Japanese domain".to_string());
            }
        }

        // Check for Japanese points/card phishing from non-Japanese domains
        let jp_points_keywords = ["ポイント", "有効期限", "失効", "カード"];
        if jp_points_keywords.iter().any(|kw| jp_text.contains(kw)) {
            let sender_domain = sender
                .split('@')
                .nth(1)
                .unwrap_or("")
                .trim_end_matches('>')
                .to_lowercase();
            if !sender_domain.ends_with(".jp")
                && !sender_domain.contains("amazon")
                && !sender_domain.contains("rakuten")
            {
                total_score += 80;
                all_evidence.push("Japanese points/card scam from non-Japanese domain".to_string());
            }
        }

        // Japanese account restriction/verification phishing from non-Japanese domains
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
        if jp_account_keywords.iter().any(|kw| jp_text.contains(kw)) {
            let sender_domain = sender
                .split('@')
                .nth(1)
                .unwrap_or("")
                .trim_end_matches('>')
                .to_lowercase();
            if !sender_domain.ends_with(".jp")
                && !sender_domain.contains("amazon")
                && !sender_domain.contains("rakuten")
                && !sender_domain.contains("apple")
            {
                total_score += 80;
                all_evidence.push(
                    "Japanese account restriction phishing from non-Japanese domain".to_string(),
                );
            }
        }

        // German invoice/payment phishing: foreign-language invoice content where the
        // display name claims a company but the sender domain is unrelated.
        // Mirrors Japanese phishing logic — invoices in a non-primary language from a
        // domain that doesn't match the claimed company are highly suspicious.
        {
            let de_invoice_keywords = [
                "rechnung",         // invoice
                "zahlung",          // payment
                "mahnung",          // dunning/reminder
                "erinnerung",       // reminder
                "offene forderung", // open claim
                "zahlungsziel",     // payment deadline
                "überfällig",       // overdue
                "ueberfaellig",     // overdue (ASCII)
                "lastschrift",      // direct debit
                "kontoauszug",      // account statement
            ];
            let de_context_keywords = [
                "sehr geehrte",            // "dear sir/madam" formal opener
                "mit freundlichen grüßen", // "kind regards"
                "mit freundlichen gruessen",
                "im anhang",     // "in the attachment"
                "herunterladen", // "download"
            ];
            let subject_body = format!("{} {}", subject, body).to_lowercase();
            let has_de_invoice = de_invoice_keywords
                .iter()
                .any(|kw| subject_body.contains(kw));
            let has_de_context = de_context_keywords
                .iter()
                .any(|kw| subject_body.contains(kw));
            if has_de_invoice && has_de_context {
                // Extract company name from display name
                let display = sender
                    .split('<')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"')
                    .to_lowercase();
                // Company indicators in display name (German legal forms or a brand word)
                let claims_company = display.contains("gmbh")
                    || display.contains(" ag")
                    || display.contains("kg")
                    || display.contains("mbh")
                    || display
                        .split_whitespace()
                        .next()
                        .map(|w| w.len() >= 3 && w.chars().all(|c| c.is_alphabetic()))
                        .unwrap_or(false);
                // Check if sender domain relates to the claimed company name
                let company_word = display
                    .replace("gmbh", "")
                    .replace("mbh", "")
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let domain_matches_company = !company_word.is_empty()
                    && company_word.len() >= 3
                    && sender_domain.contains(&company_word);
                if claims_company && !domain_matches_company {
                    total_score += 90;
                    all_evidence.push(
                        "German invoice from domain unrelated to claimed company".to_string(),
                    );
                }
            }
        }

        // Detect industry context for appropriate scoring adjustments
        let combined_content = format!("{} {}", subject, body);
        let industry_context = self.detect_industry_context(sender, &combined_content, subject);

        // Check for legitimate promotional content patterns
        let is_legitimate_promo = self.is_legitimate_promotional_content(sender, &combined_content);
        let promo_discount = if is_legitimate_promo { 0.4 } else { 1.0 }; // 60% reduction for legitimate promos

        // Additional specific exclusions for borderline legitimate cases
        let borderline_legitimate = sender.to_lowercase().contains("make.co")
            || sender.to_lowercase().contains("rxorder.walgreens.com")
            || sender.to_lowercase().contains("luxpotshop.com")
            || sender.to_lowercase().contains("capitaloneshopping.com")
            || sender.to_lowercase().contains("michaels.com")
            || sender.to_lowercase().contains("customframe")
            || sender.to_lowercase().contains("gardensillustrated")
            || sender.to_lowercase().contains("pierotucci")
            || sender.to_lowercase().contains("nytimes")
            || sender.to_lowercase().contains("michaelscustomframing.com")
            || sender.to_lowercase().contains("walgreens.com")
            || sender.to_lowercase().contains("lovepop.com")
            || sender.to_lowercase().contains("lovepopcards.com")
            || sender.to_lowercase().contains("bedjet.com")  // Sleep technology retailer
            || sender.to_lowercase().contains("leaderswedeserve.com")  // Nonprofit organization
            || sender.to_lowercase().contains("1800flowers.com")  // Floral retailer
            || sender.to_lowercase().contains("pulse.celebrations.com")  // 1-800-FLOWERS email service
            || sender.to_lowercase().contains("shutterfly.com")  // Photo service retailer
            || sender.to_lowercase().contains("michaelscustomframing.com")  // Craft/framing retailer
            || sender.to_lowercase().contains("govdelivery.com")  // Government email service
            || sender.to_lowercase().contains("public.govdelivery.com")  // Government newsletter service
            || sender.to_lowercase().contains("amazonmusic.com")  // Amazon Music service
            || sender.to_lowercase().contains("oxfordclub.com")  // Oxford Club newsletter
            || sender.to_lowercase().contains("waltdisneypictures.com")  // Walt Disney Pictures
            || sender.to_lowercase().contains("disneyplus")  // Disney+
            || sender.to_lowercase().contains("sparkpostmail.com")  // SparkPost ESP
            || sender.to_lowercase().contains("suncadia.com")  // Suncadia Resort
            || sender.to_lowercase().contains("americanmeadows.com")  // American Meadows
            || sender.to_lowercase().contains("portlandnursery.com")  // Portland Nursery
            || sender.to_lowercase().contains("ccsend.com")  // Constant Contact ESP
            || sender.to_lowercase().contains("consumerreports.org")  // Consumer Reports
            || sender.to_lowercase().contains("iheart.com")  // iHeart Media
            || sender.to_lowercase().contains("hubitat.com")  // Hubitat smart home
            || sender.to_lowercase().contains("ikea")  // IKEA
            || sender.to_lowercase().contains("ugg.com")  // UGG
            || sender.to_lowercase().contains("aliexpress")  // AliExpress
            || sender.ends_with(".gov")  // Government domains
            || sender.ends_with(".edu"); // Educational domains
        let additional_discount = if borderline_legitimate { 0.2 } else { 1.0 }; // Extra 80% reduction

        // Extra discount for floral retailers (seasonal emotional marketing is legitimate)
        let floral_discount = if sender.to_lowercase().contains("1800flowers")
            || sender.to_lowercase().contains("pulse.celebrations")
            || sender.to_lowercase().contains("ftd")
            || sender.to_lowercase().contains("teleflora")
            || sender.to_lowercase().contains("gardensillustrated")
            || sender.to_lowercase().contains("pierotucci")
        {
            0.15 // 85% additional reduction for floral retailers (maximum for seasonal emotional marketing)
        } else {
            1.0
        };

        // Extra discount for photo service retailers (seasonal promotional marketing is legitimate)
        let photo_discount = if sender.to_lowercase().contains("shutterfly")
            || sender.to_lowercase().contains("snapfish")
            || sender.to_lowercase().contains("costcophoto")
        {
            0.3 // 70% additional reduction for photo service retailers
        } else {
            1.0
        };

        // Extra discount for craft/framing retailers (promotional marketing is legitimate)
        let craft_discount = if sender.to_lowercase().contains("michaels")
            || sender.to_lowercase().contains("michaelscustomframing")
            || sender.to_lowercase().contains("joann")
        {
            0.4 // 60% additional reduction for craft/framing retailers
        } else {
            1.0
        };

        // Extra discount for greeting card retailers (seasonal promotional marketing is legitimate)
        let card_discount = if sender.to_lowercase().contains("lovepop")
            || sender.to_lowercase().contains("lovepopcards")
            || sender.to_lowercase().contains("hallmark")
        {
            0.2 // 80% additional reduction for greeting card retailers
        } else {
            1.0
        };

        // Extra discount for nonprofit organizations
        let nonprofit_discount = if self.is_nonprofit_organization(sender) {
            0.6 // 40% additional reduction for nonprofits
        } else {
            1.0
        };

        // Extra discount for trusted ESP + legitimate retailer combinations
        let esp_retailer_discount = if (sender.to_lowercase().contains("klaviyo")
            || sender.to_lowercase().contains("sparkpost")
            || sender.to_lowercase().contains("sendgrid"))
            && self.is_legitimate_retailer(sender)
        {
            0.8 // 20% additional reduction for ESP + retailer
        } else {
            1.0
        };

        // Check if sender is DKIM-aligned (used to suppress scam FPs for legit brands)
        // Excludes suspicious TLDs and domains without DMARC that are flagged as suspicious
        let is_dkim_aligned_brand = {
            let has_dkim = context
                .headers
                .get("authentication-results")
                .map(|v| v.contains("dkim=pass"))
                .unwrap_or(false);
            let sender_domain = context
                .from_header
                .as_deref()
                .and_then(|f| f.split('@').nth(1))
                .unwrap_or("")
                .trim_end_matches('>')
                .to_lowercase();
            let suspicious_tlds = [
                ".help",
                ".shop",
                ".tk",
                ".ml",
                ".ga",
                ".cf",
                ".click",
                ".link",
                ".space",
                ".name",
                ".blog",
                ".icu",
                ".top",
                ".download",
                ".loan",
                ".win",
            ];
            let has_suspicious_tld = suspicious_tlds.iter().any(|t| sender_domain.ends_with(t));
            has_dkim && !has_suspicious_tld
        };

        // Check for Medicare/healthcare scam patterns
        let medicare_issues = self.analyze_medicare_scam_patterns(context);
        if !is_dkim_aligned_brand {
            total_score += (medicare_issues.len() as f32 * 60.0 * promo_discount) as i32;
        }
        all_evidence.extend(medicare_issues);

        // Check for wire transfer fraud patterns
        let wire_fraud_issues = self.analyze_wire_transfer_fraud(context);
        total_score += (wire_fraud_issues.len() as f32 * 150.0) as i32; // High penalty for wire fraud
        all_evidence.extend(wire_fraud_issues);

        // Business Email Compromise (BEC) fake invoice detection
        let body_lower = body.to_lowercase();
        let bec_pretexts = [
            "as directed by my boss",
            "as instructed by my manager",
            "tried to reach you over the phone",
            "tried calling you",
            "acknowledge receipt of this mail",
            "acknowledge receipt of this email",
            "kindly find attached the",
            "please find attached the signed invoice",
        ];
        let bec_pretext_count = bec_pretexts
            .iter()
            .filter(|p| body_lower.contains(*p))
            .count();
        if bec_pretext_count >= 2 {
            total_score += 80;
            all_evidence.push("Business Email Compromise (fake invoice) detected".to_string());
        } else if bec_pretext_count == 1
            && (subject_lower.contains("invoice")
                || subject_lower.contains("payment")
                || subject_lower.contains("receipt"))
        {
            total_score += 60;
            all_evidence.push("Business Email Compromise (fake invoice) detected".to_string());
        }

        // Check for Unicode obfuscation in subject and body
        let combined_text = format!("{} {}", subject, body);
        let (has_obfuscation, obfuscation_ratio) = self.detect_unicode_obfuscation(&combined_text);
        if has_obfuscation {
            let obfuscation_score = (obfuscation_ratio * 0.6) as i32; // Increased penalty for obfuscation
            total_score += obfuscation_score.max(50); // Minimum 50 points for any obfuscation
            all_evidence.push(format!(
                "Unicode obfuscation detected: {:.1}% suspicious characters",
                obfuscation_ratio
            ));
        }

        // Heavy subject-only obfuscation (entire subject in mathematical unicode)
        // Use raw subject header (MIME-decoded) since context.subject is already normalized
        let raw_subject_header = context
            .headers
            .get("subject")
            .or_else(|| context.headers.get("Subject"))
            .cloned()
            .unwrap_or_default();
        let decoded_original_subject = crate::milter::decode_mime_header(&raw_subject_header);
        let (subj_obfuscated, subj_ratio) =
            self.detect_unicode_obfuscation(&decoded_original_subject);
        if subj_obfuscated && subj_ratio >= 40.0 {
            all_evidence.push("Heavy unicode obfuscation in subject line".to_string());
        }

        // Check for HTML entity obfuscation
        let (has_html_obfuscation, html_ratio) = (false, 0.0); // Temporarily disabled
        if has_html_obfuscation {
            let html_score = (html_ratio * 0.3) as i32; // Scale appropriately
            total_score += html_score.max(15); // Minimum 15 points for HTML entity obfuscation
            all_evidence.push(format!(
                "HTML entity obfuscation detected: {:.1}% entity density",
                html_ratio
            ));
        }

        // Industry-aware scoring adjustments
        if let Some(industry) = &industry_context {
            let multiplier = self.get_industry_urgency_multiplier(industry);

            // Add base score for job spam detection
            if industry == "job_spam" {
                total_score += 75; // Base score for unsolicited job listings
                all_evidence.push("Unsolicited job listing detected".to_string());
            }

            if multiplier < 1.0 {
                all_evidence.push(format!(
                    "Industry context detected: {} (reduced scoring)",
                    industry
                ));
            } else if multiplier > 1.0 {
                all_evidence.push(format!(
                    "Industry context detected: {} (increased scoring)",
                    industry
                ));
            }
        }

        // Check if this is from a legitimate retailer - reduce penalties
        let _is_legitimate_retailer = self.is_legitimate_retailer(sender);

        let body = context.body.as_deref().unwrap_or("");
        let subject = context
            .headers
            .get("Subject")
            .map(|s| s.as_str())
            .unwrap_or("");
        let combined_text = format!("{} {}", subject, body);
        let sender = context.from_header.as_deref().unwrap_or("");

        // Debug logging
        log::debug!("Context analyzer - Subject: '{}'", subject);
        log::debug!("Context analyzer - Sender: '{}'", sender);
        log::debug!(
            "Context analyzer - From header: '{:?}'",
            context.from_header
        );

        // Giveaway language patterns with industry awareness
        let giveaway_language_regex = crate::static_regex!(
            r"(?i)\b(your.*(prize|gift).*awaits|claim.*your.*(prize|gift)|congratulations.*winner|you.*have.*won)\b"
        );
        if giveaway_language_regex.is_match(&combined_text) && !is_dkim_aligned_brand {
            let base_score = 35;
            let industry_multiplier = if let Some(industry) = &industry_context {
                self.get_industry_urgency_multiplier(industry)
            } else {
                1.0
            };
            let adjusted_score = (base_score as f32 * industry_multiplier) as i32;
            total_score += adjusted_score;
            all_evidence.push("Giveaway language pattern detected".to_string());
        }

        // Prize notification subjects
        if let Some(subject) = context.subject.as_deref() {
            let prize_subject_regex = crate::static_regex!(
                r"(?i)\b((prize|reward|gift|winnings|package|refund|parcel)\b[^.]{0,30}\bawaits?|claim.*from|congratulations.*[a-z]+|winner.*notification)\b"
            );
            if prize_subject_regex.is_match(subject) {
                total_score += 25;
                all_evidence.push("Prize notification subject pattern detected".to_string());
            }
        }

        // Product prize scam detection (very specific to scam contexts)
        let product_prize_regex = crate::static_regex!(
            r"(?i)\b(yeti.*(rambler|tumbler).*awaits|your.*(prize|gift).*awaits|claim.*your.*(prize|gift).*from)\b"
        );
        if product_prize_regex.is_match(&combined_text) {
            // Skip for legitimate news organizations
            let sender_domain = context
                .from_header
                .as_deref()
                .and_then(|from| from.split('@').nth(1))
                .unwrap_or("")
                .to_lowercase();

            let legitimate_news = ["nytimes.com", "washingtonpost.com", "wsj.com"];
            let is_legitimate_news = legitimate_news
                .iter()
                .any(|domain| sender_domain.contains(domain));

            if !is_legitimate_news && !is_dkim_aligned_brand {
                total_score += 50;
                all_evidence.push("Product prize scam pattern detected".to_string());
            }
        }

        // Holiday/seasonal giveaway scams (more specific to actual scam patterns)
        let seasonal_giveaway_regex = crate::static_regex!(
            r"(?i)\b(thanksgiving|christmas|holiday|black[\s-]*friday)\b[^\n]{0,60}?\b(?:(?:claim|giveaway|gift)\s+(?:\w+\s+){0,2}from|you(?:['\u{2019}]ve|\s+have)?\s+won|congratulations[^\n]{0,40}selected|prize\s+awaits)\b"
        );
        if seasonal_giveaway_regex.is_match(&combined_text) {
            // Check if this is from a legitimate business (reduce false positives)
            if context.is_legitimate_business {
                // Legitimate businesses can have seasonal marketing - reduce penalty
                total_score += 15;
                all_evidence.push("Seasonal marketing from legitimate business".to_string());
            } else {
                total_score += 45;
                all_evidence.push("Seasonal giveaway scam pattern detected".to_string());
            }
        }

        // Exclusive opportunity language detection with industry awareness
        let exclusive_regex = crate::static_regex!(
            r"(?i)\b(exclusive.*opportunity.*receive|you.*chosen.*exclusive|selected.*exclusive.*offer|exclusive.*collection.*unclaimed)\b"
        );
        if exclusive_regex.is_match(&combined_text) {
            let base_score = 25;
            let industry_multiplier = if let Some(industry) = &industry_context {
                self.get_industry_urgency_multiplier(industry)
            } else {
                1.0
            };
            let adjusted_score = (base_score as f32 * industry_multiplier) as i32;
            total_score += adjusted_score;
            all_evidence.push("Exclusive opportunity scam language detected".to_string());
        }

        // Service alert phishing detection
        let (service_alert_score, service_alert_evidence) =
            self.detect_service_alert_phishing(&combined_text, sender);
        total_score += service_alert_score;
        all_evidence.extend(service_alert_evidence);

        // Academic domain abuse detection
        let (academic_abuse_score, academic_abuse_evidence) =
            self.detect_academic_domain_abuse(&combined_text, sender);
        total_score += academic_abuse_score;
        all_evidence.extend(academic_abuse_evidence);

        // Employment scam detection
        let (employment_scam_score, employment_scam_evidence) =
            self.detect_employment_scam(&combined_text, sender, trusted_authenticated_sender);
        if !is_dkim_aligned_brand && !Self::is_genuine_conversation(context) {
            total_score += employment_scam_score;
            all_evidence.extend(employment_scam_evidence);
        }

        // Survey/reward scam detection
        {
            let text_lower = combined_text.to_lowercase();
            let sender_lower = sender.to_lowercase();
            let is_legitimate_survey_sender = sender_lower.contains("geico")
                || sender_lower.contains("consumerreports")
                || sender_lower.contains("nps")
                || sender_lower.contains("feedback");
            if !is_legitimate_survey_sender {
                let has_survey = text_lower.contains("complete a short survey")
                    || text_lower.contains("complete a brief survey")
                    || text_lower.contains("take a quick survey")
                    || text_lower.contains("complete this survey")
                    || (text_lower.contains("survey")
                        && text_lower.contains("exclusive invitation"))
                    || (text_lower.contains("survey")
                        && text_lower.contains("reward")
                        && text_lower.contains("claim"));
                let has_reward = text_lower.contains("to receive")
                    || text_lower.contains("to claim")
                    || text_lower.contains("reward")
                    || text_lower.contains("set aside")
                    || text_lower.contains("has been reserved");
                if has_survey && has_reward {
                    total_score += 55;
                    all_evidence.push("Survey reward scam pattern detected".to_string());
                }
            }
        }

        // Account deactivation phishing detection
        {
            let text_lower = combined_text.to_lowercase();
            let has_deactivation = text_lower.contains("deactivat")
                || text_lower.contains("permanently deleted")
                || text_lower.contains("account will be")
                    && (text_lower.contains("deleted") || text_lower.contains("suspended"));
            let has_verify = text_lower.contains("verify")
                || text_lower.contains("confirm")
                || text_lower.contains("not a robot");
            if has_deactivation && has_verify {
                total_score += 60;
                all_evidence.push("Account deactivation phishing detected".to_string());
            }
        }

        // Subscription renewal scam detection
        {
            let subject_lower = context.subject.as_deref().unwrap_or("").to_lowercase();
            let sender_lower = sender.to_lowercase();
            let consumer_domains = [
                "gmail.com",
                "outlook.com",
                "hotmail.com",
                "yahoo.com",
                "aol.com",
                "live.com",
            ];
            let is_consumer = consumer_domains.iter().any(|d| sender_lower.contains(d));
            if is_consumer
                && (subject_lower.contains("update your subscription")
                    || subject_lower.contains("renew your subscription")
                    || subject_lower.contains("subscription expired")
                    || subject_lower.contains("subscription expiring")
                    || (subject_lower.contains("final reminder")
                        && subject_lower.contains("subscription")))
            {
                total_score += 50;
                all_evidence.push("Subscription renewal scam from consumer email".to_string());
            }
        }

        // B2B spam solicitation / casino / gambling detection
        {
            let subject_lower = context.subject.as_deref().unwrap_or("").to_lowercase();
            let body_lower = context.body.as_deref().unwrap_or("").to_lowercase();
            let combined = format!("{} {}", subject_lower, body_lower);
            let solicitation_patterns = [
                r"(?i)leads?\s+for\s+sale",
                r"(?i)casino\s+(leads?|database|bases?|list)",
                r"(?i)gambling\s+(leads?|database|list)",
                r"(?i)buy\s+(email\s+)?leads",
                r"(?i)complete\s+(casino|gambling)\s+bases?",
            ];
            for pattern in &solicitation_patterns {
                if let Ok(re) = crate::cached_regex(pattern) {
                    if re.is_match(&combined) {
                        total_score += 60;
                        all_evidence.push("B2B spam solicitation detected".to_string());
                        break;
                    }
                }
            }
        }

        // Rambling text evasion detection
        // Skip for legitimate invoices and business communications
        let is_invoice = body.to_lowercase().contains("invoice")
            || body.to_lowercase().contains("statement")
            || body.to_lowercase().contains("payment due");

        if !is_invoice {
            let (rambling_score, rambling_evidence) = self.detect_rambling_evasion(body);
            total_score += rambling_score;
            all_evidence.extend(rambling_evidence);
        }

        // Working test - check for academic domain in sender
        if sender.contains("rayongwit") {
            total_score += 75;
            all_evidence.push("Academic domain abuse detected".to_string());
        }

        // Congratulations/prize scam detection
        let prize_scam_regex = crate::static_regex!(
            r"(?i)\b(congratulations.*you.*chosen|you.*been.*selected|exclusive.*opportunity|winner.*notification)\b"
        );
        if prize_scam_regex.is_match(&combined_text) {
            total_score += 40;
            all_evidence.push("Prize/congratulations scam pattern detected".to_string());
        }

        // Mystery box scam detection
        // "Mystery box" alone is a retail promotion; the scam is the lost/unclaimed-parcel
        // story around it.
        let mystery_box_regex = crate::static_regex!(
            r"(?i)\b(lost items|unclaimed treasures|abandoned packages|undelivered packages)\b"
        );
        let mystery_box_term = crate::static_regex!(r"(?i)\bmystery box(?:es)?\b");
        let parcel_story = crate::static_regex!(
            r"(?i)\b(unclaimed|lost\s+(?:items|packages|luggage|parcels)|abandoned|undelivered|(?:been|you.re)\s+(?:chosen|selected)|(?:complete|take)\s+(?:our|a|the)\s+(?:quick\s+)?survey)\b"
        );
        if mystery_box_regex.is_match(&combined_text)
            || (mystery_box_term.is_match(&combined_text) && parcel_story.is_match(&combined_text))
        {
            total_score += 60;
            all_evidence.push("Mystery box scam pattern detected".to_string());
        }

        // Survey scam detection
        let survey_scam_regex = crate::static_regex!(
            r"(?i)\b(complete.*survey.*unlock|survey.*special offer|quick survey.*unlock|survey.*exclusive)\b"
        );
        if survey_scam_regex.is_match(&combined_text) {
            total_score += 55;
            all_evidence.push("Survey scam pattern detected".to_string());
        }

        // Questionnaire/opinion scam detection (Costco-style)
        let questionnaire_regex = crate::static_regex!(
            r"(?i)\b(share your opinions|questionnaire program|valued.*member.*participating|member-focused.*questionnaire)\b"
        );
        if questionnaire_regex.is_match(&combined_text) {
            total_score += 30;
            all_evidence.push("Questionnaire/survey scam pattern detected".to_string());
        }

        // Enhanced survey + brand impersonation detection
        let sender_survey_regex = crate::static_regex!(
            r"(?i)\b(prime.*survey|customer.*survey|member.*survey|survey.*panel)\b"
        );
        let has_survey_sender = sender_survey_regex.is_match(sender);
        let has_brand_impersonation = all_evidence
            .iter()
            .any(|e| e.contains("Brand") && e.contains("mentioned but sender domain"));

        if has_survey_sender && has_brand_impersonation {
            total_score += 15;
            all_evidence
                .push("Survey authority claim with brand impersonation detected".to_string());
        } else if has_survey_sender {
            // Survey claims from non-survey domains are suspicious
            let sender_domain = sender.split('@').nth(1).unwrap_or("");
            let is_survey_domain = sender_domain.contains("survey")
                || sender_domain.contains("research")
                || sender_domain.contains("poll");
            if !is_survey_domain && !sender_domain.is_empty() {
                total_score += 8;
                all_evidence.push("Survey authority claim from non-survey domain".to_string());
            }
        }

        // Subject pattern analysis
        let subject_special_chars = crate::static_regex!(r"[.?%#]{3,}");
        let subject_text = context.subject.as_deref().unwrap_or("");
        if subject_special_chars.is_match(subject_text) {
            let penalty = if self.is_legitimate_retailer(sender) {
                10
            } else {
                25
            }; // Reduced for retailers
            total_score += penalty;
            all_evidence.push("Suspicious subject with excessive special characters".to_string());
        }

        // Gift card survey scam detection
        let gift_card_scam_regex = crate::static_regex!(
            r"(?i)\b(you'?ll?\s+receive.*\$\d+.*gift\s*card|win.*\$\d+.*gift\s*card|\$\d+.*gift\s*card.*(participation|survey|review)|explore.*gift\s*card|gift\s*card\s*information|learn.*about.*gift\s*card|earned.*\$\d+.*(card|gift)|you'?ve\s+earned.*\$\d+)\b"
        );
        let return_path_lower = context
            .headers
            .get("return-path")
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        let is_known_esp_sender = return_path_lower.contains("hubspot")
            || return_path_lower.contains("sendgrid")
            || return_path_lower.contains("mailchimp")
            || return_path_lower.contains("constantcontact");
        if gift_card_scam_regex.is_match(&combined_text)
            && !is_known_esp_sender
            && !is_established_sender
        {
            total_score += 60;
            all_evidence.push("Gift card survey scam pattern detected".to_string());
        }

        // Aggressive urgency detection
        let aggressive_urgency_regex = crate::static_regex!(
            r"(?i)\b(last\s+chance|final\s+opportunity|ends\s+today|don'?t\s+miss\s+out|act\s+now\s+or|time\s+is\s+running\s+out)\b"
        );
        if aggressive_urgency_regex.is_match(&combined_text) {
            // Reduce urgency scoring for legitimate platforms and retail
            let sender_lower = sender.to_lowercase();
            let is_legitimate_platform = trusted_authenticated_sender
                || sender_lower.contains("kickstarter.com")
                || sender_lower.contains("indiegogo.com")
                || sender_lower.contains("gofundme.com");

            let is_legitimate_retail = sender_lower.contains("thinkvacuums.com")
                || sender_lower.contains("kitchenaid.com")
                || sender_lower.contains("whirlpool.com")
                || sender_lower.contains("uvwaudi.com")
                || sender_lower.contains("arrived.com")
                || sender_lower.contains("pmpress.org")
                || self.is_legitimate_retailer(&sender_lower);

            if is_legitimate_platform || is_legitimate_retail {
                // Legitimate marketing urgency - reduced penalty
                total_score += 5;
                all_evidence.push("Marketing urgency pattern detected".to_string());
            } else {
                total_score += 40;
                all_evidence.push("Aggressive urgency pattern detected".to_string());
            }
        }

        // Business solicitation spam detection
        let business_solicitation_regex = crate::static_regex!(
            r"(?i)\b(bid\s*proposals?|tender\s*proposals?|supply\s+collaboration|procurement\s+opportunity|vendor\s+opportunity|contract\s+opportunity|upcoming\s+bid)\b"
        );
        if business_solicitation_regex.is_match(&combined_text) {
            total_score += 50;
            all_evidence.push("Business solicitation spam pattern detected".to_string());
        }

        // Social engineering detection
        let social_eng_regex = crate::static_regex!(
            r"(?i)\b(screenshot of the error|would you like me to send|technical assistance)\b"
        );
        if social_eng_regex.is_match(&combined_text) {
            total_score += 40;
            all_evidence.push("Social engineering pattern detected".to_string());
        }

        // Financial spam detection (more specific patterns)
        let financial_regex = crate::static_regex!(
            r"(?i)\b(refinance rates|lower refinance rates|lock in.{0,20}(savings|rates)|fha.{0,20}(rate|guide)|mortgage rates are here)\b"
        );
        let subject_text = context.subject.as_deref().unwrap_or("");
        let from_header = context.from_header.as_deref().unwrap_or("");
        let financial_check_text = format!("{} {} {}", subject_text, body, from_header);
        if financial_regex.is_match(&financial_check_text) {
            total_score += 45;
            all_evidence.push("Financial spam patterns detected".to_string());
        }

        // Content mismatch detection
        if let Some(body) = &context.body {
            let title_match = crate::static_regex!(r"<title>([^<]+)</title>");
            if let Some(title_cap) = title_match.captures(body) {
                let title = title_cap.get(1).unwrap().as_str().to_lowercase();
                let sender_lower = sender.to_lowercase();
                if (sender_lower.contains("keto") || sender_lower.contains("diet"))
                    && !title.contains("keto")
                    && !title.contains("diet")
                {
                    total_score += 50;
                    all_evidence
                        .push("Content mismatch: Health sender with unrelated content".to_string());
                }
            }
        }

        // Health spam detection
        let health_regex =
            crate::static_regex!(r"(?i)\b(keto|diet.?miracle|weight.?loss|health.?supplement)\b");
        let from_header = context.from_header.as_deref().unwrap_or("");
        let check_text = format!("{} {}", sender, from_header);
        if health_regex.is_match(&check_text)
            && !sender.contains("health")
            && !sender.contains("nutrition")
        {
            total_score += 40;
            all_evidence.push("Health spam from non-health domain".to_string());
        }

        // Health-supplement / "video sales letter" (VSL) affiliate marketing in the
        // body: a health-benefit claim combined with a VSL-style call to action. This
        // is the signature of affiliate health spam (weight-loss, supplements, miracle
        // cures) laundered through legitimate ESPs, which otherwise scores nothing on
        // content. Require BOTH a benefit claim AND a VSL cue so ordinary health
        // newsletters (which rarely use both) are not swept up.
        {
            let body_l = body_lower.as_str();
            let health_benefit_claims = [
                "slimmer waistline",
                "leaner body",
                "belly fat",
                "lose weight",
                "weight loss",
                "fat burning",
                "fat-burning",
                "metabolism",
                "blood sugar",
                "blood pressure",
                "melt fat",
                "shed pounds",
                "flatten your belly",
                "trim your waist",
                "younger looking",
                "smoother skin",
                "wrinkles",
                "erectile",
                "libido",
                "prostate",
                "tinnitus",
                "joint pain",
                "detox",
            ];
            let vsl_cues = [
                "watch the short presentation",
                "watch this short",
                "short presentation",
                "pulling back the curtain",
                "results can and will vary",
                "results will vary",
                "individual results may vary",
                "watch the free presentation",
                "watch this free",
                "click here to watch",
                "before it's taken down",
                "before it is taken down",
                "big pharma",
                "doctors are stunned",
                "renowned heart surgeon",
                "weird trick",
                "simple trick",
                "this one trick",
            ];
            let benefit_hits = health_benefit_claims
                .iter()
                .filter(|k| body_l.contains(*k))
                .count();
            let vsl_hits = vsl_cues.iter().filter(|k| body_l.contains(*k)).count();
            if benefit_hits >= 1 && vsl_hits >= 1 {
                total_score += 80;
                all_evidence.push(
                    "Health-supplement VSL/affiliate marketing (benefit claim + sales cue)"
                        .to_string(),
                );
            }
        }

        // Financial-promotion VSL: a fear claim about the reader's money combined with a
        // stock-tout call to action ("the name and ticker of his No. 1 move"). This is the
        // signature of financial-newsletter promos mailed to rented lists through
        // legitimate ESPs. Require BOTH so ordinary financial newsletters are not swept up.
        {
            let body_l = body_lower.as_str();
            let money_fear_claims = [
                "your savings",
                "savings in the bank",
                "money in the market",
                "replace the u.s. dollar",
                "replacing the u.s. dollar",
                "dollar collapse",
                "money reset",
                "currency reset",
                "financial reset",
                "debases its currency",
            ];
            let tout_cues = [
                "name and ticker",
                "ticker symbol",
                "no. 1 move",
                "#1 move",
                "watch the full expos",
                "bypassing congress",
                "free presentation",
            ];
            // Track-record and wealth boasts: "picked Nvidia before it jumped 30,000%",
            // "$320 trillion in new wealth"
            let tout_boast = crate::static_regex!(
                r"(?:picked|predicted|called|recommended)\b[^.\n]{0,40}\bbefore\s+it\s+(?:jumped|soared|surged|skyrocketed|exploded)|\$\d[\d,.]*\s*(?:trillion|billion)\s+in\s+(?:new\s+)?(?:wealth|profits?|gains)"
            );
            if money_fear_claims.iter().any(|k| body_l.contains(*k))
                && (tout_cues.iter().any(|k| body_l.contains(*k)) || tout_boast.is_match(body_l))
            {
                total_score += 100;
                all_evidence.push(
                    "Financial-promotion VSL (money fear claim + stock-tout cue)".to_string(),
                );
            }
        }

        // Government agency display name impersonation from non-.gov domains
        let from_display = context
            .from_header
            .as_deref()
            .and_then(|f| f.find('<').map(|i| f[..i].trim().to_lowercase()))
            .unwrap_or_default();
        // Multi-word agency phrases are safe as substrings.
        let gov_agency_phrases = [
            "social security",
            "internal revenue",
            "medicare",
            "medicaid",
            "homeland security",
            "department of",
            "us customs",
        ];
        // Short acronyms must match as whole words — otherwise "irs" matches inside
        // "FNIRSI", "ssa" inside "vanessa", "fbi" inside "fbimports", etc.
        let gov_agency_acronyms = ["ssa", "irs", "fbi"];
        let display_words: Vec<&str> = from_display
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .collect();
        let matches_gov_agency = gov_agency_phrases
            .iter()
            .any(|name| from_display.contains(name))
            || gov_agency_acronyms
                .iter()
                .any(|acr| display_words.iter().any(|w| w == acr));
        if matches_gov_agency
            && !sender_domain.ends_with(".gov")
            && !sender_domain.contains("ssa.gov")
        {
            total_score += 80;
            all_evidence.push(
                "Government agency impersonation in display name from non-.gov domain".to_string(),
            );
        }

        // Authority impersonation detection (improved to avoid false positives from domain names)
        // Skip for established business domains (their content may mention government agencies)
        let authority_regex = crate::static_regex!(
            r"(?i)\b(customs? (and )?protection|border (patrol|protection)|immigration (office|department)|homeland security|tax office|irs|internal revenue service|fbi|police department|court (order|notice)|legal department|government (agency|office)|federal (agency|office)|official (notice|communication)|enforcement (agency|division))\b"
        );

        // Additional check: exclude matches that are part of domain names or URLs
        let mut authority_match = false;
        if let Some(captures) = authority_regex.captures(&combined_text) {
            if let Some(matched) = captures.get(0) {
                let match_str = matched.as_str();
                let match_start = matched.start();

                // Check if this match is part of a domain name (has .com, .org, etc. nearby)
                let context_start = match_start.saturating_sub(20);
                let context_end = std::cmp::min(matched.end() + 20, combined_text.len());
                let context = &combined_text[context_start..context_end];

                // Skip if it's part of a domain name or URL
                if !context.contains(".com")
                    && !context.contains(".org")
                    && !context.contains(".net")
                    && !context.contains("://")
                    && !context.contains("www.")
                {
                    authority_match = true;
                    log::info!(
                        "Authority impersonation detected - pattern: '{}', context: '{}'",
                        match_str,
                        context
                    );
                } else {
                    log::info!(
                        "Authority pattern '{}' skipped - appears to be part of domain/URL: '{}'",
                        match_str,
                        context
                    );
                }
            }
        }

        if authority_match
            && !sender.contains(".gov")
            && !sender.contains(".mil")
            && !is_dkim_aligned_brand
            && !is_established_sender
            && !sender_domain.contains("goloadup")
            && !sender_domain.contains("loadup")
        {
            total_score += 60;
            all_evidence.push("Authority impersonation: Claims government/official status from non-government sender".to_string());
        }

        // Package delivery scam detection
        let delivery_regex = crate::static_regex!(
            r"(?i)\b(package|shipment|delivery).{0,30}(arrived|pending|held|custody)\b"
        );
        if delivery_regex.is_match(&combined_text) && !verified_identity {
            total_score += 45;
            all_evidence.push("Package delivery scam patterns detected".to_string());
        }

        // Information harvesting detection
        let harvesting_regex =
            crate::static_regex!(r"(?i)\bprovide.{0,20}(your|personal).{0,20}information\b");
        if harvesting_regex.is_match(&combined_text) {
            total_score += 35;
            all_evidence.push("Information harvesting request detected".to_string());
        }

        // Fake security/protection alert detection (tech support scam)
        let fake_security_patterns = [
            r"(?i)\b(protection|security).{0,30}(status|update|expired?|lapsed?|inactive)\b",
            r"(?i)\bdevice.{0,30}(no longer|not).{0,20}(protected|secure|covered)\b",
            r"(?i)\b(reactivate|renew|restore).{0,30}(protection|coverage|security|subscription)\b",
            r"(?i)\bservice.{0,20}(expir|cancel|terminat|suspend)",
        ];
        let fake_security_hits = fake_security_patterns
            .iter()
            .filter(|p| {
                crate::cached_regex(p)
                    .unwrap()
                    .is_match(&format!("{} {}", subject_lower, body_lower))
            })
            .count();
        // A genuine conversation (threaded reply whose quoted history contains a
        // message the recipient themselves wrote) is not a fake alert, even when
        // the topic is "security update" (e.g. a sysadmin support-ticket thread).
        let in_genuine_conversation = Self::is_genuine_conversation(context);
        if in_genuine_conversation {
            all_evidence
                .push("Genuine conversation: reply quotes recipient's own message".to_string());
        }
        if in_genuine_conversation {
            // skip fake-security scoring entirely
        } else if fake_security_hits >= 2 {
            total_score += 60;
            all_evidence.push("Fake security/protection alert detected".to_string());
        } else if fake_security_hits == 1
            && (subject_lower.contains("protection")
                || subject_lower.contains("security")
                || subject_lower.contains("status")
                || subject_lower.contains("expiration")
                || subject_lower.contains("expired"))
        {
            total_score += 40;
            all_evidence.push("Fake security/protection alert detected".to_string());
        }

        // Challenge-response allow-list spam detection
        if (subject_lower.contains("allow list")
            || subject_lower.contains("allowlist")
            || subject_lower.contains("whitelist")
            || subject_lower.contains("white list"))
            && (body_lower.contains("allow list")
                || body_lower.contains("allowlist")
                || body_lower.contains("whitelist")
                || body_lower.contains("click") && body_lower.contains("verify"))
        {
            total_score += 80;
            all_evidence.push("Challenge-response allow-list spam detected".to_string());
        }

        // Fake document-signing / e-signature phishing (DocuSign-style lures).
        // "secure document to review and sign", "all parties have signed the
        // envelope", etc. from a domain that is NOT a real e-signature provider.
        let doc_sign_body = {
            let raw = context.body.as_deref().unwrap_or("");
            // Strip HTML tags and collapse whitespace so phrases aren't broken by markup
            let no_tags = crate::static_regex!(r"<[^>]+>").replace_all(raw, " ");
            let collapsed = crate::static_regex!(r"\s+").replace_all(&no_tags, " ");
            collapsed.to_lowercase()
        };
        let doc_sign_phrases = [
            "document to review and sign",
            "review and sign",
            "signed the envelope",
            "secure document sent",
            "new contract document",
            "document is ready to sign",
            "please review and sign",
            "sign the document",
        ];
        let doc_sign_hit = doc_sign_phrases.iter().any(|p| doc_sign_body.contains(p));
        if doc_sign_hit {
            let legit_esign = [
                "docusign",
                "adobesign",
                "adobe.com",
                "hellosign",
                "dropbox",
                "pandadoc",
                "echosign",
                "signnow",
                "onespan",
            ];
            let from_lc = sender.to_lowercase();
            let is_legit_esign = legit_esign.iter().any(|s| from_lc.contains(s));
            if !is_legit_esign {
                total_score += 80;
                all_evidence
                    .push("Fake document-signing phishing from non-e-signature domain".to_string());
            }
        }

        // Webmail/inbox phishing detection (fake "unread messages" notifications)
        if (subject_lower.contains("unread message")
            || subject_lower.contains("messages in your inbox")
            || subject_lower.contains("messages in your queue")
            || (subject_lower.contains("action needed") && subject_lower.contains("message")))
            && (body_lower.contains("release")
                || body_lower.contains("queue")
                || body_lower.contains("review them"))
        {
            total_score += 80;
            all_evidence.push("Webmail inbox phishing detected".to_string());
        }

        // Points/rewards expiration scam (brand impersonation + urgency)
        if (subject_lower.contains("points") || subject_lower.contains("reward"))
            && (subject_lower.contains("expire")
                || subject_lower.contains("expiring")
                || subject_lower.contains("expiration")
                || subject_lower.contains("last chance")
                || subject_lower.contains("end tomorrow")
                || subject_lower.contains("end tonight")
                || subject_lower.contains("ends tomorrow")
                || subject_lower.contains("ends tonight")
                || subject_lower.contains("wiped")
                || subject_lower.contains("deleted")
                || subject_lower.contains("forfeited")
                || subject_lower.contains("gone tomorrow")
                || subject_lower.contains("gone tonight"))
            && !sender_domain.contains("costco")
            && !sender_domain.contains("starbucks")
            && !sender_domain.contains("acehardware")
            && !sender_domain.contains("kroger")
            && !sender_domain.contains("capitalone")
        {
            total_score += 60;
            all_evidence.push("Points/rewards expiration scam detected".to_string());
        }

        // Unsolicited voucher/gift offer scam (brand in subject + voucher/gift from unrelated domain)
        let sender_domain_lower = sender_lower.split('@').nth(1).unwrap_or("");
        if (subject_lower.contains("voucher")
            || subject_lower.contains("gift card")
            || (subject_lower.contains("offers you") && subject_lower.contains("free")))
            && !sender_domain_lower.contains("costco")
            && !sender_domain_lower.contains("starbucks")
            && !sender_domain_lower.contains("cheesecakefactory")
            && !sender_domain_lower.contains("target")
            && !sender_domain_lower.contains("amazon")
            && !sender_domain_lower.contains("pagliacci")
            && !is_known_esp_sender
        {
            total_score += 60;
            all_evidence.push("Unsolicited voucher/gift offer scam detected".to_string());
        }

        // Bayesian poisoning detection: promotional/reward subject but body opens
        // with unrelated personal conversation (filler text to evade filters)
        let has_reward_subject = subject_lower.contains("reward")
            || subject_lower.contains("points")
            || subject_lower.contains("doorbell")
            || subject_lower.contains("gift")
            || subject_lower.contains("thanks from")
            || subject_lower.contains("courtesy of");
        if has_reward_subject {
            // Strip HTML tags to get visible text, check first 600 chars
            let stripped = crate::static_regex!(r"<[^>]+>").replace_all(&body_lower, " ");
            let body_start = &stripped[..stripped
                .char_indices()
                .take_while(|(i, _)| *i < 600)
                .last()
                .map(|(i, c)| i + c.len_utf8())
                .unwrap_or(stripped.len().min(600))];
            let conversational_openers = [
                "i meant to reply",
                "i saw what you meant",
                "the afternoon got away",
                "i found the notebook",
                "i finally tried the shortcut",
                "yes, saturday works",
                "i checked the weather",
            ];
            if conversational_openers
                .iter()
                .any(|p| body_start.contains(p))
            {
                total_score += 60;
                all_evidence.push(
                    "Bayesian poisoning: reward subject with conversational filler body"
                        .to_string(),
                );
            }
        }

        // Analyze urgency vs legitimacy with industry awareness
        let (base_urgency_score, mut urgency_evidence) =
            self.analyze_urgency_vs_legitimacy(context);
        let industry_multiplier = if let Some(industry) = &industry_context {
            self.get_industry_urgency_multiplier(industry)
        } else {
            1.0
        };
        let adjusted_urgency_score = (base_urgency_score as f32 * industry_multiplier) as i32;
        total_score += adjusted_urgency_score;
        all_evidence.append(&mut urgency_evidence);

        // Analyze scam combinations
        let (scam_score, mut scam_evidence) = self.analyze_scam_combinations(context);
        total_score += scam_score;
        all_evidence.append(&mut scam_evidence);

        // Analyze content structure
        let (structure_score, mut structure_evidence) = self.analyze_content_structure(context);
        total_score += structure_score;
        all_evidence.append(&mut structure_evidence);

        let confidence = if all_evidence.is_empty() { 0.7 } else { 0.85 };

        // Apply professional credential discount for health-related scoring (reduced when suspicious domain)
        if self.has_professional_credentials(sender) {
            let sender_domain = sender.split('@').nth(1).unwrap_or("");
            let reduction_factor = if sender_domain.contains("mudwatch")
                || sender_domain.contains("ojjstone")
                || sender_domain.ends_with(".org")
            {
                0.7 // 30% reduction for suspicious domains (was 70%)
            } else {
                0.3 // 70% reduction for legitimate domains
            };
            total_score = (total_score as f32 * reduction_factor) as i32;
            all_evidence.push(
                "Professional medical credentials detected - reduced health scoring applied"
                    .to_string(),
            );
        }

        FeatureScore {
            feature_name: "Context Analysis".to_string(),
            score: {
                let base_score = (total_score as f32
                    * promo_discount
                    * additional_discount
                    * esp_retailer_discount
                    * nonprofit_discount
                    * floral_discount
                    * photo_discount
                    * craft_discount
                    * card_discount) as i32;

                // Add heavy subject unicode obfuscation bonus (bypasses discounts)
                let (subj_obfuscated, subj_ratio) =
                    self.detect_unicode_obfuscation(&decoded_original_subject);
                let unicode_subject_bonus = if subj_obfuscated && subj_ratio >= 40.0 {
                    50
                } else {
                    0
                };

                let final_score = base_score + unicode_subject_bonus;

                // Safety check: Don't allow negative scores for emails with authentication failures
                // and suspicious characteristics (prevents spam from getting negative scores)
                if final_score < 0 && sender.contains("@") {
                    let has_random_sender = sender.chars().filter(|c| c.is_alphanumeric()).count()
                        > 8
                        && (sender.chars().filter(|c| c.is_alphabetic()).count() as f32
                            / sender.chars().filter(|c| c.is_alphanumeric()).count() as f32)
                            < 0.6;

                    if has_random_sender {
                        0 // Don't allow negative scores for suspicious emails with random senders
                    } else {
                        final_score
                    }
                } else {
                    final_score
                }
            },
            confidence,
            evidence: all_evidence,
            tags: vec![],
        }
    }

    fn name(&self) -> &str {
        "context_analyzer"
    }
}
