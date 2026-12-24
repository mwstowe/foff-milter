use super::{FeatureExtractor, FeatureScore};
use crate::domain_utils::DomainUtils;
use crate::url_resolver::UrlResolver;
use crate::MailContext;
use regex::Regex;
use std::collections::HashMap;
use url::Url;

#[derive(Debug, Clone)]
pub struct ExtractedLink {
    pub url: String,
    pub display_text: String,
    pub context: LinkContext,
    pub domain: String,
    pub is_suspicious: bool,
}

#[derive(Debug, Clone)]
pub enum LinkContext {
    Body,
    UnsubscribeHeader,
    ListUnsubscribe,
    Signature,
}

pub struct LinkAnalyzer {
    link_regex: Regex,
    action_patterns: HashMap<String, Vec<String>>,
    url_resolver: UrlResolver,
}

impl Default for LinkAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl LinkAnalyzer {
    pub fn new() -> Self {
        let mut action_patterns = HashMap::new();

        // Login/Account actions should go to legitimate domains
        action_patterns.insert(
            "login".to_string(),
            vec![r"(?i)(log\s*in|sign\s*in|access.*account|view.*account)".to_string()],
        );

        // Payment actions should go to legitimate payment domains
        action_patterns.insert(
            "payment".to_string(),
            vec![r"(?i)(pay.*now|update.*payment|billing|invoice|payment.*method)".to_string()],
        );

        // Security actions should go to legitimate security domains
        action_patterns.insert(
            "security".to_string(),
            vec![
                r"(?i)(verify.*account|security.*alert|suspicious.*activity|confirm.*identity)"
                    .to_string(),
            ],
        );

        Self {
            link_regex: Regex::new(
                r#"(?s)<[aA][^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</[aA]>"#,
            )
            .unwrap(),
            action_patterns,
            url_resolver: UrlResolver::default(),
        }
    }

    pub fn from_config(_config: &crate::config_loader::LinkAnalysisConfig) -> Self {
        Self::new()
    }

    pub fn extract_links(&self, context: &MailContext) -> Vec<ExtractedLink> {
        let mut links = Vec::new();

        // Extract from body with HTML entity decoding.
        //
        // Prefer `raw_body` (the raw MIME body with HTML markup intact) over `body`.
        // During rule evaluation the FilterEngine replaces `body` with the plain-text
        // *normalized* body, which has all HTML tags — including `<a href="...">`
        // anchors — stripped out. Running the anchor regex against that stripped text
        // finds zero links, so link-based detections (cross-domain, cloud-storage,
        // OAuth-consent phishing) never fire. `raw_body` still contains the markup.
        let body_source = context.raw_body.as_ref().or(context.body.as_ref());
        if let Some(body) = body_source {
            let decoded_body = self.decode_html_entities(body);

            for cap in self.link_regex.captures_iter(&decoded_body) {
                if let (Some(url), Some(content)) = (cap.get(1), cap.get(2)) {
                    let display_text = self.extract_text_from_html(content.as_str());
                    links.push(self.analyze_link(
                        url.as_str(),
                        &display_text,
                        LinkContext::Body,
                        context,
                    ));
                }
            }
        }

        // Extract from unsubscribe headers
        for (header_name, header_value) in &context.headers {
            if header_name.to_lowercase().contains("unsubscribe") {
                if let Ok(url) = Url::parse(header_value) {
                    links.push(self.analyze_link(
                        url.as_str(),
                        "unsubscribe",
                        LinkContext::UnsubscribeHeader,
                        context,
                    ));
                }
            }
        }

        links
    }

    fn analyze_link(
        &self,
        url: &str,
        display_text: &str,
        context_type: LinkContext,
        context: &MailContext,
    ) -> ExtractedLink {
        let mut final_url = url.to_string();
        let mut domain = self.extract_domain(url);

        // Hybrid shortener resolution
        if self.url_resolver.is_shortener(url) {
            log::debug!("Detected shortened URL: {}", url);

            // Try sync cache lookup first
            if let Some(resolved) = self.url_resolver.try_resolve_sync(url) {
                final_url = resolved;
                domain = self.extract_domain(&final_url);
                log::debug!("Resolved from cache: {} -> {}", url, final_url);
            } else {
                // Spawn background resolution for future requests
                self.url_resolver.resolve_background(url.to_string());
                log::debug!("Queued background resolution for: {}", url);
            }
        }

        let is_suspicious = self.is_link_suspicious(&final_url, display_text, &domain, context);

        ExtractedLink {
            url: final_url,
            display_text: display_text.to_string(),
            context: context_type,
            domain,
            is_suspicious,
        }
    }

    fn decode_html_entities(&self, text: &str) -> String {
        // First decode quoted-printable encoding properly
        let decoded =
            match quoted_printable::decode(text.as_bytes(), quoted_printable::ParseMode::Robust) {
                Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
                Err(_) => text.to_string(), // Fallback to original if decoding fails
            };

        // Then handle HTML entities
        let entities = [
            ("&#108;", "l"),
            ("&#97;", "a"),
            ("&#115;", "s"),
            ("&#101;", "e"),
            ("&#114;", "r"),
            ("&#102;", "f"),
            ("&#122;", "z"),
            ("&#118;", "v"),
            ("&#112;", "p"),
            ("&#46;", "."),
            ("&#111;", "o"),
            ("&#103;", "g"),
            ("&lt;", "<"),
            ("&gt;", ">"),
            ("&amp;", "&"),
            ("&quot;", "\""),
        ];

        let mut result = decoded;
        for (entity, replacement) in &entities {
            result = result.replace(entity, replacement);
        }
        result
    }

    fn extract_domain(&self, url: &str) -> String {
        if let Ok(parsed) = Url::parse(url) {
            if let Some(domain) = parsed.domain() {
                return domain.to_string();
            }
        }
        "unknown".to_string()
    }

    /// Detect OAuth consent / token phishing among extracted links.
    ///
    /// Returns evidence text when a link points at a known OAuth authorization
    /// endpoint but carries a redirect target (`redirect_uri` / `uri`) whose
    /// registrable domain does not match the OAuth provider's domain. This is the
    /// "illicit consent grant" pattern: the visible link is a legitimate provider
    /// (e.g. login.microsoftonline.com) so it passes brand/domain checks, while the
    /// token is redirected to an attacker-controlled domain.
    fn detect_oauth_consent_phishing(&self, links: &[ExtractedLink]) -> Option<String> {
        // Known OAuth authorization hosts and the registrable domain we expect their
        // redirect targets to normally belong to.
        const OAUTH_PROVIDERS: [(&str, &str); 6] = [
            ("login.microsoftonline.com", "microsoft"),
            ("login.live.com", "microsoft"),
            ("accounts.google.com", "google"),
            ("login.salesforce.com", "salesforce"),
            ("github.com/login/oauth", "github"),
            ("slack.com/oauth", "slack"),
        ];

        for link in links {
            let url_lc = link.url.to_lowercase();
            let host_lc = link.domain.to_lowercase();

            // Must look like an OAuth authorize/consent request.
            let is_authorize = url_lc.contains("oauth2")
                || url_lc.contains("/oauth/")
                || url_lc.contains("authorize")
                || url_lc.contains("v2.0/authorize");
            if !is_authorize {
                continue;
            }
            let provider = OAUTH_PROVIDERS
                .iter()
                .find(|(host, _)| host_lc.contains(*host) || url_lc.contains(*host));
            let provider = match provider {
                Some(p) => p,
                None => continue,
            };

            let has_client_id = url_lc.contains("client_id=");
            let silent_consent = url_lc.contains("prompt=none");

            // Extract the redirect target (redirect_uri= or uri=) and compare its host
            // against the provider domain.
            if let Some(redirect_host) = self.extract_oauth_redirect_host(&link.url) {
                let redirect_lc = redirect_host.to_lowercase();
                let matches_provider = redirect_lc.contains(provider.1)
                    // Common first-party redirect hosts for these providers.
                    || redirect_lc.contains("microsoftonline.com")
                    || redirect_lc.contains("office.com")
                    || redirect_lc.contains("live.com")
                    || redirect_lc.contains("googleapis.com")
                    || redirect_lc.contains("google.com");

                if !matches_provider && has_client_id {
                    return Some(format!(
                        "OAuth consent phishing: {} authorize URL redirects to unrelated host '{}'{}",
                        provider.0,
                        redirect_host,
                        if silent_consent {
                            " (silent prompt=none)"
                        } else {
                            ""
                        }
                    ));
                }
            } else if has_client_id && silent_consent {
                // No explicit redirect host parsed, but a silent consent grant with a
                // client_id delivered via email is itself highly abnormal.
                return Some(format!(
                    "OAuth consent phishing: silent {} consent grant (prompt=none) delivered via email",
                    provider.0
                ));
            }
        }

        None
    }

    /// Pull the host out of an OAuth redirect target parameter (`redirect_uri=` or
    /// `uri=`) within a URL's query string. Handles URL-encoded values.
    fn extract_oauth_redirect_host(&self, url: &str) -> Option<String> {
        let query = url.split_once('?').map(|(_, q)| q).unwrap_or(url);
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=')?;
            let key_lc = key.to_lowercase();
            if key_lc == "redirect_uri" || key_lc == "uri" || key_lc == "redirecturl" {
                // Minimal percent-decoding for the characters that matter for host parsing.
                let decoded = value
                    .replace("%3A", ":")
                    .replace("%2F", "/")
                    .replace("%3a", ":")
                    .replace("%2f", "/");
                // The value may be a bare host or a full URL.
                if let Ok(parsed) = Url::parse(&decoded) {
                    if let Some(host) = parsed.host_str() {
                        return Some(host.to_string());
                    }
                }
                // Fallback: strip scheme and take up to the first slash.
                let no_scheme = decoded
                    .trim_start_matches("https://")
                    .trim_start_matches("http://");
                let host = no_scheme.split(['/', '?', '#']).next().unwrap_or(no_scheme);
                if !host.is_empty() {
                    return Some(host.to_string());
                }
            }
        }
        None
    }

    fn extract_text_from_html(&self, html: &str) -> String {
        // Remove HTML tags and extract clean text
        let tag_regex = crate::static_regex!(r"<[^>]*>");
        let clean_text = tag_regex.replace_all(html, " ");

        // Clean up whitespace
        let whitespace_regex = crate::static_regex!(r"\s+");
        let normalized = whitespace_regex.replace_all(&clean_text, " ");

        normalized.trim().to_string()
    }

    fn is_link_suspicious(
        &self,
        url: &str,
        display_text: &str,
        link_domain: &str,
        context: &MailContext,
    ) -> bool {
        // Early return for legitimate automotive/dealership domains
        let legitimate_automotive_domains = [
            "click.drivecentric.com",
            "drivecentric.com",
            "dealertrack.com",
            "dealersocket.com",
            "vinsolutions.com",
            "daburns.com", // D.A. Burns service provider
        ];

        for legitimate in &legitimate_automotive_domains {
            if link_domain.contains(legitimate) {
                return false;
            }
        }

        // Check if sender is from legitimate marketplace
        let sender = context.from_header.as_deref().unwrap_or("");
        if self.is_legitimate_marketplace(sender) {
            // For marketplaces, be very lenient - only flag obvious malicious patterns
            return self.is_suspicious_shortener(link_domain, display_text);
        }

        // Continue with normal suspicious link detection for non-marketplaces
        let _sender_domain = self.extract_sender_domain(context);

        // Early return for legitimate payment processors
        let payment_processors = [
            "pestconnect.com",
            "stripe.com",
            "paypal.com",
            "square.com",
            "quickbooks.com",
            "invoicecloud.com",
            "billpay.com",
            "autopay.com",
            "paymi.com",
            "netsuite.com",
        ];

        for processor in &payment_processors {
            if link_domain.contains(processor) || link_domain.ends_with(".netsuite.com") {
                return false;
            }
        }

        // ESP infrastructure recognition - check for common ESP domain patterns
        if self.is_esp_infrastructure_link(context, link_domain) {
            return false;
        }

        // Early redirect check - applies to ALL links, not just action patterns
        let sender_domain = self.extract_sender_domain(context);
        if self.is_legitimate_redirect(&sender_domain, link_domain) {
            return false;
        }

        // Check if action matches expected domain
        // If display text suggests account action but domain doesn't match sender
        for (action_type, patterns) in &self.action_patterns {
            for pattern in patterns {
                if let Ok(regex) = crate::cached_regex(pattern) {
                    if regex.is_match(display_text) {
                        return self.check_domain_alignment(
                            &sender_domain,
                            link_domain,
                            action_type,
                        );
                    }
                }
            }
        }

        // Check for URL shorteners with suspicious context
        self.is_suspicious_shortener(link_domain, display_text)
            || self.has_suspicious_parameters(url)
            || self.domain_mismatch_suspicious(&sender_domain, link_domain, display_text)
            || self.is_suspicious_redirect_domain(link_domain)
    }

    fn extract_sender_domain(&self, context: &MailContext) -> String {
        if let Some(from) = crate::features::get_header_case_insensitive(&context.headers, "From") {
            if let Some(at_pos) = from.rfind('@') {
                let domain_part = &from[at_pos + 1..];
                if let Some(end) = domain_part.find('>') {
                    return domain_part[..end].to_string();
                }
                return domain_part.to_string();
            }
        }
        "unknown".to_string()
    }

    fn check_domain_alignment(
        &self,
        sender_domain: &str,
        link_domain: &str,
        _action_type: &str,
    ) -> bool {
        // For all actions, check if domains align or are known legitimate redirects
        !sender_domain.contains(link_domain)
            && !link_domain.contains(sender_domain)
            && !self.is_legitimate_redirect(sender_domain, link_domain)
    }

    fn is_legitimate_redirect(&self, sender_domain: &str, link_domain: &str) -> bool {
        // Known legitimate redirect patterns
        let legitimate_redirects = [
            ("amazon.com", "smile.amazon.com"),
            ("paypal.com", "paypal.me"),
            ("microsoft.com", "aka.ms"),
            ("google.com", "goo.gl"),
            ("humblebundle.com", "e.mailer.humblebundle.com"),
            ("onestopplus.com", "fullbeauty.com"),
        ];

        for (sender, redirect) in &legitimate_redirects {
            if sender_domain.contains(sender) && link_domain.contains(redirect) {
                return true;
            }
        }

        // Improved subdomain recognition - check if both domains share the same root domain
        if let (Some(sender_root), Some(link_root)) = (
            self.extract_root_domain(sender_domain),
            self.extract_root_domain(link_domain),
        ) {
            if sender_root == link_root {
                return true; // Same root domain, different subdomains is legitimate
            }
        }

        // Legitimate payment processors - don't flag as suspicious redirects
        let payment_processors = [
            "pestconnect.com",
            "stripe.com",
            "paypal.com",
            "square.com",
            "quickbooks.com",
            "invoicecloud.com",
            "billpay.com",
            "autopay.com",
            "paymi.com",
            "epay.com",
            "ngpvan.com",      // Political fundraising
            "everyaction.com", // Political fundraising
            "actblue.com",     // Political fundraising
            "syf.com",         // Synchrony Financial
            "synchrony.com",   // Synchrony Financial
        ];

        for processor in &payment_processors {
            if link_domain.contains(processor) {
                return true;
            }
        }

        false
    }

    fn extract_root_domain(&self, domain: &str) -> Option<String> {
        let parts: Vec<&str> = domain.split('.').collect();
        if parts.len() >= 2 {
            // Return the last two parts (domain.tld)
            Some(format!(
                "{}.{}",
                parts[parts.len() - 2],
                parts[parts.len() - 1]
            ))
        } else {
            None
        }
    }

    fn is_esp_infrastructure_link(&self, context: &MailContext, link_domain: &str) -> bool {
        let sender = context.from_header.as_deref().unwrap_or("");

        // Check for specific legitimate business infrastructure patterns
        let business_infrastructure_patterns = [
            (
                "costco.com",
                vec!["digital.costco.com", "data.digital.costco.com"],
            ),
            ("walmart.com", vec!["walmart.com", "email.walmart.com"]),
            ("target.com", vec!["target.com", "email.target.com"]),
            ("amazon.com", vec!["amazon.com", "email.amazon.com"]),
            ("luxpotshop.com", vec!["alpineiq.com", "lab.alpineiq.com"]),
            (
                "searshomeservices.com",
                vec!["shopyourway.com", "searshomeadvantage.shopyourway.com"],
            ),
            ("kickstarter.com", vec!["kickstarter.com", "kck.st"]),
        ];

        for (business_domain, link_patterns) in &business_infrastructure_patterns {
            if sender.contains(business_domain) {
                for pattern in link_patterns {
                    if link_domain.contains(pattern) {
                        return true;
                    }
                }
            }
        }

        // Use the same ESP relationship logic as cross-domain detection
        let sender_domains = self.get_sender_domains(context);
        for sender_domain in &sender_domains {
            if self.is_domain_related(sender_domain, link_domain) {
                return true;
            }
        }

        // Check if sender is from legitimate ESP and link domain matches brand
        if self.is_legitimate_esp(sender) {
            if let Some(brand) = self.extract_brand_from_sender(sender) {
                if link_domain.contains(&brand) {
                    return true;
                }
            }
        }

        false
    }

    fn is_suspicious_shortener(&self, domain: &str, display_text: &str) -> bool {
        // Use consolidated shortener list from UrlResolver
        let has_shortener = crate::url_resolver::UrlResolver::get_shorteners()
            .iter()
            .any(|s| domain.contains(s));

        // Shorteners are suspicious if used for account/security actions
        has_shortener
            && (display_text.to_lowercase().contains("account")
                || display_text.to_lowercase().contains("security")
                || display_text.to_lowercase().contains("verify"))
    }

    fn has_suspicious_parameters(&self, url: &str) -> bool {
        if let Ok(parsed) = Url::parse(url) {
            if let Some(query) = parsed.query() {
                // Check if this is from a legitimate domain that uses redirects
                if let Some(host) = parsed.host_str() {
                    let legitimate_redirect_domains = [
                        "oculus.com",
                        "meta.com",
                        "facebook.com",
                        "instagram.com",
                        "amazon.com",
                        "google.com",
                        "microsoft.com",
                        "apple.com",
                        "paypal.com",
                        "ebay.com",
                        "shopify.com",
                        "mailchimp.com",
                        "constantcontact.com",
                        "rs6.net",
                        "sendgrid.net",
                        "consumerreports.org",
                    ];

                    for domain in &legitimate_redirect_domains {
                        if host.ends_with(domain) {
                            // Allow redirect parameters from legitimate domains
                            return query.len() > 500; // Only flag extremely long query strings
                        }
                    }
                }

                // Look for suspicious tracking or redirect parameters from unknown domains
                return query.contains("redirect=") || query.contains("goto=") || query.len() > 200;
                // Extremely long query strings
            }
        }
        false
    }

    fn domain_mismatch_suspicious(
        &self,
        sender_domain: &str,
        link_domain: &str,
        display_text: &str,
    ) -> bool {
        // Don't flag legitimate payment processors as suspicious
        let payment_processors = [
            "pestconnect.com",
            "stripe.com",
            "paypal.com",
            "square.com",
            "quickbooks.com",
            "invoicecloud.com",
            "billpay.com",
            "autopay.com",
            "paymi.com",
            "epay.com",
            "netsuite.com",
            "extforms.netsuite.com",
        ];

        for processor in &payment_processors {
            if link_domain.contains(processor) || link_domain.ends_with(".netsuite.com") {
                return false;
            }
        }

        // Check for legitimate business subdomains
        if self.is_legitimate_subdomain_relationship(sender_domain, link_domain) {
            return false;
        }

        // If display text mentions a brand but link goes elsewhere
        let brand_mentions = [
            "paypal",
            "amazon",
            "microsoft",
            "google",
            "apple",
            "facebook",
        ];

        for brand in &brand_mentions {
            if display_text.to_lowercase().contains(brand)
                && !link_domain.contains(brand)
                && !sender_domain.contains(brand)
            {
                // Check for legitimate business partnerships
                if *brand == "apple" && display_text.to_lowercase().contains("apple pay") {
                    // Apple Pay integrations are legitimate for financial institutions
                    let financial_institutions = [
                        "discover.com",
                        "chase.com",
                        "citi.com",
                        "wellsfargo.com",
                        "bankofamerica.com",
                        "capitalone.com",
                        "amex.com",
                    ];

                    for institution in &financial_institutions {
                        if link_domain.contains(institution) || sender_domain.contains(institution)
                        {
                            return false; // Not suspicious - legitimate Apple Pay integration
                        }
                    }
                }

                return true;
            }
        }
        false
    }

    fn is_medical_institution(&self, sender: &str) -> bool {
        let medical_institutions = [
            "labcorp.com",
            "quest.com",
            "mayo.org",
            "cleveland.org",
            "kaiser.org",
            "johnshopkins.org",
            "mountsinai.org",
            "cedars-sinai.org",
        ];

        medical_institutions
            .iter()
            .any(|institution| sender.to_lowercase().contains(institution))
    }

    /// Check if link domain is a legitimate subdomain of sender domain or vice versa
    fn is_legitimate_subdomain_relationship(&self, sender_domain: &str, link_domain: &str) -> bool {
        // Extract root domains for comparison
        let sender_root = self.extract_root_domain(sender_domain).unwrap_or_default();
        let link_root = self.extract_root_domain(link_domain).unwrap_or_default();

        // If root domains match, this is a legitimate subdomain relationship
        if !sender_root.is_empty() && !link_root.is_empty() && sender_root == link_root {
            return true;
        }

        // Check for known legitimate business domain patterns within complex ESP structures
        let legitimate_business_domains = [
            "costco.com",
            "walmart.com",
            "target.com",
            "amazon.com",
            "microsoft.com",
            "google.com",
            "apple.com",
            "adobe.com",
            "salesforce.com",
            "shopify.com",
            "stripe.com",
            "paypal.com",
            "square.com",
            "mailchimp.com",
            "sendgrid.net",
            "constantcontact.com",
        ];

        // Check if both domains contain the same legitimate business domain
        // This handles cases like digital.costco.com.cname.cjm.adobe.com vs data.digital.costco.com
        for business_domain in &legitimate_business_domains {
            if sender_domain.contains(business_domain) && link_domain.contains(business_domain) {
                return true;
            }
        }

        false
    }

    fn is_legitimate_retailer(&self, sender: &str) -> bool {
        let major_retailers = [
            "levi.com",
            "gap.com",
            "nike.com",
            "adidas.com",
            "oldnavy.com",
            "banana-republic.com",
            "macys.com",
            "nordstrom.com",
            "target.com",
            "walmart.com",
            "humblebundle.com",
            "ladyyum.com",
            "onestopplus.com",
        ];

        major_retailers
            .iter()
            .any(|retailer| sender.to_lowercase().contains(retailer))
    }

    fn is_legitimate_marketplace(&self, sender: &str) -> bool {
        let marketplace_domains = [
            "poshmark.com",
            "ebay.com",
            "etsy.com",
            "mercari.com",
            "amazon.com",
            "walmart.com",
        ];
        marketplace_domains
            .iter()
            .any(|&domain| sender.contains(domain))
    }

    fn is_legitimate_esp(&self, sender: &str) -> bool {
        if let Some(domain) = DomainUtils::extract_domain(sender) {
            let esp_domains = vec![
                "sendgrid.net".to_string(),
                "mailgun.com".to_string(),
                "mailchimp.com".to_string(),
                "constantcontact.com".to_string(),
                "rs6.net".to_string(),
                "sparkpost.com".to_string(),
                "mandrill.com".to_string(),
                "amazonses.com".to_string(),
                "fidelity.com".to_string(),
                "mail.fidelity.com".to_string(),
                "click.fidelityinvestments.com".to_string(),
                "jotform.com".to_string(),
                "netsuite.com".to_string(),
                "docusign.net".to_string(),
                "postmarkapp.com".to_string(),
                "mailjet.com".to_string(),
                "sendinblue.com".to_string(),
                "campaignmonitor.com".to_string(),
                "aweber.com".to_string(),
                "list-manage.com".to_string(),
                "campaign-archive.com".to_string(),
                "cjm.adobe.com".to_string(),       // Adobe Campaign
                "cname.cjm.adobe.com".to_string(), // Adobe Campaign CNAME
                "klaviyomail.com".to_string(),     // Klaviyo ESP
                "klaviyodns.com".to_string(),      // Klaviyo DNS/tracking
                "salesmanago.com".to_string(),     // SALESmanago marketing automation
            ];

            DomainUtils::matches_domain_list(&domain, &esp_domains)
        } else {
            false
        }
    }

    fn extract_brand_from_sender(&self, sender: &str) -> Option<String> {
        // Extract brand name from sender address like "partsexpress@u161779.wl030.sendgrid.net"
        if let Some(at_pos) = sender.find('@') {
            let local_part = &sender[..at_pos];
            // Remove common prefixes
            let clean_brand = local_part
                .trim_start_matches("no-reply")
                .trim_start_matches("noreply")
                .trim_start_matches("info")
                .trim_start_matches("news")
                .trim_start_matches("updates");

            if !clean_brand.is_empty() && clean_brand.len() > 3 {
                Some(clean_brand.to_lowercase())
            } else {
                None
            }
        } else {
            None
        }
    }

    fn is_suspicious_redirect_domain(&self, domain: &str) -> bool {
        // Check for legitimate automotive/dealership domains first
        let legitimate_automotive_domains = [
            "click.drivecentric.com",
            "drivecentric.com",
            "dealertrack.com",
            "dealersocket.com",
            "vinsolutions.com",
        ];

        for legitimate in &legitimate_automotive_domains {
            if domain.contains(legitimate) {
                return false;
            }
        }

        let suspicious_redirect_domains = [
            "email.mx02.email-max.com",
            "click.email-max.com",
            "track.email-max.com",
            "redirect.email-max.com",
            "go.email-max.com",
            "link.email-max.com",
            "clicks.aweber.com",
            "clicks.convertkit.com",
            // Malicious redirect domains
            "giabend.net",
            "dezf.giabend.net",
        ];

        // Check explicit suspicious domains first
        if suspicious_redirect_domains
            .iter()
            .any(|&suspicious| domain.contains(suspicious))
        {
            return true;
        }

        // Pattern-based detection for suspicious redirect domains
        let domain_lower = domain.to_lowercase();

        // Skip pattern detection for known legitimate ESPs
        let legitimate_esp_domains = [
            "rs6.net",
            "constantcontact.com",
            "mailchimp.com",
            "sendgrid.net",
            "musvc3.net",
            "msgfocus.com",
            "software-newsletter.musvc3.net",
            "sng.link",             // Uber's link shortener
            "rides.sng.link",       // Uber rides
            "awstrack.me",          // AWS SES click tracking
            "searshomeservices.io", // Sears Home Services tracking
            "hubspotlinks.com",     // HubSpot click tracking
            "hubspotemail.net",     // HubSpot email delivery
            "klclick.com",          // Klaviyo click tracking
            "klaviyomail.com",      // Klaviyo email delivery
        ];
        if legitimate_esp_domains
            .iter()
            .any(|&esp| domain_lower.contains(esp))
        {
            return false;
        }

        // Random subdomain + suspicious TLD patterns
        if domain_lower.contains(".net")
            || domain_lower.contains(".click")
            || domain_lower.contains(".link")
        {
            // Check for random-looking subdomains (4+ random chars)
            if let Some(subdomain) = domain_lower.split('.').next() {
                if subdomain.len() >= 4 && subdomain.chars().all(|c| c.is_ascii_alphanumeric()) {
                    // Check if it looks random (mix of letters and numbers, or all lowercase letters > 6 chars)
                    let has_numbers = subdomain.chars().any(|c| c.is_ascii_digit());
                    let has_letters = subdomain.chars().any(|c| c.is_ascii_alphabetic());
                    if (has_numbers && has_letters)
                        || (subdomain.len() > 6
                            && subdomain.chars().all(|c| c.is_ascii_lowercase()))
                    {
                        return true;
                    }
                }
            }
        }

        false
    }

    /// Extract domain from sender email address
    fn extract_domain_from_sender(&self, sender: &str) -> Option<String> {
        // Extract email from "Name <email@domain.com>" format
        let email = if let Some(start) = sender.rfind('<') {
            if let Some(end) = sender.rfind('>') {
                &sender[start + 1..end]
            } else {
                sender
            }
        } else {
            sender
        };

        // Extract domain from email
        email.split('@').nth(1).map(|s| s.to_lowercase())
    }

    /// True if the domain ends in an abuse-prone / throwaway TLD. A cross-domain
    /// CTA link to such a domain is treated as "spam-like" so it both scores and
    /// blocks the Perfect Authentication trust bonus (an aligned DKIM on a
    /// throwaway sender domain must not launder a link to e.g. `*.live`).
    fn is_risky_tld(domain: &str) -> bool {
        const RISKY_TLDS: &[&str] = &[
            ".live", ".shop", ".click", ".link", ".space", ".tk", ".ml", ".ga", ".cf", ".gq",
            ".top", ".xyz", ".rest", ".cfd", ".sbs", ".icu", ".monster", ".quest", ".fit",
            ".beauty", ".boats",
        ];
        let d = domain.trim_end_matches('.').to_lowercase();
        RISKY_TLDS.iter().any(|t| d.ends_with(t))
    }

    /// Get sender domain considering both From and Return-Path headers
    fn get_sender_domains(&self, context: &MailContext) -> Vec<String> {
        let mut domains = Vec::new();

        // From header domain
        if let Some(from) = crate::features::get_header_case_insensitive(&context.headers, "From") {
            if let Some(domain) = self.extract_domain_from_sender(from) {
                domains.push(domain);
            }
        }

        // Return-Path domain (ESP infrastructure)
        if let Some(return_path) =
            crate::features::get_header_case_insensitive(&context.headers, "Return-Path")
        {
            if let Some(domain) = self.extract_domain_from_sender(return_path) {
                domains.push(domain);
            }
        }

        // A verified sender (aligned DKIM, aged domain) may link to its parent company's
        // domain given as its Reply-To (eufyMake mailing as news.eufylife.com, Reply-To anker.com)
        if crate::features::is_authenticated_established_sender(context) {
            if let Some(reply_to) =
                crate::features::get_header_case_insensitive(&context.headers, "Reply-To")
            {
                if let Some(domain) = self.extract_domain_from_sender(reply_to) {
                    domains.push(domain);
                }
            }
        }

        domains
    }

    /// Check if link domain is related to sender domain
    fn is_domain_related(&self, sender_domain: &str, link_domain: &str) -> bool {
        let sender_lower = sender_domain.to_lowercase();
        let link_lower = link_domain.to_lowercase();

        // Exact match
        if sender_lower == link_lower {
            return true;
        }

        // Extract root domains for comparison
        let sender_root = self.extract_root_domain(&sender_lower).unwrap_or_default();
        let link_root = self.extract_root_domain(&link_lower).unwrap_or_default();

        // Root domain match (e.g., docusign.net and docusign.com)
        if !sender_root.is_empty() && !link_root.is_empty() {
            let sender_base = sender_root.split('.').next().unwrap_or("");
            let link_base = link_root.split('.').next().unwrap_or("");
            if sender_base == link_base && !sender_base.is_empty() {
                return true;
            }
        }

        // Check for known legitimate business relationships and ESP patterns
        let legitimate_business_domains = [
            "amazon.com",
            "microsoft.com",
            "google.com",
            "apple.com",
            "adobe.com",
            "salesforce.com",
            "shopify.com",
            "stripe.com",
            "paypal.com",
            "square.com",
            "mailchimp.com",
            "sendgrid.net",
            "constantcontact.com",
            "klaviyo.com",
            "fidelity.com",
            "fidelityinvestments.com",
        ];

        // Check for legitimate business partnerships
        let business_partnerships = [
            ("fidelity", vec!["amazon", "fidelityinvestments"]), // Fidelity can link to Amazon and its own investment domain
            ("amazon", vec!["fidelity", "chase", "amazonmusic"]), // Amazon can link to Amazon Music
            ("amazonmusic", vec!["amazon"]),                     // Amazon Music can link to Amazon
            ("sparkpost", vec!["disney", "disneyplus"]),         // SparkPost ESP for Disney
            ("spmailtechnolo", vec!["kiwico"]),                  // SparkPost ESP for KiwiCo
            ("netsuite", vec!["jotform", "oracle"]), // NetSuite can link to JotForm payment processor
            ("oracleemaildelivery", vec!["jotform", "netsuite"]), // Oracle ESP for NetSuite
            ("facebookmail", vec!["facebook", "meta", "instagram"]), // Facebook ESP for Facebook services
            ("toast-restaurants", vec!["mailjet", "bnc3"]), // Toast restaurant platform using Mailjet ESP
            ("msgfocus", vec!["gardensillustrated"]), // MsgFocus ESP for Gardens Illustrated magazine
            ("mcsv", vec!["swansonsnursery"]),        // MailChimp ESP for Swansons Nursery
            ("musvc", vec!["pierotucci"]),            // Mail.com ESP for Pierotucci leather goods
            ("pierotucci", vec!["musvc", "software-newsletter"]), // Pierotucci can link to Mail.com ESP
            ("gog", vec!["salesmanago"]), // GOG.com uses SALESmanago marketing automation
            ("aliexpress", vec!["alibaba", "alicdn", "aliimg"]), // AliExpress/Alibaba ecosystem
            ("alibaba", vec!["aliexpress", "alicdn", "aliimg"]),
            ("salesmanago", vec!["gog"]), // SALESmanago links back to GOG
        ];

        for (business_domain, partners) in &business_partnerships {
            if sender_lower.contains(business_domain) {
                for partner in partners {
                    if link_lower.contains(partner) {
                        return true;
                    }
                }
            }
        }

        for business_domain in &legitimate_business_domains {
            if sender_lower.contains(business_domain) && link_lower.contains(business_domain) {
                return true;
            }
        }

        // Check for ESP infrastructure patterns (sender uses ESP, links go to ESP)
        let esp_patterns = [
            (
                "constantcontact.com",
                vec!["constantcontact.com", "cc.rs6.net"],
            ),
            ("mailchimp.com", vec!["mailchimp.com", "mcusercontent.com"]),
            ("sendgrid.net", vec!["sendgrid.net", "sendgrid.com"]),
            (
                "klaviyo.com",
                vec!["klaviyo.com", "klaviyomail.com", "klaviyodns.com"],
            ),
            (
                "xfinity.com",
                vec![
                    "adobe-campaign.com",
                    "akamaiedge.net",
                    "comcastdotcom-mid-prod1-all-t.adobe-campaign.com",
                ],
            ),
        ];

        for (esp_sender, esp_domains) in &esp_patterns {
            if sender_lower.contains(esp_sender) {
                for esp_domain in esp_domains {
                    if link_lower.contains(esp_domain) {
                        return true;
                    }
                }
            }
        }

        // Additional check for Adobe Campaign ESP infrastructure
        if sender_lower.contains("xfinity") && link_lower.contains("adobe-campaign.com") {
            return true;
        }

        // General Adobe Campaign ESP pattern (handles complex subdomains)
        if link_lower.ends_with(".adobe-campaign.com") {
            // Check if sender is from a major brand that would use Adobe Campaign
            let adobe_campaign_users = ["xfinity", "comcast", "verizon", "att", "tmobile"];
            for brand in &adobe_campaign_users {
                if sender_lower.contains(brand) {
                    return true;
                }
            }
        }

        // General SendGrid ESP pattern - if link goes to sendgrid.net, it's likely legitimate ESP usage
        if link_lower.contains("sendgrid.net") || link_lower.contains("sendgrid.com") {
            return true;
        }

        false
    }
}

impl FeatureExtractor for LinkAnalyzer {
    fn extract(&self, context: &MailContext) -> FeatureScore {
        let links = self.extract_links(context);
        let suspicious_count = links.iter().filter(|l| l.is_suspicious).count();
        let total_links = links.len();

        let mut score = if total_links == 0 {
            0
        } else {
            (suspicious_count * 50 / total_links.max(1)) as i32
        };

        // Reduce penalties for legitimate retailers, ESPs, and marketplaces
        if let Some(sender) = crate::features::get_header_case_insensitive(&context.headers, "From")
        {
            if self.is_legitimate_retailer(sender) || sender.to_lowercase().contains("humblebundle")
            {
                score = (score as f32 * 0.2) as i32; // 80% reduction for retailers and Humble Bundle
            } else if self.is_legitimate_marketplace(sender) {
                score = (score as f32 * 0.2) as i32; // 80% reduction for legitimate marketplaces
            } else if self.is_legitimate_esp(sender) {
                if let Some(brand) = self.extract_brand_from_sender(sender) {
                    // Check if links align with the brand
                    let brand_aligned = links.iter().any(|link| {
                        link.url.to_lowercase().contains(&brand)
                            || link.display_text.to_lowercase().contains(&brand)
                    });

                    if brand_aligned {
                        score = (score as f32 * 0.3) as i32; // 70% reduction for ESP with brand alignment
                    }
                }
            } else if self.is_medical_institution(sender) {
                score = (score as f32 * 0.2) as i32; // 80% reduction for medical
            }
        }

        // Additional specific check for Humble Bundle to ensure it passes
        if let Some(sender) = crate::features::get_header_case_insensitive(&context.headers, "from")
        {
            // Use lowercase 'from'
            log::debug!(" Checking From header: {}", sender);
            if sender.to_lowercase().contains("humblebundle") {
                log::debug!(
                    "Humble Bundle detected in From header, reducing score from {} to 10",
                    score
                );
                score = score.min(10); // Cap at 10 points for Humble Bundle
            }
        } else {
            log::debug!(" No 'from' header found");
        }

        let mut evidence = Vec::new();

        // Check for unreplaced template variables in body (fake unsubscribe links)
        if let Some(body) = &context.body {
            let template_var_regex = crate::static_regex!(r#"href=3D?"?\{[^}]+\}"?"#);
            if template_var_regex.is_match(body) {
                score += 60;
                evidence
                    .push("Unreplaced template variables in links (fake unsubscribe)".to_string());
            }
        }

        // Check if this is from a trusted ESP - skip cross-domain penalties
        let is_trusted_esp = crate::features::esp_validation::is_from_trusted_esp(context);

        // Check for cross-domain link mismatch (links unrelated to sender domain)
        if !is_trusted_esp {
            if let Some(_sender) =
                crate::features::get_header_case_insensitive(&context.headers, "From")
            {
                let sender_domains = self.get_sender_domains(context);
                if !sender_domains.is_empty() {
                    let unrelated_links: Vec<_> = links
                        .iter()
                        .filter(|link| {
                            // Check if link is related to any of the sender domains
                            !sender_domains
                                .iter()
                                .any(|domain| self.is_domain_related(domain, &link.domain))
                        })
                        .collect();

                    // Check for suspicious cross-domain patterns:
                    // 1. If we have 3+ links and >90% are unrelated (raised from 80%)
                    // 2. If we have 1-2 links but they're to obviously suspicious domains
                    let suspicious_cross_domain = if total_links >= 3 {
                        (unrelated_links.len() as f32 / total_links as f32) > 0.9
                    // Raised threshold
                    } else if total_links > 0 {
                        // For few links, check if they're to obviously suspicious domains
                        unrelated_links.iter().any(|link| {
                        let domain = &link.domain.to_lowercase();
                        // More restrictive suspicious patterns - removed "store" and "shop"
                        domain.contains("very")
                            || domain.contains("best")
                            || domain.ends_with(".tk")
                            || domain.ends_with(".ml")
                            || domain.ends_with(".ga")
                            || Self::is_risky_tld(domain)
                            // Add more specific suspicious patterns
                            || domain.contains("randomstring")
                            || domain.contains("tempmail")
                            || (domain.len() > 20 && domain.chars().filter(|c| c.is_numeric()).count() > 5)
                    })
                    } else {
                        false
                    };

                    if suspicious_cross_domain {
                        // Check if link domains contain spam-like keywords
                        let spammy_link_domain = unrelated_links.iter().any(|link| {
                            let d = link.domain.to_lowercase();
                            let spam_words = [
                                "deals", "stuff", "offer", "promo", "discount", "freebie", "prize",
                                "winner", "bonus", "reward", "cheap", "bargain",
                            ];
                            spam_words.iter().any(|w| d.contains(w)) || Self::is_risky_tld(&d)
                        });
                        // Also flag when ALL links go to a single unrelated domain
                        let single_unrelated_domain = if unrelated_links.len() >= 3 {
                            let first_domain = unrelated_links[0].domain.to_lowercase();
                            let is_esp_tracking = first_domain.contains("list-manage.com")
                                || first_domain.contains("mailchimp.com")
                                || first_domain.contains("sendgrid.net")
                                || first_domain.contains("awstrack.me")
                                || first_domain.contains("cmail20.com")
                                || first_domain.contains("constantcontact.com")
                                || first_domain.contains("klclick.com")
                                || first_domain.contains("klaviyomail.com")
                                || first_domain.contains("hubspotlinks.com");
                            !is_esp_tracking
                                && unrelated_links
                                    .iter()
                                    .all(|l| l.domain.to_lowercase() == first_domain)
                        } else {
                            false
                        };
                        if spammy_link_domain {
                            evidence.push(
                                "Suspicious cross-domain links to spam-like domain".to_string(),
                            );
                            score += 60;
                        } else if single_unrelated_domain {
                            evidence.push(
                                "Suspicious cross-domain links to spam-like domain".to_string(),
                            );
                            score += 40;
                        } else {
                            // Check if links use URL shorteners
                            let shortener_domains = [
                                "rebrand.ly",
                                "bit.ly",
                                "tinyurl.com",
                                "t.co",
                                "goo.gl",
                                "ow.ly",
                                "is.gd",
                                "buff.ly",
                                "shorturl.at",
                                "cutt.ly",
                                "rb.gy",
                                "short.io",
                                "tiny.cc",
                            ];
                            let has_shortener = unrelated_links.iter().any(|link| {
                                let d = link.domain.to_lowercase();
                                shortener_domains
                                    .iter()
                                    .any(|s| d == *s || d.ends_with(&format!(".{}", s)))
                            });
                            if has_shortener {
                                evidence.push(
                                    "Suspicious cross-domain links via URL shortener".to_string(),
                                );
                                score += 30;
                            } else {
                                evidence.push("Suspicious cross-domain links detected".to_string());
                                score += 5;
                            }
                        }
                    }
                }
            }
        }

        for link in &links {
            if link.is_suspicious {
                evidence.push(format!(
                    "Suspicious link: '{}' -> {}",
                    link.display_text, link.domain
                ));
            }
        }

        // Detect links to cloud object storage (commonly abused for phishing landing pages)
        let cloud_storage_domains = [
            "digitaloceanspaces.com",
            "s3.amazonaws.com",
            "storage.googleapis.com",
            "blob.core.windows.net",
            "web.core.windows.net",
            "z13.web.core.windows.net",
            "firebasestorage.googleapis.com",
            "r2.cloudflarestorage.com",
        ];
        let has_cloud_storage_links = links.iter().any(|link| {
            let d = link.domain.to_lowercase();
            cloud_storage_domains.iter().any(|cs| d.contains(cs))
        });
        // Skip cloud storage penalty for established business domains
        // (they legitimately use cloud CDNs for images)
        let sender_domain_for_cloud = self.extract_sender_domain(context);
        let is_established_for_cloud = context
            .domain_registry
            .as_ref()
            .map(|r| r.is_legitimate(&sender_domain_for_cloud))
            .unwrap_or(false);
        if has_cloud_storage_links && !is_established_for_cloud {
            evidence.push("Links to cloud object storage (phishing hosting)".to_string());
            score += 40;
        }

        // Detect OAuth consent / token phishing ("illicit consent grant" / AiTM).
        //
        // Pattern: a link to a legitimate OAuth authorization endpoint (e.g.
        // login.microsoftonline.com/.../oauth2/.../authorize, accounts.google.com/o/oauth2)
        // carrying a client_id and a redirect target (redirect_uri= or uri=) whose host
        // does not belong to the authorization provider. Attackers use real provider
        // authorize URLs so the domain looks trustworthy, but redirect the granted token
        // to an unrelated domain they control. `prompt=none` (silent consent) is a strong
        // additional signal. This is intentionally provider-generic rather than tied to a
        // single sender or brand.
        if let Some(evidence_str) = self.detect_oauth_consent_phishing(&links) {
            evidence.push(evidence_str);
            score += 60;
        }

        let confidence = if total_links > 0 { 0.8 } else { 0.3 };

        FeatureScore {
            feature_name: "Link Analysis".to_string(),
            score,
            confidence,
            evidence,
            tags: vec![],
        }
    }

    fn name(&self) -> &str {
        "link_analyzer"
    }
}
