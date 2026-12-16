use crate::features::{FeatureExtractor, FeatureScore};
use crate::MailContext;

pub struct ProductSpamAnalyzer;

impl ProductSpamAnalyzer {
    pub fn new() -> Self {
        Self
    }
}

impl FeatureExtractor for ProductSpamAnalyzer {
    fn name(&self) -> &str {
        "Product Spam"
    }

    fn extract(&self, context: &MailContext) -> FeatureScore {
        let mut score = 0;
        let mut evidence = Vec::new();

        // Skip product spam detection for known legitimate retailers/publishers
        let sender_domain = context
            .from_header
            .as_deref()
            .and_then(|f| f.split('@').nth(1))
            .unwrap_or("")
            .to_lowercase();
        let sender_display = context.from_header.as_deref().unwrap_or("").to_lowercase();

        // Skip for Trusted ESP with DKIM pass
        let is_trusted_esp = crate::features::esp_validation::is_from_trusted_esp(context);
        let has_dkim = context
            .headers
            .get("authentication-results")
            .map(|v| v.contains("dkim=pass"))
            .unwrap_or(false);
        if is_trusted_esp && has_dkim {
            return FeatureScore {
                feature_name: "Product Spam".to_string(),
                score: 0,
                confidence: 0.0,
                evidence: vec![],
                tags: vec![],
            };
        }

        let legit_senders = [
            "consumerreports",
            "ikea",
            "humblebundle",
            "backerkit",
            "ugg.com",
            "aliexpress",
            "hubitat",
        ];
        if legit_senders
            .iter()
            .any(|s| sender_domain.contains(s) || sender_display.contains(s))
        {
            return FeatureScore {
                feature_name: "Product Spam".to_string(),
                score: 0,
                confidence: 0.0,
                evidence: vec![],
                tags: vec![],
            };
        }

        // Check if from trusted ESP - reduce penalties significantly
        let is_trusted_esp = crate::features::esp_validation::is_from_trusted_esp(context);
        let esp_multiplier = if is_trusted_esp { 0.3 } else { 1.0 }; // 70% reduction for trusted ESPs

        let content = format!(
            "{} {} {}",
            context.subject.as_deref().unwrap_or(""),
            context.body.as_deref().unwrap_or(""),
            context.from_header.as_deref().unwrap_or("")
        )
        .to_lowercase();

        // Heating/cooling product spam (use word boundaries to avoid false positives)
        let heating_products = [
            "heat up",
            "heating",
            "warm up",
            "cozy heat",
            "heat pro",
            "cooling",
            "air conditioner",
            "hvac",
            "thermostat",
        ];

        // Generic product promotion patterns
        let product_patterns = [
            "fastest way to",
            "best way to",
            "secret to",
            "solution for",
            "revolutionary",
            "breakthrough",
            "incredible",
        ];

        // Suspicious promotional domains (expanded to compensate for Domain Reputation bug in milter mode)
        let promo_domains = [
            ".click", ".shop", ".store", ".deals", ".offers", ".skin",  // Pet/health spam
            ".quest", // Vision/health spam
        ];

        let sender_domain = context
            .from_header
            .as_deref()
            .and_then(|from| from.split('@').nth(1))
            .unwrap_or("")
            .to_lowercase();

        // Check for heating product promotion (use word boundaries to avoid false positives)
        for product in &heating_products {
            // Use word boundaries for single words, exact match for phrases
            let matches = if product.contains(' ') {
                content.contains(product)
            } else {
                // Check for word boundaries to avoid substring matches
                content.split_whitespace().any(|word| word == *product)
                    || content
                        .split(&[' ', '.', ',', '!', '?', ';', ':', '\n', '\r'][..])
                        .any(|word| word == *product)
            };

            if matches {
                score += 50;
                evidence.push(format!("Heating/cooling product promotion: '{}'", product));
                break;
            }
        }

        // Check for generic product promotion language
        for pattern in &product_patterns {
            if content.contains(pattern) {
                score += 30;
                evidence.push(format!("Generic product promotion pattern: '{}'", pattern));
                break;
            }
        }

        // Check for promotional domains
        for domain_suffix in &promo_domains {
            if sender_domain.contains(domain_suffix) {
                score += 25;
                evidence.push(format!("Promotional domain suffix: '{}'", domain_suffix));
                break;
            }
        }

        // Telecom/plan spam patterns
        if (content.contains("switch to") || content.contains("upgrade to"))
            && (content.contains("plan") || content.contains("service"))
            && (content.contains("/mo") || content.contains("per month") || content.contains("$"))
        {
            // Exclude legitimate telecom, entertainment, shipping, and ESPs
            let legitimate_telecom = [
                "tmobile",
                "t-mobile",
                "verizon",
                "att",
                "sprint",
                "disney",
                "hulu",
                "netflix",
                "sparkpost",
                "ups",
                "fedex",
                "usps",
            ];
            let is_legitimate_telecom = legitimate_telecom
                .iter()
                .any(|telecom| sender_domain.contains(telecom));

            if !is_legitimate_telecom {
                score += 70;
                evidence.push("Telecom plan spam: pricing and plan switching language".to_string());
            }
        }

        // Minimal content with only links (typical of product spam)
        let text_content = context.body.as_deref().unwrap_or("");
        let link_count = text_content.matches("http").count();
        let word_count = text_content.split_whitespace().count();

        if link_count > 0 && word_count < 20 {
            score += 40;
            evidence.push("Minimal content with promotional links".to_string());
        }

        // Product rewards/offers pattern (exclude legitimate retailers)
        if (content.contains("reward") || content.contains("offer"))
            && (content.contains("take") || content.contains("get") || content.contains("claim"))
        {
            // Exclude legitimate retailers and ESP services
            let legitimate_retailers = [
                "1800flowers",
                "pulse.celebrations",
                "ftd",
                "teleflora",
                "proflowers",
                "shutterfly",
                "disney",
                "d23",
                "waltdisneypictures",
                "walgreens",
                "levis",
                "reolink",
                "nytimes",
                "usps",
                "docusign",
                "saily",
                "thinkvacuums",
                "sparkpost",    // ESP service
                "evergreentlc", // Tree care service
                "tmobile",
                "t-mobile",           // Telecom
                "capitaloneshopping", // Financial services
                // Entertainment industry
                "livenation",
                "ticketmaster",
                "stubhub",
                "eventbrite",
                // Publishing and media
                "gardensillustrated",
                "nytdirect", // Specific NY Times sender
                "medium",    // Medium publishing platform
                // Nurseries and gardening
                "swansonsnursery",
                // Fashion retail
                "musvc3",     // Mail.com ESP for fashion retailers
                "pierotucci", // Pierotucci leather goods
                // STEM education
                "kiwico", // KiwiCo educational kits
                // Financial services
                "empower", // Empower retirement services
                // Additional retail brands
                "pbteen",        // Pottery Barn Teen
                "woot",          // Woot marketplace (Amazon)
                "rejuvenation",  // Rejuvenation retail
                "tokyo-tiger",   // Tokyo Tiger retail
                "backstage",     // Backstage job board
                "evgo",          // EVgo EV charging
                "eyebuydirect",  // Eyewear retailer
                "thegadgetflow", // Tech product newsletter
                "gadgetflow",    // Tech product newsletter
                "pmpress",       // PM Press publisher
                "uvwaudi",       // UVW Audi dealership
                "arrived",       // Arrived investment platform
            ];
            let is_legitimate_retailer = legitimate_retailers
                .iter()
                .any(|retailer| sender_domain.contains(retailer));

            // Medical appointment / telehealth context: "Dr. X has offered to see you",
            // "appointment", "consultation" trips the offer/get heuristic but is not a
            // product reward/offer promotion. Require multiple medical markers so a
            // "free medical device" product scam does not slip through on one word.
            let medical_markers = [
                "appointment",
                "consultation",
                "prescription",
                "telehealth",
                "telemedicine",
                "urgent care",
                "your doctor",
                "see a doctor",
                "medical service",
            ];
            let medical_marker_hits = medical_markers
                .iter()
                .filter(|m| content.contains(*m))
                .count();
            let is_medical_appointment = medical_marker_hits >= 2;

            let is_verified = crate::features::is_authenticated_established_sender(context);
            if !is_legitimate_retailer && !is_medical_appointment && !is_verified {
                score += 35;
                evidence.push("Product reward/offer promotion".to_string());
            }
        }

        let confidence = if score > 0 { 0.85 } else { 0.1 };

        // Apply ESP multiplier to reduce false positives for trusted ESPs
        let final_score = (score as f32 * esp_multiplier) as i32;

        FeatureScore {
            feature_name: "Product Spam".to_string(),
            score: final_score,
            confidence,
            evidence,
            tags: vec![],
        }
    }
}

impl Default for ProductSpamAnalyzer {
    fn default() -> Self {
        Self
    }
}
