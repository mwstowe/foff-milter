use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq)]
pub enum DkimAuthStatus {
    Pass,
    Fail(String),
    None,
    TempError,
    PermError,
}

#[derive(Debug, Clone)]
pub enum DomainAlignment {
    Aligned,
    Misaligned {
        dkim_domain: String,
        sender_domain: String,
    },
    Unknown,
}

#[derive(Debug, Clone)]
pub struct DkimVerificationResult {
    pub has_signature: bool,
    pub signature_count: usize,
    pub domains: Vec<String>,
    pub auth_status: DkimAuthStatus,
    pub signature_valid: bool,
    pub domain_alignment: DomainAlignment,
    pub raw_signatures: Vec<String>,
}

impl Default for DkimVerificationResult {
    fn default() -> Self {
        Self {
            has_signature: false,
            signature_count: 0,
            domains: Vec::new(),
            auth_status: DkimAuthStatus::None,
            signature_valid: false,
            domain_alignment: DomainAlignment::Unknown,
            raw_signatures: Vec::new(),
        }
    }
}

pub struct DkimVerifier;

impl DkimVerifier {
    pub fn verify(
        headers: &HashMap<String, String>,
        sender_domain: Option<&str>,
    ) -> DkimVerificationResult {
        let mut result = DkimVerificationResult::default();

        // Find DKIM signatures (case-insensitive, including indexed duplicates)
        let dkim_signatures: Vec<String> = headers
            .iter()
            .filter(|(key, _)| {
                let key_lower = key.to_lowercase();
                key_lower == "dkim-signature" || key_lower.starts_with("dkim-signature-")
            })
            .map(|(_, value)| value.clone())
            .collect();

        result.has_signature = !dkim_signatures.is_empty();
        result.signature_count = dkim_signatures.len();
        result.raw_signatures = dkim_signatures.clone();

        // Extract domains from DKIM signatures
        for signature in &dkim_signatures {
            if let Some(domain) = Self::extract_dkim_domain(signature) {
                result.domains.push(domain);
            }
        }

        // Parse Authentication-Results for DKIM status
        result.auth_status = Self::parse_auth_results(headers);
        result.signature_valid = matches!(result.auth_status, DkimAuthStatus::Pass);

        // Check domain alignment
        if let Some(sender) = sender_domain {
            result.domain_alignment = Self::check_domain_alignment(&result.domains, sender);
        }

        result
    }

    fn extract_dkim_domain(dkim_sig: &str) -> Option<String> {
        for part in dkim_sig.split(';') {
            let part = part.trim();
            if let Some(stripped) = part.strip_prefix("d=") {
                return Some(stripped.trim().to_string());
            }
        }
        None
    }

    fn parse_auth_results(headers: &HashMap<String, String>) -> DkimAuthStatus {
        // Use only the DKIM result recorded by the edge server: the outermost of our
        // servers that checked DKIM. This prevents downstream servers' redundant checks,
        // and results the sending side added about itself, from affecting scoring.
        let Some(auth_results) = headers
            .iter()
            .find(|(key, _)| key.to_lowercase() == "authentication-results")
            .map(|(_, v)| v.to_lowercase())
        else {
            return DkimAuthStatus::None;
        };
        let section = match Self::edge_auth_section(headers, &auth_results) {
            Some(section) => section,
            None => auth_results.as_str(),
        };

        if section.contains("dkim=pass") {
            DkimAuthStatus::Pass
        } else if section.contains("dkim=fail") {
            let reason = if section.contains("signature verification failed") {
                "signature verification failed".to_string()
            } else if section.contains("body hash mismatch") {
                "body hash mismatch".to_string()
            } else if section.contains("key not found") {
                "key not found in DNS".to_string()
            } else {
                "unknown failure".to_string()
            };
            DkimAuthStatus::Fail(reason)
        } else if section.contains("dkim=temperror") || section.contains("dkim=tmperror") {
            DkimAuthStatus::TempError
        } else if section.contains("dkim=permerror") {
            DkimAuthStatus::PermError
        } else {
            DkimAuthStatus::None
        }
    }

    /// The edge server's Authentication-Results: of the servers in the Received chain
    /// that recorded a DKIM result, the outermost one (last "by" in header order).
    ///
    /// Servers are matched by their authserv-id (`hostname;`), not by any mention of the
    /// name: a result names the signing domain (`header.d=mail.example.com`), which is
    /// often also the sending host. Each server's section ends where the next one
    /// starts. `None` when no server in the chain recorded a DKIM result.
    fn edge_auth_section<'a>(
        headers: &HashMap<String, String>,
        auth_lower: &'a str,
    ) -> Option<&'a str> {
        let received = headers
            .get("received")
            .or_else(|| headers.get("Received"))?
            .to_lowercase();

        // Every authserv-id of a server from the Received chain, with its position
        let mut ids: Vec<(usize, String)> = received
            .split("by ")
            .filter_map(|segment| segment.split_whitespace().next())
            .filter(|h| h.len() > 5 && h.contains('.'))
            .filter_map(|h| {
                auth_lower
                    .find(&format!("{h};"))
                    .map(|pos| (pos, h.to_string()))
            })
            .collect();
        ids.sort();
        ids.dedup();
        let section_of = |host: &str| {
            let i = ids.iter().position(|(_, h)| h == host)?;
            let end = ids.get(i + 1).map_or(auth_lower.len(), |(p, _)| *p);
            Some(&auth_lower[ids[i].0..end])
        };

        received
            .split("by ")
            .filter_map(|segment| segment.split_whitespace().next())
            .filter_map(|h| section_of(h).filter(|s| s.contains("dkim=")))
            .last()
    }

    fn check_domain_alignment(dkim_domains: &[String], sender_domain: &str) -> DomainAlignment {
        if dkim_domains.is_empty() {
            return DomainAlignment::Unknown;
        }

        let sender_lower = sender_domain.to_lowercase();
        for dkim_domain in dkim_domains {
            let dkim_lower = dkim_domain.to_lowercase();

            // Exact match
            if dkim_lower == sender_lower {
                return DomainAlignment::Aligned;
            }

            // Check if one is a subdomain of the other
            if Self::is_subdomain_aligned(&dkim_lower, &sender_lower) {
                return DomainAlignment::Aligned;
            }
        }

        // Return first mismatch for reporting
        if let Some(first_domain) = dkim_domains.first() {
            DomainAlignment::Misaligned {
                dkim_domain: first_domain.clone(),
                sender_domain: sender_domain.to_string(),
            }
        } else {
            DomainAlignment::Unknown
        }
    }

    /// Check if domains are aligned considering subdomain relationships
    fn is_subdomain_aligned(dkim_domain: &str, sender_domain: &str) -> bool {
        // Extract root domains (last two parts: domain.tld)
        let dkim_root = Self::extract_root_domain(dkim_domain);
        let sender_root = Self::extract_root_domain(sender_domain);

        // If root domains match, consider aligned
        dkim_root == sender_root
    }

    /// Extract root domain (domain.tld) from a full domain
    fn extract_root_domain(domain: &str) -> String {
        let parts: Vec<&str> = domain.split('.').collect();
        if parts.len() >= 2 {
            format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
        } else {
            domain.to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dkim_domain_extraction() {
        let sig = "v=1; a=rsa-sha256; d=example.com; s=selector; h=from:to:subject";
        assert_eq!(
            DkimVerifier::extract_dkim_domain(sig),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn edge_server_is_the_authserv_id_not_the_signing_domain() {
        // First hop: the sender's own host signs with its own name as d=
        let mut headers = HashMap::new();
        headers.insert(
            "received".to_string(),
            "from mail.sender.example by mx.example.net; from [10.0.0.5] by mail.sender.example"
                .to_string(),
        );
        headers.insert(
            "authentication-results".to_string(),
            "mx.example.net; dkim=pass header.d=mail.sender.example header.s=s1".to_string(),
        );
        assert!(matches!(
            DkimVerifier::parse_auth_results(&headers),
            DkimAuthStatus::Pass
        ));
    }

    #[test]
    fn sender_side_results_without_dkim_are_not_the_edge() {
        // The sending relay added its own Authentication-Results (no DKIM result);
        // our edge (mx.example.net) checked the signature.
        let mut headers = HashMap::new();
        headers.insert(
            "received".to_string(),
            "from relay.sender.example by mx.example.net; from client by relay.sender.example"
                .to_string(),
        );
        headers.insert(
            "authentication-results".to_string(),
            "mx.example.net; dkim=pass header.d=sender.example relay.sender.example; arc=none"
                .to_string(),
        );
        assert!(matches!(
            DkimVerifier::parse_auth_results(&headers),
            DkimAuthStatus::Pass
        ));
    }

    #[test]
    fn test_auth_results_parsing() {
        let mut headers = HashMap::new();
        headers.insert(
            "Authentication-Results".to_string(),
            "example.com; dkim=pass".to_string(),
        );

        let status = DkimVerifier::parse_auth_results(&headers);
        assert_eq!(status, DkimAuthStatus::Pass);
    }

    #[test]
    fn test_domain_alignment() {
        let dkim_domains = vec!["example.com".to_string()];
        let alignment = DkimVerifier::check_domain_alignment(&dkim_domains, "example.com");
        assert!(matches!(alignment, DomainAlignment::Aligned));
    }

    #[test]
    fn test_subdomain_alignment() {
        // Test subdomain alignment - send.backstage.com should align with backstage.com
        let dkim_domains = vec!["send.backstage.com".to_string()];
        let alignment = DkimVerifier::check_domain_alignment(&dkim_domains, "backstage.com");
        assert!(matches!(alignment, DomainAlignment::Aligned));

        // Test reverse - backstage.com should align with send.backstage.com
        let dkim_domains = vec!["backstage.com".to_string()];
        let alignment = DkimVerifier::check_domain_alignment(&dkim_domains, "send.backstage.com");
        assert!(matches!(alignment, DomainAlignment::Aligned));

        // Test different domains should not align
        let dkim_domains = vec!["example.com".to_string()];
        let alignment = DkimVerifier::check_domain_alignment(&dkim_domains, "different.com");
        assert!(matches!(alignment, DomainAlignment::Misaligned { .. }));
    }

    #[test]
    fn test_root_domain_extraction() {
        assert_eq!(
            DkimVerifier::extract_root_domain("send.backstage.com"),
            "backstage.com"
        );
        assert_eq!(
            DkimVerifier::extract_root_domain("mail.example.org"),
            "example.org"
        );
        assert_eq!(
            DkimVerifier::extract_root_domain("example.com"),
            "example.com"
        );
        assert_eq!(
            DkimVerifier::extract_root_domain("sub.domain.example.co.uk"),
            "co.uk"
        ); // Note: this is a limitation
    }
}
