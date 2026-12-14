# SSL/TLS Certificate Checker — Expiry, Issuer, SANs & Score in Bulk

Check the SSL/TLS certificate of **hundreds of hosts in one run**. For every host you get the days until expiry, issuer, all SANs, hostname match, negotiated protocol and cipher, key type and size, the full presented chain, a **0–100 health score**, and a plain-English list of what's wrong.

Built for **expiry monitoring, agency client portfolios, and security audits** — anywhere an expired or misconfigured certificate means downtime, browser warnings, and lost revenue. Schedule it weekly on Apify and pipe the dataset into Slack, email, Make, n8n, or Zapier so a certificate never expires unnoticed again.

## What it checks

| Check | Why it matters |
|---|---|
| **Expiry** | Exact expiry date and days remaining, with an `expiring_soon` verdict inside your warning window (default 30 days) |
| **Issuer & chain** | Issuing CA, every certificate the server presents, incomplete-chain and self-signed detection |
| **SANs & hostname match** | All names on the certificate; wildcard-aware check that the host you asked about is actually covered |
| **Protocol & cipher** | Negotiated TLS version (flags deprecated TLS 1.0/1.1) and cipher suite |
| **Key strength** | RSA/EC key type and size; flags weak 1024-bit keys |
| **Score & verdict** | One 0–100 score plus a verdict: `valid`, `expiring_soon`, `expired`, `not_yet_valid`, `hostname_mismatch`, `untrusted`, `unreachable` |

It connects at the TLS protocol level — no browser, no page fetching — so checks are fast and work for non-HTTP services too: set a per-host port or a default port for IMAPS (993), SMTPS (465), LDAPS (636), and similar.

## Input

```json
{
  "hosts": ["google.com", "https://shop.example.com", "mail.example.com:993"],
  "port": 443,
  "expiryWarnDays": 30,
  "concurrency": 10,
  "timeoutMs": 8000
}
```

URLs and `host:port` entries are normalized automatically. Duplicates are removed; invalid entries are skipped.

## Output (one dataset item per host)

```json
{
  "host": "example.com",
  "port": 443,
  "verdict": "valid",
  "score": 97,
  "grade": "A",
  "daysRemaining": 64,
  "validTo": "2027-01-15T00:00:00.000Z",
  "issuerOrganization": "DigiCert Inc",
  "sans": ["example.com", "www.example.com"],
  "hostnameMatch": true,
  "authorized": true,
  "selfSigned": false,
  "protocol": "TLSv1.3",
  "cipher": "TLS_AES_256_GCM_SHA384",
  "keyType": "EC",
  "keyBits": 256,
  "fingerprint256": "AA:BB:CC:...",
  "chainLength": 3,
  "issues": []
}
```

Export to CSV / Excel / JSON, or consume it via the Apify API, MCP server, or your automation platform of choice. The SHA-256 fingerprint makes it easy to detect unexpected certificate changes between runs.

## Pricing

Pay per host whose certificate is actually read — **unreachable hosts and invalid input are never charged**. No subscriptions, no per-seat fees: checking 1,000 hosts costs about the price of a coffee, versus a dedicated certificate-monitoring subscription or manual one-by-one lookups.

## Notes & limitations

- Uses public TLS handshakes only — no login, no scraping of private data, no page content fetched.
- Trust is judged against the standard system CA store; certificates from a private/internal CA will show as `untrusted` (the expiry, SAN, and protocol data is still reported).
- The check reflects the certificate the server presents to a standard SNI client; servers that serve different certificates per client or region may vary.
- Scores reflect certificate configuration, not the overall security posture of the server (no vulnerability scanning).
