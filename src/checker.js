// Pure SSL/TLS certificate checking logic. No Apify dependency, so it can be
// unit-tested with an injected fake TLS connector.
import tls from 'node:tls';
import { domainToASCII } from 'node:url';

const HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;
const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;

/**
 * Normalize user input into { host, port }.
 * Accepts URLs (https://example.com/path), host:port, bare hostnames and IPs.
 * Unlike the email checker, "www." is kept: it matters for SAN matching.
 */
export function normalizeHost(raw, defaultPort = 443) {
    if (typeof raw !== 'string') return null;
    let s = raw.trim().toLowerCase();
    if (!s) return null;
    if (s.includes('@')) s = s.split('@').pop(); // strip userinfo / email local part
    s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, ''); // strip scheme
    s = s.split('/')[0].split('?')[0].split('#')[0];
    let port = defaultPort;
    const portMatch = s.match(/:(\d{1,5})$/);
    if (portMatch) {
        port = Number(portMatch[1]);
        s = s.slice(0, -portMatch[0].length);
        if (port < 1 || port > 65535) return null;
    }
    s = s.replace(/\.$/, '');
    if (!IPV4_RE.test(s)) s = domainToASCII(s); // IDN -> punycode
    if (!s || (!HOST_RE.test(s) && !IPV4_RE.test(s))) return null;
    return { host: s, port };
}

/** Parse Node's subjectaltname string: "DNS:a.com, DNS:*.b.com, IP Address:1.2.3.4" */
export function parseSan(subjectaltname) {
    if (!subjectaltname) return { dns: [], ips: [] };
    const dns = [];
    const ips = [];
    for (const part of subjectaltname.split(/,\s*/)) {
        if (part.startsWith('DNS:')) dns.push(part.slice(4).toLowerCase());
        else if (part.startsWith('IP Address:')) ips.push(part.slice(11));
    }
    return { dns, ips };
}

/** RFC 6125 style match: exact, or single-label wildcard (*.example.com). */
export function hostnameMatches(host, sanDns, sanIps = [], commonName = null) {
    if (IPV4_RE.test(host)) return sanIps.includes(host);
    const names = sanDns.length ? sanDns : (commonName ? [commonName.toLowerCase()] : []);
    return names.some((name) => {
        if (name === host) return true;
        if (name.startsWith('*.')) {
            const suffix = name.slice(1); // ".example.com"
            return host.endsWith(suffix) && !host.slice(0, -suffix.length).includes('.');
        }
        return false;
    });
}

export function daysBetween(fromMs, toMs) {
    return Math.floor((toMs - fromMs) / 86400000);
}

/**
 * Score 0-100: validity window 30, chain trust 25, hostname match 20,
 * protocol version 15, public-key strength 10.
 */
export function scoreCertificate({
    daysRemaining, notYetValid = false, authorized, selfSigned = false,
    hostnameMatch, protocol, keyBits = null, keyType = null, expiryWarnDays = 30,
}) {
    const issues = [];
    let score = 0;

    // Validity window (30)
    if (notYetValid) {
        issues.push('Certificate is not valid yet (valid-from date is in the future).');
    } else if (daysRemaining < 0) {
        issues.push(`Certificate expired ${-daysRemaining} day(s) ago.`);
    } else if (daysRemaining <= 7) {
        score += 8;
        issues.push(`Certificate expires in ${daysRemaining} day(s) — renew immediately.`);
    } else if (daysRemaining <= 14) {
        score += 15;
        issues.push(`Certificate expires in ${daysRemaining} days.`);
    } else if (daysRemaining <= expiryWarnDays) {
        score += 22;
        issues.push(`Certificate expires in ${daysRemaining} days (within the ${expiryWarnDays}-day warning window).`);
    } else {
        score += 30;
    }

    // Chain trust (25)
    if (authorized) score += 25;
    else if (selfSigned) issues.push('Self-signed certificate: browsers will show a security warning.');
    else issues.push('Certificate chain is not trusted (incomplete chain or unknown CA).');

    // Hostname match (20)
    if (hostnameMatch) score += 20;
    else issues.push('Hostname does not match the certificate SANs (wrong-name certificate).');

    // Protocol (15)
    const proto = (protocol || '').toUpperCase();
    if (proto === 'TLSV1.3') score += 15;
    else if (proto === 'TLSV1.2') score += 12;
    else if (proto === 'TLSV1.1') { score += 4; issues.push('Server negotiated TLS 1.1, which is deprecated.'); }
    else if (proto) issues.push(`Server negotiated ${protocol}, which is obsolete and insecure.`);
    else issues.push('Could not determine the negotiated TLS protocol version.');

    // Key strength (10)
    const isEc = keyType === 'EC';
    if (keyBits == null) {
        score += 5; // unknown: neutral, do not punish
    } else if ((isEc && keyBits >= 256) || (!isEc && keyBits >= 2048)) {
        score += 10;
    } else if (!isEc && keyBits >= 1024) {
        score += 4;
        issues.push(`Weak ${keyBits}-bit RSA key; 2048-bit or larger is expected.`);
    } else {
        issues.push(`Very weak ${keyBits}-bit ${keyType || ''} key.`);
    }

    score = Math.min(100, score);
    let verdict;
    if (notYetValid) verdict = 'not_yet_valid';
    else if (daysRemaining < 0) verdict = 'expired';
    else if (!hostnameMatch) verdict = 'hostname_mismatch';
    else if (!authorized) verdict = 'untrusted';
    else if (daysRemaining <= expiryWarnDays) verdict = 'expiring_soon';
    else verdict = 'valid';

    return { score, verdict, issues };
}

function dnToString(dn) {
    if (!dn) return null;
    return Object.entries(dn).map(([k, v]) => `${k}=${v}`).join(', ') || null;
}

function certSummary(cert) {
    return {
        subject: dnToString(cert.subject),
        commonName: cert.subject?.CN || null,
        issuer: dnToString(cert.issuer),
        issuerCommonName: cert.issuer?.CN || null,
        issuerOrganization: cert.issuer?.O || null,
        validFrom: cert.valid_from ? new Date(cert.valid_from).toISOString() : null,
        validTo: cert.valid_to ? new Date(cert.valid_to).toISOString() : null,
        serialNumber: cert.serialNumber || null,
        fingerprint256: cert.fingerprint256 || null,
    };
}

/** Default connector: real TLS handshake, certificate read even if invalid. */
export function tlsConnect({ host, port, timeoutMs }) {
    return new Promise((resolve, reject) => {
        const socket = tls.connect({
            host,
            port,
            servername: IPV4_RE.test(host) ? undefined : host,
            rejectUnauthorized: false, // we report trust status instead of failing
            timeout: timeoutMs,
        });
        const fail = (err) => { socket.destroy(); reject(err); };
        socket.once('timeout', () => fail(Object.assign(new Error(`TLS handshake timed out after ${timeoutMs}ms`), { code: 'ETIMEDOUT' })));
        socket.once('error', fail);
        socket.once('secureConnect', () => {
            const cert = socket.getPeerCertificate(true);
            const result = {
                cert,
                authorized: socket.authorized,
                authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
                protocol: socket.getProtocol(),
                cipher: socket.getCipher()?.name || null,
            };
            socket.end();
            if (!cert || !Object.keys(cert).length) {
                reject(Object.assign(new Error('Server presented no certificate'), { code: 'NO_CERT' }));
            } else resolve(result);
        });
    });
}

export async function checkHost(target, { timeoutMs = 8000, expiryWarnDays = 30, connect = tlsConnect, now = Date.now() } = {}) {
    const { host, port } = target;
    const base = { host, port, checkedAt: new Date(now).toISOString() };
    let conn;
    try {
        conn = await connect({ host, port, timeoutMs });
    } catch (err) {
        return {
            ...base,
            reachable: false,
            verdict: 'unreachable',
            score: 0,
            grade: 'F',
            daysRemaining: null,
            validFrom: null,
            validTo: null,
            issuer: null,
            issuerOrganization: null,
            subject: null,
            commonName: null,
            sans: [],
            sanIps: [],
            hostnameMatch: null,
            authorized: null,
            selfSigned: null,
            protocol: null,
            cipher: null,
            keyType: null,
            keyBits: null,
            serialNumber: null,
            fingerprint256: null,
            chainLength: 0,
            chain: [],
            issues: [`Could not complete a TLS handshake: ${err.message}`],
            error: { code: err.code || 'TLS_ERROR', message: err.message },
        };
    }

    const { cert, authorized, authorizationError, protocol, cipher } = conn;
    const summary = certSummary(cert);
    const { dns: sans, ips: sanIps } = parseSan(cert.subjectaltname);
    const hostnameMatch = hostnameMatches(host, sans, sanIps, summary.commonName);
    const validFromMs = cert.valid_from ? Date.parse(cert.valid_from) : NaN;
    const validToMs = cert.valid_to ? Date.parse(cert.valid_to) : NaN;
    const daysRemaining = Number.isNaN(validToMs) ? null : daysBetween(now, validToMs);
    const notYetValid = !Number.isNaN(validFromMs) && validFromMs > now;
    const selfSigned = dnToString(cert.subject) === dnToString(cert.issuer)
        || /SELF_SIGNED|DEPTH_ZERO/.test(authorizationError || '');

    // Walk the presented chain (leaf first), guarding against cycles.
    const chain = [];
    const seen = new Set();
    let cur = cert;
    while (cur && Object.keys(cur).length && chain.length < 10) {
        const fp = cur.fingerprint256 || dnToString(cur.subject);
        if (seen.has(fp)) break;
        seen.add(fp);
        chain.push(certSummary(cur));
        if (!cur.issuerCertificate || cur.issuerCertificate === cur) break;
        cur = cur.issuerCertificate;
    }

    const keyType = cert.asn1Curve || cert.nistCurve ? 'EC' : (cert.modulus ? 'RSA' : null);
    const keyBits = cert.bits ?? null;

    const { score, verdict, issues } = scoreCertificate({
        daysRemaining: daysRemaining ?? -1,
        notYetValid,
        authorized,
        selfSigned,
        hostnameMatch,
        protocol,
        keyBits,
        keyType,
        expiryWarnDays,
    });
    if (!authorized && authorizationError && !selfSigned) {
        issues.push(`Trust error: ${authorizationError}`);
    }
    if (chain.length === 1 && !selfSigned) {
        issues.push('Server presented only the leaf certificate (no intermediate chain).');
    }

    return {
        ...base,
        reachable: true,
        verdict,
        score,
        grade: score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F',
        daysRemaining,
        validFrom: summary.validFrom,
        validTo: summary.validTo,
        issuer: summary.issuer,
        issuerOrganization: summary.issuerOrganization,
        subject: summary.subject,
        commonName: summary.commonName,
        sans,
        sanIps,
        hostnameMatch,
        authorized,
        selfSigned,
        protocol,
        cipher,
        keyType,
        keyBits,
        serialNumber: summary.serialNumber,
        fingerprint256: summary.fingerprint256,
        chainLength: chain.length,
        chain,
        issues,
        error: null,
    };
}

export async function checkHosts(targets, { concurrency = 10, onResult, ...opts } = {}) {
    const results = new Array(targets.length);
    let idx = 0;
    async function worker() {
        while (idx < targets.length) {
            const i = idx++;
            results[i] = await checkHost(targets[i], opts);
            if (onResult) await onResult(results[i]);
        }
    }
    await Promise.all(Array.from({ length: Math.min(concurrency, targets.length || 1) }, worker));
    return results;
}
