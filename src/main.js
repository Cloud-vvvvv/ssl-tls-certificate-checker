import { Actor, log } from 'apify';
import { normalizeHost, checkHosts } from './checker.js';

await Actor.init();

const input = (await Actor.getInput()) || {};
const rawHosts = input.hosts || [];
const defaultPort = input.port ?? 443;

const seen = new Set();
const targets = [];
const invalid = [];
for (const raw of rawHosts) {
    const t = normalizeHost(raw, defaultPort);
    if (!t) { invalid.push(raw); continue; }
    const key = `${t.host}:${t.port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    targets.push(t);
}
if (invalid.length) log.warning(`Skipped ${invalid.length} invalid entries: ${invalid.slice(0, 5).join(', ')}`);
if (!targets.length) throw new Error('No valid hosts in input. Provide e.g. ["example.com", "https://shop.example.com:8443"].');

log.info(`Checking TLS certificates for ${targets.length} host(s)...`);
let charged = 0;
await checkHosts(targets, {
    concurrency: Math.min(input.concurrency ?? 10, 50),
    timeoutMs: input.timeoutMs ?? 8000,
    expiryWarnDays: input.expiryWarnDays ?? 30,
    onResult: async (result) => {
        await Actor.pushData(result);
        // Pay-per-event: one charge per host whose certificate was actually
        // read. Unreachable hosts are reported but never charged. The event
        // name must match the Monetization settings in Apify Console.
        if (result.reachable) {
            try { await Actor.charge({ eventName: 'cert-checked' }); charged++; }
            catch (e) { log.warning(`Charge failed (event not configured?): ${e.message}`); }
        }
        log.info(`${result.host}:${result.port} ${result.verdict} score ${result.score} (${result.grade}), `
            + `${result.daysRemaining ?? '?'} day(s) left, ${result.issues.length} issue(s)`);
    },
});
log.info(`Done. ${charged}/${targets.length} host(s) charged (unreachable hosts are free).`);

await Actor.exit();
