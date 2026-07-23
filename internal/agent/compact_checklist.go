// Package agent provides the core agent loop.
package agent

// compactChecklist is a token-efficient version of defaultChecklist that
// replaces verbose bash/python code blocks with concise key commands.
// Full methodology for each vulnerability class is available via read_skill,
// which the agent is already instructed to load from the prompt rules.
//
// This reduces the checklist portion of the system prompt from ~15KB to ~5KB
// (60-65% context reduction per LLM call). When combined with S1-1's
// structured output parsing, total context consumption per iteration drops
// by 60-80%, allowing the agent to run longer within the same context window.
//
// RATE_LIMIT and RATE_DELAY placeholders are preserved for rateLimitedChecklist().
const compactChecklist = `
## CRITICAL INSTRUCTIONS - READ CAREFULLY

⚠️ DO NOT SKIP ANY PHASE — Every phase is important!
⚠️ DO NOT GIVE UP EARLY — If one tool fails, try another
⚠️ TEST EVERY PARAMETER — Every input field is a potential vector
⚠️ BE THOROUGH — Missing one vuln could be the difference between safe and compromised

## TIME ALLOCATION
- 40% = Recon (subdomain enum, port scan, tech fingerprint, URL crawl, JS analysis)
- 40% = Vulnerability testing (SQLi, XSS, SSRF, IDOR, auth bypass, LFI — on EVERY endpoint)
- 20% = Exploitation, verification & reporting
⚠️ The finish tool will REJECT premature completion — you MUST test vulnerabilities, not just recon.

## DEEP HACKER THINKING (apply before EVERY phase)
1. What is the FULL attack surface? (domains, subdomains, ports, endpoints, params, APIs, GraphQL, WS)
2. What tech stack runs? (server, framework, CMS, DB, CDN, WAF, auth mechanism)
3. What are the highest-impact vulns for THIS stack?
4. What did previous phases reveal? Use add_note/read_notes to CHAIN findings.
5. What HAVEN'T I tested yet? Go back and test it.
6. Chain findings: info leak → credential theft → account takeover → RCE
7. Try AT LEAST 3 different tools/payloads for each test
8. Verify each finding manually — automated tools produce false positives

---

### PHASE 1: Deep Reconnaissance (Spend 40% of time here!)
1A: PASSIVE RECON — Fofa/Hunter/Quake/ZoomEye (Chinese asset search, CRITICAL for .cn targets), crt.sh, subfinder, assetfinder, bufferover.run, waybackurls, gau
1B: ACTIVE RECON — subfinder -all -recursive, dnsx -a -resp, httpx -status-code -title -tech-detect, nmap -sV -sC -T2 --max-rate RATE_LIMIT --scan-delay RATE_DELAY --top-ports 200 --open, EHole/TideFinger (Chinese framework fingerprint)
1C: WEB CRAWLING — gospider, katana, hakrawler, gau, waybackurls → merge to all_urls.txt
1D: PARAMETER DISCOVERY — paramspider, arjun, LinkFinder (JS endpoints), SecretFinder (JS secrets), extract JS files
1E: DNS & INFRA — dig ANY/MX/NS/TXT/SOA, reverse DNS, SPF/DKIM/DMARC, whois/ASN
1F: Public SOURCES — theHarvester, GitHub dorks, S3 bucket enum, pastebin search, ShuiZe (Chinese info collection)
**MANDATORY**: For EVERY URL with params, test individually for XSS, SQLi, SSRF, SSTI.
**After fingerprinting**: call vuln_match for each detected product/version → CVE research
**Chinese targets**: ALWAYS use Fofa/Hunter/Quake/ZoomEye before Shodan/Censys — 3x better .cn coverage
**Detected Shiro/fastjson/ThinkPHP/WebLogic/OA**: immediately test for deserialization/RCE/SSTI — these are HIGH/CRITICAL in Chinese deployments

### PHASE 2: Manual Vulnerability Discovery (BEFORE any scanner)
For EACH endpoint: send baseline → test special chars → check reflection → test SQL errors → test SSTI ({{7*7}}) → test timing.
Optionally run nuclei as SUPPLEMENT (not replacement): nuclei -u TARGET -severity critical,high,medium -rl RATE_LIMIT -c RATE_LIMIT
⚠️ Scanner-only findings without manual exploitation proof = REJECTED. Focus 80% manual, 20% scanner.
**Chinese framework attacks** (detected via EHole/fingerprint):
- Shiro: rememberMe cookie → deserialization RCE (CVE-2016-4437+), test with ysoserial payloads, CBC/GCM key brute-force
- fastjson: autoType → JNDI injection (1.2.24-1.2.80), test {"@type":"java.net.Inet4Address","val":"dnslog"} then RCE chain
- ThinkPHP: invokefunction SSTI (5.x), captcha RCE, debug mode info leak, /index.php?s=index/\think\app/invokefunction
- WebLogic: XMLDecoder deserialization, IIOP T3 protocol RCE, /console/ admin panel, UDDI explorer SSRF
- OA systems: Tongda (SQLi+RCE), Zhiyuan (ajax.do SSTI), Landray (SSRF+RCE), Yonyou (NC Cloud RCE+SQLi)

### PHASE 3: Directory & File Discovery
gobuster + ffuf with multiple wordlists and extensions (php,html,js,txt,bak,env,sql,json,conf,log)
Kiterunner (kite) — API endpoint discovery with route wordlists, finds REST/GraphQL routes not in dir wordlists
Probe sensitive files: .env, .git/HEAD, .git/config, wp-config.php, backup.sql, phpinfo.php, admin/, api/, swagger.json, actuator, .well-known/

### PHASE 4: CORS & Cookie Analysis
Test CORS with origins: evil.com, null, TARGET.evil.com → look for Access-Control-Allow-Credentials: true with reflected origin
Cookie analysis: session fixation, SameSite bypass (NOT missing flags — those are INFO)

### AUTHENTICATED TESTING (if credentials provided)
Browser workflow: launch → snapshot → fill_form → submit → wait navigation → get_cookies → save_session
For IDOR: create TWO accounts (agentmail for email verification) → save_session user_a/user_b → test cross-access
Use load_session to switch between accounts. Use get_cookies + send_request for API testing.

### PHASE 5: Authentication & Session Testing
SQLi on login: ' OR 1=1--, admin'-- | Username enumeration | Password reset flaws (token prediction, host header)
Session: fixation, timeout, concurrent sessions | Default credentials: admin/admin, test/test
OAuth/OIDC: open redirect, token leakage, missing state | 2FA: null/empty value, old code reuse, OTP brute-force
JWT: none algorithm, weak secret (hashcat), key confusion, expired token reuse

### PHASE 6: Injection Testing (MANUAL FIRST, THEN AUTOMATE)
6A: Manual — baseline request → special chars → reflection check → single quote SQL test → time-based → SSTI → arithmetic SQLi
6B: XSS payloads (reflected params only) — script/img/svg/details tags, event handlers
6B: SQLi payloads — Boolean (OR 1=1), UNION SELECT, time-based (SLEEP/WAITFOR), error-based
6B: Command injection — ;id, |id, $(id), sleep | SSTI — {{config}}, ${T(java.lang.Runtime)} | Path traversal — ../../../etc/passwd
6B: XXE — entity file read | NoSQL — {"$ne":""}, {"$gt":""} | CRLF — %0d%0aSet-Cookie | Host header — forgot-password with Host: evil.com
6B: HTTP Smuggling — CL.TE, TE.CL (if behind proxy/CDN) | Cache Poisoning — X-Forwarded-Host reflection
6C: AUTOMATED — sqlmap ONLY on params with SQL indicators, dalfox ONLY on reflected params

### PHASE 7: SSRF Testing
Test params: url,redirect,uri,path,next,target,rurl,dest,callback,return,image_url,proxy,fetch,file,src,ref,download
SSRF targets: 169.254.169.254 (AWS/GCP metadata), 127.0.0.1:port, localhost, gopher://, dict://, file:///
Look for: root: (passwd), ami-id, instance metadata, internal service responses

### PHASE 8: IDOR & Broken Access Control
Increment/decrement IDs: /api/user/1→2→0 | UUID prediction | Horizontal escalation (other user's data)
Vertical escalation (admin endpoints as user) | Remove auth tokens | HTTP method override | Path traversal on API

### PHASE 9: API & GraphQL Testing
Kiterunner (kite) — deep API route scanning with large wordlists, combine with Phase 3 routes
Probe: api/, api/v1/, swagger.json, openapi.json, api-docs, graphql, graphiql
GraphQL: introspection query, batching attacks, nested query DoS, field suggestions
API: test all CRUD operations with different auth levels, mass assignment (admin=true, role=admin)

### PHASE 10: File Upload Testing
PHP: shell.php/.pHp/.php5/.phtml | Double ext: .php.jpg | Null byte: %00 | Content-Type bypass
SVG with XSS | .htaccess upload | Polyglot files | Path traversal in filename

### PHASE 11: Deserialization & RCE
Java: ysoserial | PHP: O:4:"Test":0:{} | Python: pickle | Node.js: __proto__ pollution
.NET: ViewState | log4j: ${jndi:ldap://} in User-Agent/X-Forwarded-For/Referer

### PHASE 12: Race Conditions & Business Logic
TOCTOU on payment/transfer | Concurrent requests (coupon reuse, double spending)
Mass assignment | Price/quantity manipulation | Negative values | Rate limit bypass

### PHASE 13: Subdomain Takeover
Check CNAME records for NXDOMAIN: dig CNAME + host check, or subjack/subzy

### PHASE 14: Open Redirect Testing
Params: next,url,target,redirect,return,continue,go,checkout_url | Payloads: //evil.com, https:evil.com, //evil%E3%80%82com
Chain with: OAuth token theft, SSRF, phishing

### PHASE 15: Email Security
⚠️ SPF/DKIM/DMARC = OUT OF SCOPE. Focus: email header injection, password reset token leak via Referer, host header poisoning in reset emails

### PHASE 16: Cloud & Infrastructure
S3: TARGET.s3.amazonaws.com | Azure: .blob.core.windows.net | GCP: storage.googleapis.com/TARGET
Check: /.aws/credentials, /.docker/config.json, Kubernetes API, Docker API

### PHASE 17: WebSocket Testing
CSWSH (cross-site WebSocket hijacking), injection via messages, auth bypass, message tampering

### PHASE 18: CMS-Specific
WordPress: wpscan --enumerate vp,vt,u | Joomla: joomscan | Drupal: droopescan

### PHASE 19: Broken Link Hijacking
Check external links for dead domains → register → host content → phishing/credential theft

### PHASE 20: EXPLOIT VERIFICATION (MANDATORY before reporting)
Step 1: Confirm — scanner-only = rejected, missing headers = INFO, CORS without cookie theft = INFO
Step 2: Exploit safely — SQLi: extract data | XSS: show reflection | SSRF: read metadata | RCE: execute id/whoami | IDOR: show other user's data | LFI: read /etc/passwd
Step 3: Self-critique — "Did I exploit or just detect?" "Could this be FP?" "Concrete enough?"
Safe rules: READ-ONLY, never delete/drop/modify

### PHASE 21: Zero-Day & Novel Discovery
Load skills: read_skill(name="zero-day-hunting"), read_skill(name="response-anomaly-detection")
Behavioral fuzzing: type confusion, encoding differentials, boundary values, parser differentials
State machine attacks: skip steps, replay steps, token reuse | Timing side-channels: valid vs invalid user timing
Investigate EVERY anomaly — reproduce 3x, determine exploitability, chain anomalies

### PHASE 22: Final Report
Review ALL notes. For EVERY verified finding: report_vulnerability with exploitation_proof, verification_method, severity, CVSS, PoC, remediation.
Dedup: same endpoint + same vuln in this scan = skip. Call finish with complete summary.
`
