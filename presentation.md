# IDOR Prober v2.0 -- Presentation Script

---

## Slide 1: Title

**IDOR Prober v2.0**
Automated IDOR Vulnerability Scanner for Bug Bounty Hunting

- Final Year Project
- Built in C with libcurl, cJSON, pthreads
- Author: Venu

---

## Slide 2: Problem Statement

**What is IDOR?**

IDOR (Insecure Direct Object Reference) is a vulnerability where a web application exposes
internal object references (user IDs, order IDs, document IDs) without proper access control.

**Real-world impact:**
- In 2019, First American Financial exposed 885 million records via IDOR
- Facebook had an IDOR that allowed deleting any user's photo album
- IDOR is ranked in OWASP Top 10 under "Broken Access Control" (A01:2021)

**The problem:**
- Manual testing is slow and error-prone
- Existing tools lack automated comparison and classification
- Bug bounty hunters need a fast, reliable way to scan hundreds of endpoints

---

## Slide 3: Our Solution

**IDOR Prober** automates IDOR detection using a dual-session comparison approach:

1. Takes two authenticated sessions (User A and User B)
2. Sends the same request with both sessions
3. Compares responses using structural JSON diffing
4. Classifies the result with confidence scoring
5. Generates professional reports

**Key insight:** If User B can access User A's resource and gets back A's data,
that's an IDOR vulnerability.

---

## Slide 4: Architecture

```
+-------------------+     +-------------------+
|   Session A       |     |   Session B       |
|   (User A auth)   |     |   (User B auth)   |
+--------+----------+     +--------+----------+
         |                          |
         v                          v
+--------+----------+     +--------+----------+
|   HTTP Client     |     |   HTTP Client     |
|   (libcurl)       |     |   (libcurl)       |
|   GET/POST/PUT/   |     |   GET/POST/PUT/   |
|   DELETE/PATCH    |     |   DELETE/PATCH    |
+--------+----------+     +--------+----------+
         |                          |
         v                          v
+--------+--------------------------+----------+
|              JSON Diff Engine                |
|   Shape Similarity (Jaccard Index)           |
|   Value Similarity (Leaf Comparison)         |
|   Baseline Comparison (B's own data)         |
+---------------------+------------------------+
                      |
                      v
+---------------------+------------------------+
|           Classification Engine              |
|   IDOR_CONFIRMED | DENIED | SAFE_REMAPPED    |
|   AMBIGUOUS | NOT_JSON                        |
+---------------------+------------------------+
                      |
                      v
+---------------------+------------------------+
|           Reporter Module                     |
|   Text (colored) | JSON | HTML                |
+----------------------------------------------+
```

**Modules:**
- http_client.c -- HTTP request handling (libcurl wrapper)
- json_diff.c -- JSON structural comparison engine
- reporter.c -- Multi-format report generation
- thread_pool.c -- Concurrent scanning (pthreads)
- rate_limit.c -- Token-bucket rate limiter
- header_analysis.c -- Security header auditing
- config.c -- Configuration file parser

---

## Slide 5: Detection Algorithm

**Step 1: Shape Similarity (Jaccard Index)**
- Walk both JSON responses recursively
- Extract (path, type) pairs for every field
- Compute Jaccard similarity = |intersection| / |union|
- Example: {"name": "Alice", "email": "alice@corp.com"} vs {"name": "Bob", "email": "bob@corp.com"}
  - Shape similarity = 1.0 (same keys, same types)

**Step 2: Value Similarity**
- For all common leaf fields, compare actual values
- Fraction of fields with identical values
- Same example: value similarity = 0.0 (different names, emails)

**Step 3: Combined Score**
- combined = shape * 0.35 + value * 0.65
- Value similarity weighted higher because identical shape with different values
  is the classic "different person's data" case

**Step 4: Classification**
- High cross-similarity + low baseline = IDOR CONFIRMED
- HTTP 401/403 = DENIED
- Low cross-similarity + high baseline = SAFE (remapped)
- Otherwise = AMBIGUOUS (manual review)

---

## Slide 6: v1.0 vs v2.0 Comparison

| Feature                    | v1.0 | v2.0 |
|----------------------------|------|------|
| HTTP Methods               | GET only | GET, POST, PUT, DELETE, PATCH |
| Concurrent Scanning        | Sequential | Thread pool (up to 64 threads) |
| Rate Limiting              | None | Token-bucket algorithm |
| ID Enumeration             | Manual | Automatic with {ID} templates |
| Report Formats             | Text only | Text, JSON, HTML |
| Colored Output             | No | ANSI colors + progress bar |
| Header Analysis            | No | Security header auditing |
| Config File Support        | No | Key=value config files |
| Backward Compatible        | -- | All v1.0 flags still work |

Source files: v1.0 had 3 source files, v2.0 has 8 source files.

---

## Slide 7: Demo -- IDOR Detection

**Command:**
```bash
./idor_prober -A sessionA.txt -B sessionB.txt \
  -u 'http://target/user/1001/profile' \
  -b 'http://target/user/2002/profile' -v
```

**Result:**
```
[!!] IDOR CONFIRMED: http://target/user/1001/profile [GET] (confidence 100%)

TARGET: http://target/user/1001/profile  [GET]
  A  -> HTTP 200 (0.00s, 75 bytes)
  B  -> HTTP 200 (0.00s, 75 bytes)
  B baseline -> HTTP 200 (0.00s, 69 bytes)

  VERDICT: IDOR_CONFIRMED   (confidence: 100%)
  cross_similarity=1.00  shape=1.00  value=1.00  baseline_similarity=0.35

  [A body]        {"id": 1001, "name": "Alice", "email": "alice@corp.com", "balance": 4200.5}
  [B cross body]  {"id": 1001, "name": "Alice", "email": "alice@corp.com", "balance": 4200.5}
  [B own body]    {"id": 2002, "name": "Bob", "email": "bob@corp.com", "balance": 10.0}
```

User B received User A's data -- IDOR confirmed with 100% confidence.

---

## Slide 8: Demo -- Safe Endpoint

**Command:**
```bash
./idor_prober -A sessionA.txt -B sessionB.txt \
  -u 'http://target/safe/1001/profile'
```

**Result:**
```
  VERDICT: DENIED   (confidence: 90%)
  reason: HTTP 403 returned for cross-account request --
          access control rejected the request at the transport layer.
```

Server properly blocked User B from accessing User A's resource.

---

## Slide 9: Demo -- Batch Scan with Threading

**Command:**
```bash
./idor_prober -A a.txt -B b.txt -l urls.txt -t 4 -r 10 -f html -o report.html
```

**Scans 6 endpoints in parallel, with rate limiting:**
```
  SCAN SUMMARY
  Total targets scanned: 6
  IDOR CONFIRMED:        3
  DENIED (safe):         2
  Safe (remapped):       0
  Ambiguous:             0
  Not JSON:              1
```

Generates a professional HTML report with sortable results table.

---

## Slide 10: Demo -- ID Enumeration

**Command:**
```bash
./idor_prober -A a.txt -B b.txt \
  -u 'http://api/user/{ID}/profile' \
  -e 1001-1003 -f json -t 2
```

Automatically generates URLs for IDs 1001, 1002, 1003 and probes each one.
Outputs structured JSON for integration with other tools.

---

## Slide 11: Real-World Application

**Bug Bounty Workflow:**

1. Create two accounts on the target platform
2. Extract session tokens from browser DevTools
3. Identify API endpoints with user/object IDs
4. Run idor_prober with rate limiting
5. Review IDOR_CONFIRMED results
6. Generate HTML report for submission
7. Submit to HackerOne/Bugcrowd with evidence

**Practical considerations:**
- Always use rate limiting (-r 5) on real targets
- Keep thread count low (-t 2 to -t 4) on production systems
- Only test within authorized scope
- Test POST/PUT/DELETE endpoints -- write-based IDOR is higher severity

---

## Slide 12: Technologies Used

| Component | Technology | Purpose |
|-----------|-----------|---------|
| Core Language | C (C99) | Performance, low-level control |
| HTTP Client | libcurl | Reliable HTTP with TLS support |
| JSON Parsing | cJSON (embedded) | Lightweight JSON parser |
| Threading | POSIX pthreads | Concurrent scanning |
| Build System | GNU Make | Compilation management |
| Test Server | Python 3 | Mock vulnerable API server |

---

## Slide 13: Challenges and Solutions

| Challenge | Solution |
|-----------|----------|
| Thread-safe report writing | Mutex-protected summary and print operations |
| False positives on shared data | Baseline comparison against B's own resource |
| Rate limiting on real targets | Token-bucket algorithm with CLOCK_MONOTONIC |
| Non-JSON responses | Fallback to byte-for-byte comparison |
| Large scan batches | Dynamic queue growth in thread pool |

---

## Slide 14: Future Scope

- GraphQL IDOR detection support
- Automatic endpoint discovery from OpenAPI/Swagger specs
- UUID/hash-based ID enumeration (not just numeric)
- Integration with Burp Suite as an extension
- WebSocket IDOR detection
- Machine learning-based response classification
- CI/CD pipeline integration for continuous security testing

---

## Slide 15: Conclusion

IDOR Prober v2.0 is a practical, production-ready tool for automated IDOR vulnerability
detection. It addresses a real problem in the bug bounty community by providing:

- Fast, concurrent scanning with thread pool architecture
- Accurate detection using structural JSON diffing with baseline comparison
- Multiple report formats for different workflows
- Rate limiting for responsible testing
- Support for all HTTP methods to catch write-based IDOR

The tool has been tested against a comprehensive mock server with 9 different
endpoint patterns covering vulnerable, safe, ambiguous, and non-JSON responses.

---

## Slide 16: Thank You

**IDOR Prober v2.0**

GitHub: https://github.com/Venu-exe/idor_prober

Questions?
