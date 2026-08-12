
# SSRF Bypass via IPv6 site-local and NAT64 ranges in `ens-metadata-service`

## Vulnerability Type
Server-Side Request Forgery (SSRF)

## Severity
High

## Description
The `ens-metadata-service` uses the `ssrf-req-filter` library (version 1.1.1) to prevent SSRF attacks when fetching avatar images. However, this version of the library relies on an outdated version of `ipaddr.js` (2.2.0) which has a known security flaw in its IP range classification.

Specifically, `ipaddr.js` 2.2.0 incorrectly classifies the following IPv6 ranges as `unicast`:
- `fec0::/10` (Deprecated site-local)
- `64:ff9b:1::/48` (RFC8215 NAT64)
- `3fff::/20` (Reserved)
- `5f00::/16` (Segment routing)

Because `ssrf-req-filter` 1.1.1 only blocks addresses that are NOT classified as `unicast`, these internal/reserved ranges are allowed to pass through the filter.

An attacker can exploit this by setting the `avatar` text record of an ENS name to a malicious URL using one of these ranges (e.g., `http://[fec0::1]/`). When the `ens-metadata-service` attempts to resolve the avatar for that name, it will bypass the SSRF protection and make a request to the specified internal address.

## Impact
This vulnerability allows an attacker to:
1.  Perform blind SSRF and port scanning of the internal network where the service is hosted.
2.  Access internal services that may be listening on these IPv6 ranges.
3.  Potentially access cloud metadata services if the environment supports NAT64 or has site-local IPv6 connectivity.

## Proof of Concept (PoC)
The following Node.js script demonstrates the misclassification in the version of `ipaddr.js` used by the service:

```javascript
const ipaddr = require('ipaddr.js'); // version 2.2.0
const siteLocal = ipaddr.parse('fec0::1');
const nat64 = ipaddr.parse('64:ff9b:1::1');

console.log('fec0::1 range:', siteLocal.range()); // Output: unicast (SHOULD BE site-local)
console.log('64:ff9b:1::1 range:', nat64.range()); // Output: unicast (SHOULD BE nat64)
```

In `ssrf-req-filter/lib/index.js` (v1.1.1), the check is implemented as:
```javascript
if (range !== 'unicast') {
  return false; // Private IP Range
}
```
Since the ranges above are classified as `unicast`, they are NOT blocked.

## Recommended Mitigation
Update `ssrf-req-filter` to the latest version (which uses `ipaddr.js` 2.5.0+ and fixes this classification bug) or manually add these ranges to the denylist.

<hr>

# CPU/Memory Denial of Service (DoS) via inefficient JSDOM instance creation

## Vulnerability Type
Denial of Service (DoS)

## Severity
High

## Description
The `ens-metadata-service` implements a universal validation middleware in `src/utils/validateParameters.ts` to sanitize input parameters (like `networkName`, `contractAddress`, `tokenId`, and `name`). 

Inside the `isSafeTokenOrName` function, the service creates a NEW instance of `JSDOM` and a NEW `DOMPurify` instance for EVERY parameter check:

```typescript
// src/utils/validateParameters.ts
function isSafeTokenOrName(input: string): boolean {
  ...
  // First, use DOMPurify to detect XSS attempts
  const DOMPurify = require('dompurify');
  const { JSDOM } = require('jsdom');
  const window = new JSDOM('').window;
  const purify = DOMPurify(window);
  ...
}
```

Creating a `JSDOM` instance is a computationally expensive and memory-intensive operation. Since this function is called for every request and for every parameter in that request, an attacker can easily overwhelm the server's CPU and memory by sending a moderate volume of requests with multiple parameters.

## Impact
A single attacker can cause the service to become unresponsive or crash due to resource exhaustion. This affects the availability of the entire ENS metadata API.

## Proof of Concept (PoC)
The following script demonstrates the performance impact of creating a new JSDOM instance per call versus reusing a global instance:

```javascript
const { JSDOM } = require('jsdom');
const DOMPurify = require('dompurify');

// Vulnerable pattern (creating new instance every time)
function vulnerableCheck(input) {
    const window = new JSDOM('').window;
    const purify = DOMPurify(window);
    return purify.sanitize(input) === input;
}

// Fixed pattern (reusing global instance)
const window_global = new JSDOM('').window;
const purify_global = DOMPurify(window_global);
function fixedCheck(input) {
    return purify_global.sanitize(input) === input;
}

const iterations = 50;
const start_v = Date.now();
for (let i = 0; i < iterations; i++) vulnerableCheck("test.eth");
console.log(`Vulnerable took: ${Date.now() - start_v}ms`);

const start_f = Date.now();
for (let i = 0; i < iterations; i++) fixedCheck("test.eth");
console.log(`Fixed took: ${Date.now() - start_f}ms`);
```

**Result on a standard environment:**
- Vulnerable: ~270ms (5.4ms per call)
- Fixed: ~1ms (0.02ms per call)
- **Slowdown factor: >250x**

## Recommended Mitigation
Initialize `JSDOM` and `DOMPurify` once at the module level and reuse the instance for all validation checks.
